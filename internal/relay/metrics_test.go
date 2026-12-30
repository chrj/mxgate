package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
)

// scrape returns the samples of mxgate that are not 0.
func (w *world) scrape() string {
	w.t.Helper()
	rec := httptest.NewRecorder()
	w.app.Metrics.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(w.t.Context(), http.MethodGet, "/metrics", nil))

	var samples []string
	for line := range strings.Lines(rec.Body.String()) {
		if strings.HasPrefix(line, "mxgate_") && !strings.HasSuffix(line, " 0\n") {
			samples = append(samples, line)
		}
	}
	// The test server has another port in each run.
	return regexp.MustCompile(`127\.0\.0\.1:\d+`).ReplaceAllString(strings.Join(samples, ""), "UPSTREAM")
}

func upstreamSample(name, operation, outcome string) string {
	return `mxgate_upstream_duration_seconds_count{operation="` + operation + `",outcome="` + outcome + `",upstream="` + name + `"} 1`
}

func TestMetrics(t *testing.T) {
	reply := func(at smtptest.Phase, code int) []smtptest.Fault {
		return []smtptest.Fault{{At: at, Reply: smtpd.Error{Code: code, Message: "No"}}}
	}
	filter := func(set func(*config.Filter)) func(*config.Config) {
		return func(c *config.Config) { set(&c.Filter) }
	}
	box := filepath.Join(t.TempDir(), "alice")

	for name, tt := range map[string]struct {
		options options
		to      string
		msg     string
		want    []string
		not     []string
	}{
		"accepted": {want: []string{
			`mxgate_connections_total{result="accepted"} 1`,
			`mxgate_recipients_total{action="accepted"} 1`,
			`mxgate_messages_total{action="accepted"} 1`,
			`mxgate_message_size_bytes_count 1`,
			`mxgate_message_duration_seconds_count 1`,
			`mxgate_check_results_total{check="reverse_dns",result="pass"} 1`,
			`mxgate_check_results_total{check="rbl",result="clean"} 1`,
			`mxgate_check_results_total{check="spf",result="pass"} 1`,
			`mxgate_check_results_total{check="dkim",result="none"} 1`,
			`mxgate_check_duration_seconds_count{check="dmarc"} 1`,
			upstreamSample("UPSTREAM", "connect", "ok"),
			upstreamSample("UPSTREAM", "mail", "ok"),
			upstreamSample("UPSTREAM", "rcpt", "ok"),
			upstreamSample("UPSTREAM", "message", "ok"),
		}, not: []string{"mxgate_connections_open", "mxgate_filter_matches_total", "mxgate_audit_events_lost_total"}},

		"upstream is down": {options: options{faults: reply(smtptest.AtConnect, 554)}, want: []string{
			upstreamSample("UPSTREAM", "connect", "error"),
			`mxgate_recipients_total{action="deferred"} 1`,
		}, not: []string{`operation="mail"`}},
		"upstream refuses the sender": {options: options{faults: reply(smtptest.AtMail, 550)}, want: []string{
			upstreamSample("UPSTREAM", "mail", "rejected"),
		}},
		"upstream refuses the recipient": {options: options{faults: reply(smtptest.AtRcpt, 550)}, want: []string{
			upstreamSample("UPSTREAM", "rcpt", "rejected"),
			`mxgate_recipients_total{action="rejected"} 1`,
		}},
		"upstream defers the message": {options: options{faults: reply(smtptest.AtMessage, 451)}, want: []string{
			upstreamSample("UPSTREAM", "message", "deferred"),
			`mxgate_messages_total{action="deferred"} 1`,
		}},
		"next upstream": {options: options{config: func(c *config.Config) {
			c.Routes["*@*"] = config.Route{SMTP: append([]string{"no-port"}, c.Routes["*@*"].SMTP...)}
		}}, want: []string{
			upstreamSample("no-port", "connect", "error"),
			upstreamSample("UPSTREAM", "message", "ok"),
		}},

		"Maildir and program": {options: routes(map[string]config.Route{"user@example.com": {Copy: []config.Route{
			{Maildir: box}, {Command: []string{"/bin/sh", "-c", "exit 0"}},
		}}}), want: []string{
			upstreamSample("maildir:"+box, "message", "ok"),
			upstreamSample("command:/bin/sh", "message", "ok"),
		}},
		"program refuses": {options: routes(map[string]config.Route{"user@example.com": {Command: []string{"/bin/sh", "-c", "exit 67"}}}), want: []string{
			upstreamSample("command:/bin/sh", "message", "rejected"),
		}},
		"lookup of a forward": {options: options{
			config: func(c *config.Config) {
				c.Routes = map[string]config.Route{"user@example.com": {Forward: "x@example.org"}}
			},
			dns: func(r *dnstest.Resolver) { r.MX = map[string][]net.MX{"example.org": {{Host: "."}}} },
		}, want: []string{
			upstreamSample("example.org", "lookup", "rejected"),
		}},

		"other domain": {to: "user@example.net", want: []string{
			`mxgate_filter_matches_total{action="reject",filter="domains"} 1`,
			`mxgate_recipients_total{action="rejected"} 1`,
		}, not: []string{"mxgate_upstream_duration_seconds"}},
		"no route": {options: options{config: func(c *config.Config) { delete(c.Routes, "*@*") }}, want: []string{
			`mxgate_filter_matches_total{action="reject",filter="routes"} 1`,
			`mxgate_recipients_total{action="rejected"} 1`,
		}, not: []string{"mxgate_upstream_duration_seconds"}},
		"blocked network": {options: options{config: filter(func(f *config.Filter) {
			f.BlockedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		})}, want: []string{
			`mxgate_filter_matches_total{action="reject",filter="blocked_networks"} 1`,
		}},
		"header rule tags": {options: options{config: filter(func(f *config.Filter) {
			f.HeaderRules = []config.HeaderRule{{Header: "Subject", Pattern: regexp.MustCompile("hello"), Action: config.Tag}}
		})}, want: []string{
			`mxgate_filter_matches_total{action="tag",filter="header_rules"} 1`,
			`mxgate_messages_total{action="accepted"} 1`,
		}},
		"header rule rejects": {options: options{config: filter(func(f *config.Filter) {
			f.HeaderRules = []config.HeaderRule{{Header: "Subject", Pattern: regexp.MustCompile("hello"), Action: config.Reject}}
		})}, want: []string{
			`mxgate_filter_matches_total{action="reject",filter="header_rules"} 1`,
			`mxgate_messages_total{action="rejected"} 1`,
		}, not: []string{`action="tag"`}},
		"rspamd is down": {options: options{config: filter(func(f *config.Filter) {
			f.Rspamd.Action, f.Rspamd.URL = config.Tag, "http://127.0.0.1:1"
		})}, want: []string{
			`mxgate_check_results_total{check="rspamd",result="error"} 1`,
			`mxgate_messages_total{action="accepted"} 1`,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, tt.options)
			to := tt.to
			if to == "" {
				to = "user@example.com"
			}
			w.send("a@example.net", to, good)

			w.relay.Close() // each session ended after this
			got := w.scrape()
			for _, want := range tt.want {
				if !strings.Contains(got, want+"\n") {
					t.Errorf("%s is missing in:\n%s", want, got)
				}
			}
			for _, not := range tt.not {
				if strings.Contains(got, not) {
					t.Errorf("%s must not be in:\n%s", not, got)
				}
			}
		})
	}
}

func TestMetricsOfConnections(t *testing.T) {
	for result, change := range map[string]func(*config.Config){
		"rate_limited": func(c *config.Config) { c.RateLimit.Connections.Rate = config.Rate{PerMinute: 0.001, Burst: 1} },
		"over_limit":   func(c *config.Config) { c.Limits.MaxConnections = 1 },
	} {
		t.Run(result, func(t *testing.T) {
			w := newWorld(t, options{config: change})
			first := w.relay.Dial()
			defer func() { _ = first.Close() }()

			second, err := w.relay.DialContext(context.Background(), "tcp", w.relay.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = second.Close() }()
			if reply, err := io.ReadAll(second); err != nil || !strings.HasPrefix(string(reply), "4") {
				t.Fatalf("got the reply %q, %v, want a temporary error", reply, err)
			}

			got := w.scrape()
			for _, want := range []string{
				"mxgate_connections_open 1\n",
				`mxgate_connections_total{result="accepted"} 1` + "\n",
				`mxgate_connections_total{result="` + result + `"} 1` + "\n",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("%q is missing in:\n%s", want, got)
				}
			}
			if n := strings.Count(got, "mxgate_connections_total"); n != 2 {
				t.Errorf("got %d results, want 2:\n%s", n, got)
			}

			_ = first.Close()
			w.relay.Close()
			if got := w.scrape(); strings.Contains(got, "mxgate_connections_open") {
				t.Errorf("connections stay open:\n%s", got)
			}
		})
	}
}

func TestOnlyTheLimitCountsAsOverLimit(t *testing.T) {
	const overLimit = `mxgate_connections_total{result="over_limit"} 1`
	unix := smtpd.Peer{Addr: &net.UnixAddr{Name: "/run/client", Net: "unix"}}

	for name, tt := range map[string]struct {
		connect bool // the hook for a new connection ran
		err     error
		want    bool
	}{
		"limit":              {false, smtpd.ErrTooManyConnections, true},
		"clean end":          {false, nil, false},
		"handshake fails":    {false, errors.New("tls: bad certificate"), false},
		"address is not TCP": {true, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{})
			ctx := t.Context()
			if tt.connect {
				var err error
				if ctx, err = w.app.connect(ctx, unix); err == nil {
					t.Fatal("got no error for the address")
				}
			}
			w.app.disconnect(ctx, unix, tt.err)
			if got := w.scrape(); strings.Contains(got, overLimit) != tt.want {
				t.Errorf("over_limit counted: %t, want %t:\n%s", !tt.want, tt.want, got)
			}
		})
	}
}

func TestReady(t *testing.T) {
	dir := t.TempDir()
	r := Relay{Config: &config.Config{SpoolDir: dir}}
	if err := r.Ready(); err != nil {
		t.Errorf("got %v, want no error", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("the files %q stay", left)
	}
	r.Config.SpoolDir = filepath.Join(dir, "missing")
	if err := r.Ready(); err == nil || !strings.Contains(err.Error(), "spool_dir") {
		t.Errorf("got %v, want an error that names spool_dir", err)
	}
}
