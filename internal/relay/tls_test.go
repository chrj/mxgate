package relay

import (
	"context"
	"crypto/tls"
	"net/netip"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/chrj/smtpd/v2/smtptest"

	"github.com/chrj/mxgate/internal/config"
)

// sendPlain sends an envelope without STARTTLS and returns the reply code to the
// recipient.
func (w *world) sendPlain(from, to string) int {
	w.t.Helper()
	conn, err := w.relay.DialContext(context.Background(), "tcp", w.relay.Addr)
	if err != nil {
		w.t.Fatal(err)
	}
	c := textproto.NewConn(conn)
	defer func() { _ = c.Close() }()
	if _, _, err := c.ReadResponse(220); err != nil {
		w.t.Fatal(err)
	}
	mail := "MAIL FROM:<" + from + ">"
	if strings.ContainsFunc(from, func(r rune) bool { return r > unicode.MaxASCII }) {
		mail += " SMTPUTF8"
	}
	for _, cmd := range []string{"EHLO client.example.net", mail} {
		if err := smtptest.Cmd(c, 250, "%s", cmd); err != nil {
			w.t.Fatal(err)
		}
	}
	return code(w.t, smtptest.Cmd(c, 250, "RCPT TO:<%s>", to))
}

func TestRequireTLSForAll(t *testing.T) {
	for name, trusted := range map[string][]netip.Prefix{
		"client":         nil,
		"trusted client": {netip.MustParsePrefix("192.0.2.0/24")},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{config: func(c *config.Config) {
				c.TLS.Require = true
				c.Filter.TrustedNetworks = trusted
			}})
			if got := w.sendPlain("a@example.net", "bob@example.com"); got != 530 {
				t.Errorf("without TLS: got %d, want 530", got)
			}
			if n := len(w.upstream.Sessions()); n != 0 {
				t.Errorf("the relay opened %d sessions with the upstream, want 0", n)
			}
			if got := w.send("a@example.net", "bob@example.com", good); got != 250 {
				t.Errorf("with TLS: got %d, want 250", got)
			}

			got := w.scrape()
			for _, want := range []string{
				`mxgate_client_tls_total{cipher="none",version="none"} 1`,
				`mxgate_filter_matches_total{action="reject",filter="tls.require"} 1`,
				`mxgate_recipients_total{action="rejected"} 1`,
			} {
				if !strings.Contains(got, want+"\n") {
					t.Errorf("%s is missing in:\n%s", want, got)
				}
			}
			e := w.events()
			if len(e) != 2 || e[0].Action != "rejected" || e[0].Recipients[0] != "bob@example.com" || e[1].Action != "accepted" {
				t.Errorf("want an event for the refused recipient and one for the message, got %+v", e)
			}
		})
	}
}

func TestRequireTLSForSome(t *testing.T) {
	for name, tt := range map[string]struct {
		from, to string
		plain    int // the reply without TLS
	}{
		"nobody requires it":  {"a@example.net", "bob@example.com", 250},
		"domain of a sender":  {"a@bank.example", "bob@example.com", 530},
		"subdomain":           {"a@mail.Bank.example", "bob@example.com", 530},
		"other domain":        {"a@notbank.example", "bob@example.com", 250},
		"address of a sender": {"Carol@example.net", "bob@example.com", 530},
		"tag of a sender":     {"carol+x@example.net", "bob@example.com", 530},
		"recipient":           {"a@example.net", "Alice@example.com", 530},
		"tag of a recipient":  {"a@example.net", "alice+news@example.com", 530},
		"IDN as in the DNS":   {"a@xn--bcher-kva.example", "bob@example.com", 530},
		"IDN in Unicode":      {"a@Bücher.example", "bob@example.com", 530},
		"bounce":              {"", "bob@example.com", 250},
		"bounce, recipient":   {"", "alice@example.com", 530},
	} {
		for _, trusted := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				w := newWorld(t, options{config: func(c *config.Config) {
					c.TLS.RequireFrom = []string{"bank.example", "carol@example.net", "xn--bcher-kva.example"}
					c.TLS.RequireFor = []string{"alice@example.com"}
					if trusted {
						c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
					}
				}})
				if got := w.sendPlain(tt.from, tt.to); got != tt.plain {
					t.Errorf("without TLS: got %d, want %d", got, tt.plain)
				}
				if got := w.send(tt.from, tt.to, strings.Replace(good, "a@example.net", "a@other.example", 1)); got != 250 {
					t.Errorf("with TLS: got %d, want 250", got)
				}
			})
		}
	}
}

func TestMinTLSVersionOfADestination(t *testing.T) {
	for name, tt := range map[string]struct {
		server          uint16 // the highest version of the server
		outgoing, route string
		code            int
	}{
		"old server":                   {tls.VersionTLS12, "1.2", "", 250},
		"old server, 1.3 for all":      {tls.VersionTLS12, "1.3", "", 451},
		"old server, 1.3 in the route": {tls.VersionTLS12, "1.2", "1.3", 451},
		"old server, 1.2 in the route": {tls.VersionTLS12, "1.3", "1.2", 250},
		"new server, 1.3 for all":      {tls.VersionTLS13, "1.3", "", 250},
	} {
		t.Run(name, func(t *testing.T) {
			o := &other{}
			o.Server = smtptest.NewUnstartedServer(o.mail.Handler)
			o.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tt.server}
			o.StartSTARTTLS()
			defer o.Close()

			w := newWorld(t, routes(map[string]config.Route{"alice@example.com": {SMTP: []string{"one.example:25"}, MinTLSVersion: tt.route}}))
			w.connectAll(map[string]*other{"one.example": o})
			w.app.Router.Dialer.Config.MinTLSVersion = tt.outgoing
			if got := w.send("a@example.net", "alice@example.com", good); got != tt.code {
				t.Errorf("got %d, want %d", got, tt.code)
			}
		})
	}
}

func TestMetricsOfTLS(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) { c.TLS.RequireFor = []string{"alice@example.com"} }})
	w.sendPlain("a@example.net", "alice@example.com")
	w.send("a@example.net", "bob@example.com", good)

	// The processor of the host decides which cipher TLS uses.
	got := regexp.MustCompile(`cipher="TLS_\w+"`).ReplaceAllString(w.scrape(), `cipher="CIPHER"`)
	for _, want := range []string{
		`mxgate_client_tls_total{cipher="none",version="none"} 1`,
		`mxgate_client_tls_total{cipher="CIPHER",version="TLS 1.3"} 1`,
		`mxgate_upstream_tls_total{cipher="CIPHER",upstream="UPSTREAM",version="TLS 1.3"} 1`,
		`mxgate_filter_matches_total{action="reject",filter="tls.require_for"} 1`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("%s is missing in:\n%s", want, got)
		}
	}

	plain := smtptest.NewServer(new(smtptest.Recorder).Handler)
	defer plain.Close()
	w = newWorld(t, options{config: func(c *config.Config) {
		c.Routes["*@*"] = config.Route{SMTP: []string{plain.Addr}}
		c.Outgoing.RequireTLS = false
	}})
	w.send("a@example.net", "bob@example.com", good)
	if got, want := w.scrape(), `mxgate_upstream_tls_total{cipher="none",upstream="UPSTREAM",version="none"} 1`; !strings.Contains(got, want) {
		t.Errorf("%s is missing in:\n%s", want, got)
	}
}
