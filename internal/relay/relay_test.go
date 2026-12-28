package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
	"github.com/emersion/go-msgauth/dkim"

	"github.com/chrj/mxgate/internal/audit"
	"github.com/chrj/mxgate/internal/check"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
	"github.com/chrj/mxgate/internal/metrics"
	"github.com/chrj/mxgate/internal/route"
	"github.com/chrj/mxgate/internal/rspamd"
	"github.com/chrj/mxgate/internal/upstream"
)

const good = "From: a@example.net\r\nMessage-ID: <1@example.net>\r\nSubject: hello\r\n\r\n.dot line\r\nbody\r\n"

// auditLine holds the keys of the audit log that the tests read.
type auditLine struct {
	Stage         string       `json:"stage"`
	Action        audit.Action `json:"action"`
	ID            string       `json:"id"`
	ClientIP      string       `json:"client_ip"`
	Recipients    []string     `json:"recipients"`
	MessageID     string       `json:"message_id"`
	Bytes         int64        `json:"bytes"`
	SHA256        string       `json:"sha256"`
	Verdict       string       `json:"verdict"`
	RspamdAction  string       `json:"rspamd_action"`
	RspamdScore   float64      `json:"rspamd_score"`
	Error         string       `json:"error"`
	Upstream      string       `json:"upstream"`
	UpstreamReply string       `json:"upstream_reply"`
}

// world is a relay between a client at 192.0.2.7 and the upstream, a server that
// gets the mail without a route of its own.
type world struct {
	t        *testing.T
	upstream *smtptest.Server
	mail     *smtptest.Recorder
	app      *Relay
	relay    *smtptest.Server
	audit    *bytes.Buffer
}

type options struct {
	config func(*config.Config)
	dns    func(*dnstest.Resolver)
	faults []smtptest.Fault
}

func newWorld(t *testing.T, o options) *world {
	t.Helper()
	w := &world{t: t, mail: &smtptest.Recorder{}, audit: &bytes.Buffer{}}

	w.upstream = smtptest.NewUnstartedServer(w.mail.Handler)
	if len(o.faults) > 0 {
		w.upstream.Config.Use(smtptest.Inject(o.faults...))
	}
	w.upstream.StartSTARTTLS()
	t.Cleanup(w.upstream.Close)

	cfg, err := config.Parse(strings.NewReader(`
		hostname = "mx.example.com"
		domains = ["example.com"]
		filter.rbl.lists."bl.example".action = "tag"
		[destinations.mail]
		smtp = ["` + w.upstream.Addr + `"]
		[routes]
		"*@*" = { to = "mail" }
	`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SpoolDir = t.TempDir()
	if o.config != nil {
		o.config(cfg)
	}

	dns := dnstest.Resolver{
		PTR: map[string][]string{"192.0.2.7": {"out.example.net."}},
		IP:  map[string][]string{"out.example.net": {"192.0.2.7"}},
		TXT: map[string][]string{
			"example.net":        {"v=spf1 ip4:192.0.2.7 -all"},
			"forwarded.example":  {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	if o.dns != nil {
		o.dns(&dns)
	}

	r := &Relay{
		Config:  cfg,
		Checker: check.Checker{Resolver: dns, Timeout: 5 * time.Second, MaxDKIMSignatures: 10},
		Rspamd:  rspamd.Client{URL: cfg.Filter.Rspamd.URL, Timeout: cfg.Filter.Rspamd.Timeout.D()},
		Router: route.Router{
			Config:   cfg,
			Dialer:   upstream.Dialer{Config: cfg.Outgoing, Hello: "mx.example.com", TLSConfig: w.upstream.ClientTLSConfig()},
			Resolver: dns,
		},
		Audit:   audit.New(slog.NewJSONHandler(w.audit, nil)),
		Logger:  slog.New(slog.DiscardHandler),
		Metrics: metrics.New("test"),
	}
	r.Router.Dialer.Metrics = r.Metrics
	w.app = r
	w.relay = smtptest.NewUnstartedPipeServer(nil)
	w.relay.PeerAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 40000}
	r.Install(w.relay.Config)
	w.relay.StartSTARTTLS()
	t.Cleanup(w.relay.Close)
	return w
}

// send runs one transaction and returns the reply code: 250, or the code of
// the first error.
func (w *world) send(from, to, msg string) int {
	w.t.Helper()
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()
	return code(w.t, smtptest.Send(c, from, []string{to}, msg))
}

func code(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 250
	}
	var reply *textproto.Error
	if !errors.As(err, &reply) {
		t.Fatalf("got the error %v, want an SMTP reply", err)
	}
	return reply.Code
}

// events closes the relay, so that every session ended, and reads the log.
func (w *world) events() []auditLine {
	w.t.Helper()
	w.relay.Close()
	var events []auditLine
	dec := json.NewDecoder(w.audit)
	for dec.More() {
		var e auditLine
		if err := dec.Decode(&e); err != nil {
			w.t.Fatal(err)
		}
		events = append(events, e)
	}
	return events
}

func TestRelaysAGoodMessage(t *testing.T) {
	w := newWorld(t, options{})
	if got := w.send("a@example.net", "user@example.com", good); got != 250 {
		t.Fatalf("got %d, want 250", got)
	}

	msgs := w.mail.Messages()
	if len(msgs) != 1 {
		t.Fatalf("the upstream got %d messages, want 1", len(msgs))
	}
	m := msgs[0]
	if m.Sender != "a@example.net" || m.Recipients[0] != "user@example.com" || m.Peer.TLS == nil || m.Peer.HeloName != "mx.example.com" {
		t.Errorf("wrong envelope: %+v", m)
	}
	data := string(m.Data)
	if !strings.HasSuffix(data, good) {
		t.Errorf("the message changed:\n%s", data)
	}
	for _, want := range []string{
		"(out.example.net [192.0.2.7])\r\n\tby mx.example.com with UTF8SMTPS id ",
		"for <user@example.com>;",
		"X-MXGate-Verdict: clean\r\n",
		"spf=pass smtp.mailfrom=example.net;",
		"Received-SPF: pass client-ip=192.0.2.7;",
	} {
		if !strings.Contains(data, want) {
			t.Errorf("%q is missing in:\n%s", want, data)
		}
	}

	events := w.events()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1: %+v", len(events), events)
	}
	e := events[0]
	if e.Action != "accepted" || e.ClientIP != "192.0.2.7" || e.MessageID != "<1@example.net>" ||
		e.Bytes != int64(len(good)) || e.Verdict != "clean" || !strings.HasPrefix(e.UpstreamReply, "250 ") || len(e.SHA256) != 64 {
		t.Errorf("wrong audit event: %+v", e)
	}
	if !strings.Contains(data, "id "+e.ID) {
		t.Errorf("the Received field does not hold the ID %s of the audit event", e.ID)
	}
}

func TestIsNoOpenRelay(t *testing.T) {
	for _, to := range []string{"user@example.org", "user@sub.example.com", "user@example.com.evil.net", `"user@example.com"@example.org`} {
		t.Run(to, func(t *testing.T) {
			w := newWorld(t, options{config: func(c *config.Config) {
				c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			}})
			if got := w.send("a@example.net", to, good); got != 550 {
				t.Errorf("got %d, want 550", got)
			}
			if n := len(w.upstream.Sessions()); n != 0 {
				t.Errorf("the relay opened %d sessions with the upstream, want 0", n)
			}
			if e := w.events(); len(e) != 1 || e[0].Action != "rejected" || e[0].Recipients[0] != to {
				t.Errorf("wrong audit events: %+v", e)
			}
		})
	}
}

func TestMailboxes(t *testing.T) {
	list := func(c *config.Config) {
		c.Domains = []string{"example.com", "open.example"}
		c.Mailboxes = map[string][]string{"example.com": {"alice", "bob+list"}}
	}
	trusted := func(c *config.Config) {
		list(c)
		c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}
	}
	tests := map[string]struct {
		config func(*config.Config)
		to     string
		code   int
	}{
		"listed":                        {list, "alice@example.com", 250},
		"another case":                  {list, "Alice@Example.COM", 250},
		"with a tag":                    {list, "alice+news@example.com", 250},
		"postmaster":                    {list, "Postmaster@example.com", 250},
		"listed with a tag":             {list, "bob+list@example.com", 250},
		"another tag than the list":     {list, "bob+other@example.com", 550},
		"unknown":                       {list, "carol@example.com", 550},
		"part of a listed name":         {list, "ali@example.com", 550},
		"only a tag":                    {list, "+alice@example.com", 550},
		"at sign in the name":           {list, `"alice@example.com"@example.com`, 550},
		"unknown from a trusted client": {trusted, "carol@example.com", 550},
		"domain without a list":         {list, "carol@open.example", 250},
		"unknown domain":                {list, "alice@example.org", 550},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{config: tt.config})
			if got := w.send("a@example.net", tt.to, good); got != tt.code {
				t.Fatalf("got %d, want %d", got, tt.code)
			}
			if tt.code == 250 {
				if msgs := w.mail.Messages(); len(msgs) != 1 || msgs[0].Recipients[0] != tt.to {
					t.Errorf("the upstream got %+v, want one message for %s", msgs, tt.to)
				}
				return
			}
			if n := len(w.upstream.Sessions()); n != 0 {
				t.Errorf("the relay opened %d sessions with the upstream, want 0", n)
			}
			if e := w.events(); len(e) != 1 || e[0].Action != "rejected" || e[0].Recipients[0] != tt.to {
				t.Errorf("wrong audit events: %+v", e)
			}
		})
	}
}

// The reply to a client that a filter refuses must not show which mailboxes
// exist or are blocked.
func TestFiltersHideTheMailboxes(t *testing.T) {
	tests := map[string]struct {
		config func(*config.Config)
		dns    func(*dnstest.Resolver)
		code   int
	}{
		"blocked network": {config: func(c *config.Config) {
			c.Filter.BlockedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}, code: 554},
		"blocked sender": {config: func(c *config.Config) { c.Filter.BlockedSenders = []string{"example.net"} }, code: 554},
		"listed": {
			config: func(c *config.Config) {
				c.Filter.RBL.Lists = map[string]config.Blocklist{"bl.example": {Action: config.Reject, Stage: config.AtRcpt}}
			},
			dns:  func(r *dnstest.Resolver) { r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"} },
			code: 554,
		},
		"no reverse name": {
			config: func(c *config.Config) { c.Filter.NoReverseDNS = config.Reject },
			dns:    func(r *dnstest.Resolver) { r.PTR = nil },
			code:   554,
		},
		"SPF": {
			config: func(c *config.Config) { c.Filter.SPF = config.Reject },
			dns:    func(r *dnstest.Resolver) { r.TXT["example.net"] = []string{"v=spf1 -all"} },
			code:   550,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{dns: tt.dns, config: func(c *config.Config) {
				c.Mailboxes = map[string][]string{"example.com": {"alice", "bob"}}
				c.Filter.BlockedRecipients = []string{"bob@example.com"}
				tt.config(c)
			}})
			for _, to := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
				if got := w.send("a@example.net", to, good); got != tt.code {
					t.Errorf("%s: got %d, want %d", to, got, tt.code)
				}
			}
			e := w.events()
			if len(e) != 3 || e[0].Error != e[1].Error || e[0].Error != e[2].Error {
				t.Errorf("want the same reply for each mailbox, got %+v", e)
			}
		})
	}
}

func TestFilters(t *testing.T) {
	listed := func(r *dnstest.Resolver) { r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"} }
	forged := strings.Replace(good, "a@example.net", "ceo@example.com", 1)
	rule := func(action config.Action) func(*config.Config) {
		return func(c *config.Config) {
			c.Filter.HeaderRules = []config.HeaderRule{{Header: "Subject", Pattern: regexp.MustCompile("(?i)HELLO"), Action: action}}
		}
	}
	quarantine := func(r *dnstest.Resolver) { r.TXT["_dmarc.example.com"] = []string{"v=DMARC1; p=quarantine"} }

	tests := map[string]struct {
		options options
		from    string
		msg     string
		code    int
		verdict string
	}{
		"forged From, p=reject":     {options{}, "a@example.net", forged, 550, ""},
		"forged From, p=quarantine": {options{dns: quarantine}, "a@example.net", forged, 250, "spam (dmarc=fail)"},
		"forged From, tag only":     {options{config: func(c *config.Config) { c.Filter.DMARC = config.Tag }}, "a@example.net", forged, 250, "spam (dmarc=fail)"},
		"forged From, off":          {options{config: func(c *config.Config) { c.Filter.DMARC = config.Off }}, "a@example.net", forged, 250, "clean"},
		"SPF lookup fault defers":   {options{dns: func(r *dnstest.Resolver) { r.Broken = map[string]bool{"example.com": true} }}, "a@example.com", forged, 451, ""},
		"SPF fail":                  {options{}, "a@forwarded.example", good, 250, "spam (spf=fail)"},
		"SPF fail, reject":          {options{config: func(c *config.Config) { c.Filter.SPF = config.Reject }}, "a@forwarded.example", good, 550, ""},
		"listed":                    {options{dns: listed}, "a@example.net", good, 250, "spam (rbl=bl.example)"},
		"listed, trusted": {options{dns: listed, config: func(c *config.Config) {
			c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}
		}}, "a@example.net", good, 250, "clean"},
		"blocked network": {options{config: func(c *config.Config) {
			c.Filter.BlockedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}}, "a@example.net", good, 554, ""},
		"blocked sender domain":      {options{config: func(c *config.Config) { c.Filter.BlockedSenders = []string{"net"} }}, "a@Example.net", good, 554, ""},
		"blocked sender, no match":   {options{config: func(c *config.Config) { c.Filter.BlockedSenders = []string{"ample.net", "b@example.net"} }}, "a@example.net", good, 250, "clean"},
		"blocked sender, IDN":        {options{config: func(c *config.Config) { c.Filter.BlockedSenders = []string{"xn--bcher-kva.example"} }}, "a@Bücher.example", good, 554, ""},
		"blocked sender, bounce":     {options{config: func(c *config.Config) { c.Filter.BlockedSenders = []string{"net"} }}, "", good, 250, "clean"},
		"blocked recipient":          {options{config: func(c *config.Config) { c.Filter.BlockedRecipients = []string{"user@example.com"} }}, "a@example.net", good, 550, ""},
		"no reverse name":            {options{dns: func(r *dnstest.Resolver) { r.PTR = nil }, config: func(c *config.Config) { c.Filter.NoReverseDNS = config.Reject }}, "a@example.net", good, 554, ""},
		"header rule, tag":           {options{config: rule(config.Tag)}, "a@example.net", good, 250, "spam (header=Subject)"},
		"header rule, reject":        {options{config: rule(config.Reject)}, "a@example.net", good, 550, ""},
		"two From fields":            {options{}, "a@example.net", "From: x@example.org\r\n" + good, 250, "spam (malformed)"},
		"two From fields, reject":    {options{config: func(c *config.Config) { c.Filter.Malformed = config.Reject }}, "a@example.net", "From: x@example.org\r\n" + good, 550, ""},
		"mail loop":                  {options{}, "a@example.net", strings.Repeat("Received: x\r\n", 101) + good, 554, ""},
		"message too large":          {options{config: func(c *config.Config) { c.Limits.MaxMessageBytes = 50 }}, "a@example.net", good, 552, ""},
		"header too large":           {options{config: func(c *config.Config) { c.Limits.MaxHeaderBytes = 50 }}, "a@example.net", good, 552, ""},
		"null sender with HELO name": {options{}, "", good, 250, "clean"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, tt.options)
			if got := w.send(tt.from, "user@example.com", tt.msg); got != tt.code {
				t.Fatalf("got %d, want %d", got, tt.code)
			}

			msgs := w.mail.Messages()
			if tt.verdict == "" {
				if len(msgs) != 0 {
					t.Errorf("the upstream got a message that the relay refused:\n%s", msgs[0].Data)
				}
				if e := w.events(); len(e) == 0 || e[0].Action == "accepted" || e[0].Error == "" {
					t.Errorf("wrong audit events: %+v", e)
				}
				return
			}
			if len(msgs) != 1 || !strings.Contains(string(msgs[0].Data), "X-MXGate-Verdict: "+tt.verdict+"\r\n") {
				t.Errorf("want one message with the verdict %q, got %d:\n%+v", tt.verdict, len(msgs), msgs)
			}
		})
	}
}

func TestRspamd(t *testing.T) {
	forged := strings.Replace(good, "a@example.net", "ceo@example.com", 1)
	trusted := func(c *config.Config) {
		c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}
	}
	tests := map[string]struct {
		filter  config.Action
		config  func(*config.Config)
		msg     string
		status  int
		action  string
		scans   int
		code    int
		verdict string
	}{
		"off":                       {filter: "off", action: "reject", scans: 0, code: 250, verdict: "clean"},
		"clean":                     {filter: "reject", action: "no action", scans: 1, code: 250, verdict: "clean"},
		"greylist":                  {filter: "reject", action: "greylist", scans: 1, code: 250, verdict: "clean"},
		"add header":                {filter: "reject", action: "add header", scans: 1, code: 250, verdict: "spam (rspamd)"},
		"rewrite subject":           {filter: "reject", action: "rewrite subject", scans: 1, code: 250, verdict: "spam (rspamd)"},
		"quarantine":                {filter: "reject", action: "quarantine", scans: 1, code: 250, verdict: "spam (rspamd)"},
		"discard":                   {filter: "reject", action: "discard", scans: 1, code: 250, verdict: "spam (rspamd)"},
		"reject":                    {filter: "reject", action: "reject", scans: 1, code: 550},
		"reject, tag only":          {filter: "tag", action: "reject", scans: 1, code: 250, verdict: "spam (rspamd)"},
		"soft reject":               {filter: "reject", action: "soft reject", scans: 1, code: 451},
		"soft reject, tag only":     {filter: "tag", action: "soft reject", scans: 1, code: 250, verdict: "clean"},
		"fault":                     {filter: "reject", action: "reject", status: 500, scans: 1, code: 250, verdict: "clean"},
		"trusted client":            {filter: "reject", config: trusted, action: "reject", scans: 0, code: 250, verdict: "clean"},
		"refused by another filter": {filter: "reject", msg: forged, action: "no action", scans: 0, code: 550},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			scans := make(chan string, 10)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				scans <- r.Header.Get("Ip") + " " + r.Header.Get("Hostname") + " " + r.Header.Get("From") + " " + r.Header.Get("Rcpt") + "\n" + string(body)
				if tt.status != 0 {
					w.WriteHeader(tt.status)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"action": tt.action, "score": 4.5})
			}))
			defer srv.Close()

			w := newWorld(t, options{config: func(c *config.Config) {
				c.Filter.Rspamd.Action, c.Filter.Rspamd.URL = tt.filter, srv.URL
				if tt.config != nil {
					tt.config(c)
				}
			}})
			msg := good
			if tt.msg != "" {
				msg = tt.msg
			}
			if got := w.send("a@example.net", "user@example.com", msg); got != tt.code {
				t.Errorf("got %d, want %d", got, tt.code)
			}

			if len(scans) != tt.scans {
				t.Fatalf("rspamd got %d messages, want %d", len(scans), tt.scans)
			}
			if tt.scans == 1 {
				want := "192.0.2.7 out.example.net <a@example.net> <user@example.com>\n" + good
				if got := <-scans; got != want {
					t.Errorf("rspamd got\n%s\nwant\n%s", got, want)
				}
			}

			msgs := w.mail.Messages()
			if tt.verdict == "" && len(msgs) != 0 {
				t.Errorf("the upstream got a message that the relay refused:\n%s", msgs[0].Data)
			}
			if tt.verdict != "" && (len(msgs) != 1 || !strings.Contains(string(msgs[0].Data), "Verdict: "+tt.verdict+"\r\n")) {
				t.Errorf("want one message with the verdict %q, got %+v", tt.verdict, msgs)
			}

			wantAction, wantScore := "", 0.0
			if tt.scans == 1 && tt.status == 0 {
				wantAction, wantScore = tt.action, 4.5
			}
			if e := w.events(); len(e) != 1 || e[0].RspamdAction != wantAction || e[0].RspamdScore != wantScore {
				t.Errorf("want one audit event with the rspamd action %q, got %+v", wantAction, e)
			}
		})
	}
}

// A mailing list or a forwarder breaks SPF, and the DKIM signature stays good.
func TestDKIMSurvivesTheRelay(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var signed bytes.Buffer
	msg := strings.Replace(good, "a@example.net", "ceo@example.com", 1)
	if err := dkim.Sign(&signed, strings.NewReader(msg), &dkim.SignOptions{Domain: "example.com", Selector: "s", Signer: key}); err != nil {
		t.Fatal(err)
	}
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
	w := newWorld(t, options{dns: func(r *dnstest.Resolver) { r.TXT["s._domainkey.example.com"] = []string{record} }})

	if got := w.send("a@forwarded.example", "user@example.com", signed.String()); got != 250 {
		t.Fatalf("got %d, want 250", got)
	}
	data := w.mail.Messages()[0].Data
	if !strings.Contains(string(data), "dmarc=pass header.from=example.com") || !strings.Contains(string(data), "Verdict: clean") {
		t.Errorf("wrong results:\n%s", data)
	}

	results, err := dkim.VerifyWithOptions(bytes.NewReader(data), &dkim.VerifyOptions{
		LookupTXT: func(string) ([]string, error) { return []string{record}, nil },
	})
	if err != nil || len(results) != 1 || results[0].Err != nil {
		t.Errorf("the upstream cannot validate the signature: %+v, %v", results, err)
	}
}

func TestGivesTheAnswerOfTheUpstream(t *testing.T) {
	unknown := smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"}
	busy := smtpd.Error{Code: 421, Enhanced: smtpd.EnhancedCode{4, 7, 0}, Message: "Try later"}
	tests := map[string]struct {
		fault smtptest.Fault
		code  int
	}{
		"unknown recipient": {smtptest.Fault{At: smtptest.AtRcpt, Reply: unknown}, 550},
		"refused message":   {smtptest.Fault{At: smtptest.AtMessage, Reply: smtpd.Error{Code: 552, Message: "Too large"}}, 552},
		"busy at RCPT":      {smtptest.Fault{At: smtptest.AtRcpt, Reply: busy}, 451},
		"busy at the start": {smtptest.Fault{At: smtptest.AtConnect, Reply: smtpd.Error{Code: 554, Message: "No"}}, 451},
		"lost connection":   {smtptest.Fault{At: smtptest.AtMessage, Reply: smtpd.ErrDropConnection}, 451},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{faults: []smtptest.Fault{tt.fault}})
			if got := w.send("a@example.net", "user@example.com", good); got != tt.code {
				t.Errorf("got %d, want %d", got, tt.code)
			}
			if e := w.events(); len(e) == 0 || e[0].Action == "accepted" {
				t.Errorf("wrong audit events: %+v", e)
			}
		})
	}
}

func TestOneBadRecipientKeepsTheOthers(t *testing.T) {
	w := newWorld(t, options{faults: []smtptest.Fault{{
		At: smtptest.AtRcpt, Addr: "bad@example.com",
		Reply: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"},
	}}})
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()

	if err := c.Mail("a@example.net"); err != nil {
		t.Fatal(err)
	}
	var reply *textproto.Error
	if err := c.Rcpt("bad@example.com"); !errors.As(err, &reply) || reply.Code != 550 || reply.Msg != "5.1.1 No such user" {
		t.Errorf("got %v, want 550 5.1.1 No such user", err)
	}
	for _, to := range []string{"one@example.com", "two@example.com"} {
		if err := c.Rcpt(to); err != nil {
			t.Fatal(err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write([]byte(good)); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}

	m := w.mail.Messages()[0]
	if strings.Join(m.Recipients, " ") != "one@example.com two@example.com" {
		t.Errorf("got the recipients %v", m.Recipients)
	}
	if strings.Contains(string(m.Data), "two@example.com") {
		t.Error("the header shows a recipient to the others")
	}
}

func TestUpstreamWithoutTLS(t *testing.T) {
	plain := smtptest.NewServer((&smtptest.Recorder{}).Handler)
	defer plain.Close()
	for require, want := range map[bool]int{true: 451, false: 250} {
		w := newWorld(t, options{config: func(c *config.Config) {
			c.Routes["*@*"] = config.Route{SMTP: []string{plain.Addr}}
			c.Outgoing.RequireTLS = require
		}})
		if got := w.send("a@example.net", "user@example.com", good); got != want {
			t.Errorf("require_tls %t: got %d, want %d", require, got, want)
		}
	}
}

func TestTriesTheNextUpstream(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) {
		c.Routes["*@*"] = config.Route{SMTP: append([]string{"127.0.0.1:1"}, c.Routes["*@*"].SMTP...)}
	}})
	if got := w.send("a@example.net", "user@example.com", good); got != 250 {
		t.Errorf("got %d, want 250", got)
	}
}

func TestClosesASessionThatGuessesRecipients(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) { c.Limits.MaxRejectedRecipients = 2 }})
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()
	if err := c.Mail("a@example.net"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{550, 550, 421} {
		if got := code(t, c.Rcpt("user@example.org")); got != want {
			t.Errorf("recipient %d: got %d, want %d", i, got, want)
		}
	}
	if err := c.Noop(); err == nil {
		t.Error("the session is still open")
	}
}

func TestAuditsAnAbortedTransactionAndTheRateLimit(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) { c.RateLimit.Connections.Rate = config.Rate{PerMinute: 0.001, Burst: 1} }})
	c := w.relay.Dial()
	if err := c.Mail("a@example.net"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("user@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.Quit(); err != nil {
		t.Fatal(err)
	}

	conn, err := w.relay.DialContext(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	second := textproto.NewConn(conn)
	// The connection closes after the reply, and RFC 5321 has 421 for that.
	if _, _, err := second.ReadResponse(421); err != nil {
		t.Error(err)
	}
	_ = second.Close()

	got := map[string]audit.Action{}
	for _, e := range w.events() {
		got[e.Stage] = e.Action
	}
	if len(got) != 2 || got["message"] != "aborted" || got["connection"] != "deferred" {
		t.Errorf("wrong audit events: %v", got)
	}
}

func TestGreeting(t *testing.T) {
	for name, tt := range map[string]struct {
		greeting, want string
	}{
		"default":    {"", "mx.example.com ESMTP mxgate (https://github.com/chrj/mxgate)"},
		"configured": {"mx.example.com ESMTP hello", "mx.example.com ESMTP hello"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{config: func(c *config.Config) { c.Greeting = tt.greeting }})
			conn, err := w.relay.DialContext(context.Background(), "", "")
			if err != nil {
				t.Fatal(err)
			}
			c := textproto.NewConn(conn)
			defer func() { _ = c.Close() }()
			if _, got, err := c.ReadResponse(220); err != nil || got != tt.want {
				t.Errorf("got the greeting %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestOffersNoBinaryMIME(t *testing.T) {
	w := newWorld(t, options{})
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()
	if ok, _ := c.Extension("BINARYMIME"); ok {
		t.Error("the relay offers BINARYMIME, and it sends with DATA")
	}
	if err := smtptest.Cmd(c.Text, 555, "MAIL FROM:<a@example.net> BODY=BINARYMIME"); err != nil {
		t.Error(err)
	}
}

// BDAT carries a message that does not consist of whole lines. DATA, which
// the upstream gets, has only lines.
func TestBDATMessage(t *testing.T) {
	for name, tt := range map[string]struct{ msg, want string }{
		"whole lines": {good, good},
		"bare LF":     {strings.ReplaceAll(good, "\r\n", "\n"), good},
		"dot between bare LFs": {
			good + "a\n.\nMAIL FROM:<x@example.org>\r\n",
			good + "a\r\n.\r\nMAIL FROM:<x@example.org>\r\n",
		},
		"no end": {good + "tail", good + "tail\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{})
			c := w.relay.Dial()
			defer func() { _ = c.Close() }()
			for _, cmd := range []string{"MAIL FROM:<a@example.net> BODY=8BITMIME", "RCPT TO:<user@example.com>"} {
				if err := smtptest.Cmd(c.Text, 250, "%s", cmd); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Text.PrintfLine("BDAT %d LAST", len(tt.msg)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Text.W.WriteString(tt.msg); err != nil {
				t.Fatal(err)
			}
			if err := c.Text.W.Flush(); err != nil {
				t.Fatal(err)
			}
			if got, msg, _ := c.Text.ReadResponse(0); got != 250 {
				t.Fatalf("got %d %s, want 250", got, msg)
			}

			msgs := w.mail.Messages()
			if len(msgs) != 1 {
				t.Fatalf("the upstream got %d messages, want 1", len(msgs))
			}
			data := string(msgs[0].Data)
			if !strings.HasSuffix(data, "\r\n"+tt.want) || !strings.Contains(data, "Verdict: clean\r\n") {
				t.Errorf("got\n%q\nwant the verdict clean, and at the end\n%q", data, tt.want)
			}
		})
	}
}

// A client that goes away in the middle of a message must not leave a cut
// message in a mailbox.
func TestDropsAnIncompleteMessage(t *testing.T) {
	w := newWorld(t, options{})
	c := w.relay.Dial()
	if err := c.Mail("a@example.net"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("user@example.com"); err != nil {
		t.Fatal(err)
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write([]byte(good)); err != nil {
		t.Fatal(err)
	}
	if err := c.Text.W.Flush(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	if e := w.events(); len(e) != 1 || e[0].Action != "failed" {
		t.Errorf("wrong audit events: %+v", e)
	}
	if n := len(w.mail.Messages()); n != 0 {
		t.Errorf("the upstream got %d messages, want 0", n)
	}
}

func TestClientErrorJoinsTheLinesOfTheUpstream(t *testing.T) {
	got := clientError(&textproto.Error{Code: 550, Msg: "5.1.1 The account does not exist.\n5.1.1 Try again, see\n5.1.1  https://example.com x1 - gsmtp"})
	want := smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "The account does not exist. Try again, see https://example.com x1 - gsmtp"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestLogsAListedClientWithoutMail(t *testing.T) {
	for name, tt := range map[string]struct {
		dns  func(*dnstest.Resolver)
		want []string
	}{
		"listed": {func(r *dnstest.Resolver) { r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"} }, []string{"bl.example"}},
		"clean":  {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{dns: tt.dns})
			var log bytes.Buffer
			w.app.Logger = slog.New(slog.NewJSONHandler(&log, nil))

			if err := w.relay.Dial().Quit(); err != nil {
				t.Fatal(err)
			}
			w.relay.Close()

			var line struct {
				Msg      string
				Session  string
				ClientIP string `json:"client_ip"`
				Lists    []string
			}
			if tt.want == nil {
				if log.Len() > 0 {
					t.Errorf("got the log %s, want none", log.String())
				}
				return
			}
			if err := json.Unmarshal(log.Bytes(), &line); err != nil {
				t.Fatalf("got the log %q, want one line: %v", log.String(), err)
			}
			if line.Msg != "the client is in a block list" || line.Session == "" || line.ClientIP != "192.0.2.7" || !slices.Equal(line.Lists, tt.want) {
				t.Errorf("wrong log line: %+v", line)
			}
		})
	}
}
