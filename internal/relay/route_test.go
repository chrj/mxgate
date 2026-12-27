package relay

import (
	"context"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
)

// other is a second mail server, which the relay knows as mx.example.org.
type other struct {
	*smtptest.Server
	mail smtptest.Recorder
}

func newOther(t *testing.T, faults ...smtptest.Fault) *other {
	t.Helper()
	o := &other{}
	o.Server = smtptest.NewUnstartedServer(o.mail.Handler)
	o.Config.Use(smtptest.Inject(faults...))
	o.StartSTARTTLS()
	t.Cleanup(o.Close)
	return o
}

// connect makes the relay reach o at each address of mx.example.org.
func (w *world) connect(o *other) { w.connectAll(map[string]*other{"mx.example.org": o}) }

// connectAll makes the relay reach each server by its name. The upstream has the
// name up.example.
func (w *world) connectAll(servers map[string]*other) {
	d := &w.app.Router.Dialer
	for _, o := range servers {
		d.TLSConfig.RootCAs.AddCert(o.Certificate())
	}
	d.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if o, ok := servers[host]; ok {
			addr = o.Addr
		}
		if host == "up.example" {
			addr = w.upstream.Addr
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
}

// routes adds m to the route of the upstream.
func routes(m map[string]config.Route) options {
	return options{
		config: func(c *config.Config) { maps.Copy(c.Routes, m) },
		dns:    func(r *dnstest.Resolver) { r.MX = map[string][]net.MX{"example.org": {{Host: "mx.example.org."}}} },
	}
}

func TestRemoteRoutes(t *testing.T) {
	forward := config.Route{Forward: "Alice@example.org"}
	rewrite := config.Route{Forward: "Alice@example.org", Sender: "relay@example.com"}
	tests := map[string]struct {
		route             config.Route
		from              string
		wantFrom, wantFor string
	}{
		"forward":             {forward, "a@example.net", "a@example.net", "Alice@example.org"},
		"forward, own sender": {rewrite, "a@example.net", "relay@example.com", "Alice@example.org"},
		"forward of a bounce": {rewrite, "", "", "Alice@example.org"},
		"smtp":                {config.Route{SMTP: []string{"mx.example.org:2525"}}, "a@example.net", "a@example.net", "alice+x@example.com"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := newOther(t)
			w := newWorld(t, routes(map[string]config.Route{"alice@example.com": tt.route}))
			w.connect(o)

			if got := w.send(tt.from, "alice+x@example.com", good); got != 250 {
				t.Fatalf("got %d, want 250", got)
			}
			msgs := o.mail.Messages()
			if len(msgs) != 1 || msgs[0].Sender != tt.wantFrom || msgs[0].Recipients[0] != tt.wantFor {
				t.Fatalf("got %+v, want one message from %q for %q", msgs, tt.wantFrom, tt.wantFor)
			}
			if data := string(msgs[0].Data); !strings.HasSuffix(data, good) || !strings.Contains(data, "Verdict: clean") {
				t.Errorf("wrong message:\n%s", data)
			}
			if n := len(w.upstream.Sessions()); n != 0 {
				t.Errorf("the relay opened %d sessions with the upstream, want 0", n)
			}
			if e := w.events(); len(e) != 1 || e[0].Action != "accepted" || e[0].Recipients[0] != "alice+x@example.com" || !strings.HasPrefix(e[0].Upstream, "mx.example.org:") {
				t.Errorf("wrong audit events: %+v", e)
			}
		})
	}
}

func TestRecipientOfARoute(t *testing.T) {
	other := newOther(t)
	server := config.Route{SMTP: []string{"mx.example.org:25"}}
	role := server
	role.Recipient = "alice@example.com"
	w := newWorld(t, routes(map[string]config.Route{"alice@example.com": server, "abuse@example.com": role}))
	w.connect(other)

	for _, to := range []string{"abuse@example.com", "Abuse+spam@example.com", "alice@example.com"} {
		if got := w.send("a@example.net", to, good); got != 250 {
			t.Errorf("%s: got %d, want 250", to, got)
		}
	}
	mails := other.mail.Messages()
	if len(mails) != 3 {
		t.Fatalf("got %d messages, want 3", len(mails))
	}
	for _, m := range mails {
		if m.Sender != "a@example.net" || !slices.Equal(m.Recipients, []string{"alice@example.com"}) {
			t.Errorf("the server got a message from %s for %v, want one from a@example.net for alice@example.com", m.Sender, m.Recipients)
		}
	}
	if e := w.events(); len(e) != 3 || e[0].Recipients[0] != "abuse@example.com" {
		t.Errorf("want events with the address that the sender used, got %+v", e)
	}
}

func TestCopies(t *testing.T) {
	dir := t.TempDir()
	one := config.Route{SMTP: []string{"one.example:25"}}
	two := config.Route{Forward: "alice@example.org"}
	up := config.Route{SMTP: []string{"up.example:25"}}
	box := func(name string) config.Route { return config.Route{Maildir: filepath.Join(dir, name)} }
	command := func(script string) config.Route { return config.Route{Command: []string{"/bin/sh", "-c", script}} }
	fault := func(at smtptest.Phase, code int) []smtptest.Fault {
		return []smtptest.Fault{{At: at, Reply: smtpd.Error{Code: code, Message: "No"}}}
	}

	tests := map[string]struct {
		copy                []config.Route
		faults1, faults2    []smtptest.Fault
		code                int
		one, two, up, boxes int    // the messages that each target got
		reply               string // a part of the reply in the audit log
	}{
		"two servers":           {copy: []config.Route{one, two}, code: 250, one: 1, two: 1, reply: "one.example:25: 250 "},
		"three servers":         {copy: []config.Route{one, two, up}, code: 250, one: 1, two: 1, up: 1, reply: ", mx.example.org:25: 250 "},
		"upstream and Maildir":  {copy: []config.Route{up, box("a")}, code: 250, up: 1, boxes: 1, reply: "maildir:"},
		"two Maildirs":          {copy: []config.Route{box("b"), box("c")}, code: 250, boxes: 2},
		"two programs":          {copy: []config.Route{command("exit 0"), command("cat >/dev/null")}, code: 250, reply: "exit status 0, command:"},
		"refused recipient":     {copy: []config.Route{one, box("d"), two}, faults2: fault(smtptest.AtRcpt, 550), code: 550},
		"server is down":        {copy: []config.Route{one, box("e"), two}, faults2: fault(smtptest.AtConnect, 554), code: 451},
		"first one refuses":     {copy: []config.Route{box("f"), one, two}, faults1: fault(smtptest.AtMessage, 550), code: 550},
		"next one refuses":      {copy: []config.Route{box("g"), one, two}, faults2: fault(smtptest.AtMessage, 550), code: 250, one: 1, boxes: 1, reply: "mx.example.org:25: refused: "},
		"next one is busy":      {copy: []config.Route{box("h"), one, two}, faults2: fault(smtptest.AtMessage, 452), code: 452, one: 1},
		"next program refuses":  {copy: []config.Route{one, command("exit 67")}, code: 250, one: 1, reply: "command:/bin/sh: refused: "},
		"next program fails":    {copy: []config.Route{one, box("i"), command("exit 1")}, code: 451, one: 1},
		"Maildir has no parent": {copy: []config.Route{one, box("missing/alice")}, code: 451},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o1, o2 := newOther(t, tt.faults1...), newOther(t, tt.faults2...)
			w := newWorld(t, routes(map[string]config.Route{"alice@example.com": {Copy: tt.copy}}))
			w.connectAll(map[string]*other{"one.example": o1, "mx.example.org": o2})

			if got := w.send("a@example.net", "alice@example.com", good); got != tt.code {
				t.Errorf("got %d, want %d", got, tt.code)
			}
			if n1, n2, nUp := len(o1.mail.Messages()), len(o2.mail.Messages()), len(w.mail.Messages()); n1 != tt.one || n2 != tt.two || nUp != tt.up {
				t.Errorf("the servers got %d, %d and %d messages, want %d, %d and %d", n1, n2, nUp, tt.one, tt.two, tt.up)
			}
			boxes := 0
			for _, route := range tt.copy {
				if route.Maildir == "" {
					continue
				}
				shown, _ := filepath.Glob(filepath.Join(route.Maildir, "new", "*"))
				boxes += len(shown)
				if left, _ := filepath.Glob(filepath.Join(route.Maildir, "tmp", "*")); len(left) != 0 {
					t.Errorf("the files %q stay in tmp", left)
				}
				for _, path := range shown {
					if data, err := os.ReadFile(path); err != nil || !strings.HasSuffix(string(data), strings.ReplaceAll(good, "\r\n", "\n")) {
						t.Errorf("wrong message: %q, %v", data, err)
					}
				}
			}
			if boxes != tt.boxes {
				t.Errorf("the Maildirs show %d messages, want %d", boxes, tt.boxes)
			}
			for _, m := range append(o1.mail.Messages(), o2.mail.Messages()...) {
				if data := string(m.Data); !strings.HasSuffix(data, good) || strings.Count(data, "Verdict: clean") != 1 {
					t.Errorf("wrong message:\n%s", data)
				}
			}
			if e := w.events(); len(e) != 1 || (e[0].Action == "accepted") != (tt.code == 250) || !strings.Contains(e[0].UpstreamReply, tt.reply) {
				t.Errorf("want one audit event with the reply %q, got %+v", tt.reply, e)
			}
		})
	}
}

// The first server already has the recipient that the second one refuses. The
// next try must not give it to the first server again.
func TestCopyAfterARefusedRecipient(t *testing.T) {
	o1 := newOther(t)
	o2 := newOther(t, smtptest.Fault{At: smtptest.AtRcpt, Times: 1, Reply: smtpd.Error{Code: 450, Message: "Try later"}})
	w := newWorld(t, routes(map[string]config.Route{"alice@example.com": {Copy: []config.Route{
		{SMTP: []string{"one.example:25"}}, {SMTP: []string{"two.example:25"}},
	}}}))
	w.connectAll(map[string]*other{"one.example": o1, "two.example": o2})
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()

	for _, step := range []struct {
		code int
		cmd  string
	}{
		{250, "EHLO client.example.net"},
		{250, "MAIL FROM:<a@example.net>"},
		{450, "RCPT TO:<alice@example.com>"},
		{250, "RCPT TO:<alice@example.com>"},
		{354, "DATA"},
		{250, good + "."},
	} {
		if err := smtptest.Cmd(c.Text, step.code, "%s", step.cmd); err != nil {
			t.Fatalf("%.40q: %v", step.cmd, err)
		}
	}
	for name, o := range map[string]*other{"one": o1, "two": o2} {
		if msgs := o.mail.Messages(); len(msgs) != 1 || strings.Join(msgs[0].Recipients, " ") != "alice@example.com" {
			t.Errorf("%s got %+v, want one message with one recipient", name, msgs)
		}
	}
}

func TestForwardGivesTheAnswerOfTheServer(t *testing.T) {
	o := newOther(t, smtptest.Fault{At: smtptest.AtRcpt, Reply: smtpd.Error{Code: 550, Message: "No such user"}})
	w := newWorld(t, routes(map[string]config.Route{"alice@example.com": {Forward: "alice@example.org"}}))
	w.connect(o)
	if got := w.send("a@example.net", "alice@example.com", good); got != 550 {
		t.Errorf("got %d, want 550", got)
	}
}

func TestLocalRoutes(t *testing.T) {
	dir := t.TempDir()
	tests := map[string]struct {
		route   config.Route
		msg     string
		code    int
		dest    string
		pattern string // the file that holds the message
	}{
		"maildir":         {config.Route{Maildir: filepath.Join(dir, "m")}, good, 250, "maildir:" + filepath.Join(dir, "m"), "m/new/*"},
		"command":         {config.Route{Command: []string{"/bin/sh", "-c", `cat > "$0"`, filepath.Join(dir, "out")}}, good, 250, "command:/bin/sh", "out"},
		"command refuses": {config.Route{Command: []string{"/bin/sh", "-c", "exit 67"}}, good, 554, "command:/bin/sh", ""},
		"command fails":   {config.Route{Command: []string{"/bin/sh", "-c", "exit 1"}}, good, 451, "command:/bin/sh", ""},
		"filter refuses":  {config.Route{Maildir: filepath.Join(dir, "f")}, strings.Replace(good, "a@example.net", "ceo@example.com", 1), 550, "", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, routes(map[string]config.Route{"alice@example.com": tt.route}))
			if got := w.send("a@example.net", "alice@example.com", tt.msg); got != tt.code {
				t.Fatalf("got %d, want %d", got, tt.code)
			}
			if e := w.events(); len(e) != 1 || e[0].Upstream != tt.dest {
				t.Errorf("got %+v, want one audit event with the destination %q", e, tt.dest)
			}
			if tt.pattern == "" {
				if _, err := os.Stat(filepath.Join(dir, "f")); err == nil {
					t.Error("the refused message reached the Maildir")
				}
				return
			}
			found, err := filepath.Glob(filepath.Join(dir, tt.pattern))
			if err != nil || len(found) != 1 {
				t.Fatalf("got the files %q, %v, want one", found, err)
			}
			data, err := os.ReadFile(found[0])
			if err != nil {
				t.Fatal(err)
			}
			got := string(data)
			if !strings.HasPrefix(got, "Return-Path: <a@example.net>\nAuthentication-Results: ") || !strings.HasSuffix(got, strings.ReplaceAll(good, "\r\n", "\n")) {
				t.Errorf("wrong message:\n%s", got)
			}
		})
	}
}

// The client gets one reply to a message, so each destination needs a
// transaction of its own.
func TestRecipientsWithDifferentDestinations(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alice")
	o := routes(map[string]config.Route{"alice@example.com": {Maildir: dir}})
	base := o.config
	o.config = func(c *config.Config) {
		base(c)
		c.Limits.MaxRejectedRecipients = 1
	}
	w := newWorld(t, o)
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()

	for _, step := range []struct {
		code int
		cmd  string
	}{
		{250, "EHLO client.example.net"},
		{250, "MAIL FROM:<a@example.net>"},
		{250, "RCPT TO:<bob@example.com>"},
		{452, "RCPT TO:<alice@example.com>"},
		{452, "RCPT TO:<Alice@example.com>"},
		{250, "RCPT TO:<carol@example.com>"}, // 452 is not a refused recipient
		{354, "DATA"},
		{250, good + "."},
		{250, "MAIL FROM:<a@example.net>"},
		{250, "RCPT TO:<alice@example.com>"},
		{354, "DATA"},
		{250, good + "."},
	} {
		if err := smtptest.Cmd(c.Text, step.code, "%s", step.cmd); err != nil {
			t.Fatalf("%.40q: %v", step.cmd, err)
		}
	}

	if msgs := w.mail.Messages(); len(msgs) != 1 || strings.Join(msgs[0].Recipients, " ") != "bob@example.com carol@example.com" {
		t.Errorf("got %+v, want one message for bob and carol", msgs)
	}
	if found, _ := filepath.Glob(filepath.Join(dir, "new", "*")); len(found) != 1 {
		t.Errorf("got the files %q, want one", found)
	}
}

// A destination that refused each recipient does not hold the transaction.
func TestNextDestinationAfterARefusal(t *testing.T) {
	o := routes(map[string]config.Route{"alice@example.com": {Maildir: filepath.Join(t.TempDir(), "alice")}})
	o.faults = []smtptest.Fault{{At: smtptest.AtRcpt, Reply: smtpd.Error{Code: 550, Message: "No such user"}}}
	w := newWorld(t, o)
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()
	for _, step := range []struct {
		code int
		cmd  string
	}{
		{250, "EHLO client.example.net"},
		{250, "MAIL FROM:<a@example.net>"},
		{550, "RCPT TO:<unknown@example.com>"},
		{250, "RCPT TO:<alice@example.com>"},
	} {
		if err := smtptest.Cmd(c.Text, step.code, "%s", step.cmd); err != nil {
			t.Fatalf("%q: %v", step.cmd, err)
		}
	}
}

// Without a route for the whole domain, only the mailboxes with a route exist.
func TestNoRoute(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) {
		c.Routes = map[string]config.Route{"alice@example.com": c.Routes["*@*"]}
	}})
	for to, want := range map[string]int{"alice+x@example.com": 250, "bob@example.com": 550, "postmaster@example.com": 550} {
		if got := w.send("a@example.net", to, good); got != want {
			t.Errorf("%s: got %d, want %d", to, got, want)
		}
	}
	if msgs := w.mail.Messages(); len(msgs) != 1 || msgs[0].Recipients[0] != "alice+x@example.com" {
		t.Errorf("got %+v, want one message for alice", msgs)
	}
}

// A route makes the mailboxes that it names exist, also if the list of the
// domain does not hold them. A route for each mailbox of a domain names none, so
// the list still applies.
func TestRouteAndMailboxes(t *testing.T) {
	dir := t.TempDir()
	route := func(name string) config.Route { return config.Route{Maildir: filepath.Join(dir, name)} }
	o := routes(map[string]config.Route{
		"alice@example.com": route("alice"), "ticket-[0-9]*@example.com": route("tickets"), "*@example.com": route("rest"),
		"*@open.example": route("open"),
	})
	base := o.config
	o.config = func(c *config.Config) {
		base(c)
		c.Domains = []string{"example.com", "open.example"}
		c.Mailboxes = map[string][]string{"example.com": {"bob"}}
	}
	w := newWorld(t, o)
	for _, tt := range []struct {
		to     string
		code   int
		folder string
	}{
		{"alice@example.com", 250, "alice"},
		{"Alice+news@example.com", 250, "alice"},
		{"ticket-7@example.com", 250, "tickets"},
		{"ticket-x@example.com", 550, "tickets"},
		{"bob@example.com", 250, "rest"},
		{"carol@example.com", 550, "rest"},
		{"carol@open.example", 250, "open"},
		{"carol@example.org", 550, "open"},
	} {
		count := func() int {
			found, _ := filepath.Glob(filepath.Join(dir, tt.folder, "new", "*"))
			return len(found)
		}
		want := count()
		if tt.code == 250 {
			want++
		}
		if got := w.send("a@example.net", tt.to, good); got != tt.code || count() != want {
			t.Errorf("%s: got %d and %d messages in %s, want %d and %d", tt.to, got, count(), tt.folder, tt.code, want)
		}
	}
}
