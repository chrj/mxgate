package relay

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/smtp"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/chrj/mxgate/internal/audit"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
)

// blocklists returns a relay with these lists. The client is in bl.example and
// in dul.example, and not in clean.example. Mail for abuse@example.com has the
// policy.
func blocklists(lists map[string]config.Blocklist, policy map[string]config.Action) options {
	return options{
		config: func(c *config.Config) {
			c.Filter.RBL = config.RBL{Lists: lists, Policies: map[string]map[string]config.Action{"abuse": policy}}
			c.Routes["abuse@example.com"] = config.Route{SMTP: c.Routes["*@*"].SMTP, RBL: "abuse"}
		},
		dns: func(r *dnstest.Resolver) {
			r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"}
			r.IP["7.2.0.192.dul.example"] = []string{"127.0.0.10"}
		},
	}
}

func TestBlocklists(t *testing.T) {
	const user, abuse = "user@example.com", "abuse@example.com"
	type lists = map[string]config.Blocklist
	type policy = map[string]config.Action
	reject := func(stage config.Stage) config.Blocklist {
		return config.Blocklist{Action: config.Reject, Stage: stage}
	}
	tag := config.Blocklist{Action: config.Tag, Stage: config.AtRcpt}
	off := config.Blocklist{Action: config.Off, Stage: config.AtRcpt}

	// verdict is the one of the message, or empty if the relay refuses it at
	// stage. reply is a part of the error.
	tests := map[string]struct {
		lists   lists
		policy  policy
		to      string
		verdict string
		stage   string
		reply   string
	}{
		"tag":                     {lists: lists{"bl.example": tag}, to: user, verdict: "spam (rbl=bl.example)"},
		"two tags":                {lists: lists{"dul.example": tag, "bl.example": tag}, to: user, verdict: "spam (rbl=bl.example, rbl=dul.example)"},
		"off":                     {lists: lists{"bl.example": off}, to: user, verdict: "clean"},
		"not listed":              {lists: lists{"clean.example": reject(config.AtHelo)}, to: user, verdict: "clean"},
		"refuse at MAIL":          {lists: lists{"bl.example": reject(config.AtMail)}, to: user, stage: "sender", reply: "listed in bl.example,"},
		"refuse at RCPT":          {lists: lists{"bl.example": reject(config.AtRcpt)}, to: user, stage: "recipient", reply: "listed in bl.example,"},
		"refuse at DATA":          {lists: lists{"bl.example": reject(config.AtData)}, to: user, stage: "message", reply: "listed in bl.example,"},
		"reject wins over tag":    {lists: lists{"bl.example": tag, "dul.example": reject(config.AtRcpt)}, to: user, stage: "recipient", reply: "listed in dul.example,"},
		"policy tags":             {lists: lists{"bl.example": reject(config.AtRcpt)}, policy: policy{"bl.example": config.Tag}, to: abuse, verdict: "spam (rbl=bl.example)"},
		"policy tags at DATA":     {lists: lists{"bl.example": reject(config.AtData)}, policy: policy{"bl.example": config.Tag}, to: abuse, verdict: "spam (rbl=bl.example)"},
		"policy off":              {lists: lists{"bl.example": reject(config.AtRcpt)}, policy: policy{"bl.example": config.Off}, to: abuse, verdict: "clean"},
		"policy refuses":          {lists: lists{"bl.example": off}, policy: policy{"bl.example": config.Reject}, to: abuse, stage: "recipient", reply: "listed in bl.example,"},
		"policy with a tag":       {lists: lists{"bl.example": reject(config.AtRcpt)}, policy: policy{"bl.example": config.Off}, to: "abuse+x@example.com", verdict: "clean"},
		"policy of another route": {lists: lists{"bl.example": reject(config.AtRcpt)}, policy: policy{"bl.example": config.Off}, to: user, stage: "recipient", reply: "listed in bl.example,"},
		"policy without the list": {
			lists: lists{"bl.example": tag, "dul.example": reject(config.AtRcpt)}, policy: policy{"bl.example": config.Off},
			to: abuse, stage: "recipient", reply: "listed in dul.example,",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, blocklists(tt.lists, tt.policy))
			got, want := w.send("a@example.net", tt.to, good), 250
			if tt.verdict == "" {
				want = 554
			}
			if got != want {
				t.Fatalf("got %d, want %d", got, want)
			}

			msgs, events := w.mail.Messages(), w.events()
			if tt.verdict != "" {
				if len(msgs) != 1 || !strings.Contains(string(msgs[0].Data), "X-MXGate-Verdict: "+tt.verdict+"\r\n") {
					t.Errorf("got %+v, want one message with the verdict %s", msgs, tt.verdict)
				}
				return
			}
			if len(msgs) != 0 {
				t.Errorf("the upstream got %d messages, want 0", len(msgs))
			}
			if len(events) == 0 || events[0].Stage != tt.stage || events[0].Action != audit.Rejected || !strings.Contains(events[0].Error, tt.reply) {
				t.Errorf("got the audit events %+v, want %s rejected with %q", events, tt.stage, tt.reply)
			}
		})
	}
}

// A message has one verdict and one reply, so its recipients must agree on both.
func TestBlocklistPoliciesInOneTransaction(t *testing.T) {
	list := func(action config.Action, stage config.Stage) map[string]config.Blocklist {
		return map[string]config.Blocklist{"bl.example": {Action: action, Stage: stage}}
	}
	tests := map[string]struct {
		lists  map[string]config.Blocklist
		policy config.Action
		dns    func(*dnstest.Resolver)
		want   []int // the replies for user, abuse and bob
	}{
		"same result":          {lists: list(config.Tag, config.AtRcpt), policy: config.Tag, want: []int{250, 250, 250}},
		"tag and off":          {lists: list(config.Tag, config.AtRcpt), policy: config.Off, want: []int{250, 452, 250}},
		"reject later and tag": {lists: list(config.Reject, config.AtData), policy: config.Tag, want: []int{250, 452, 250}},
		"reject now and tag":   {lists: list(config.Reject, config.AtRcpt), policy: config.Tag, want: []int{554, 250, 554}},
		"client not listed": {
			lists: list(config.Tag, config.AtRcpt), policy: config.Off,
			dns: func(r *dnstest.Resolver) { delete(r.IP, "7.2.0.192.bl.example") }, want: []int{250, 250, 250},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := blocklists(tt.lists, map[string]config.Action{"bl.example": tt.policy})
			listed := o.dns
			o.dns = func(r *dnstest.Resolver) {
				listed(r)
				if tt.dns != nil {
					tt.dns(r)
				}
			}
			w := newWorld(t, o)
			c := w.relay.Dial()
			defer func() { _ = c.Close() }()
			if err := c.Mail("a@example.net"); err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, to := range []string{"user@example.com", "abuse@example.com", "bob@example.com"} {
				got = append(got, code(t, c.Rcpt(to)))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got the replies %v, want %v", got, tt.want)
			}
		})
	}
}

// dial opens a session without STARTTLS, so that the test sees the reply to HELO.
func (w *world) dial() *smtp.Client {
	w.t.Helper()
	conn, err := w.relay.DialContext(w.t.Context(), "", "")
	if err != nil {
		w.t.Fatal(err)
	}
	c, err := smtp.NewClient(conn, w.relay.Host)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestBlocklistsBeforeTheRecipient(t *testing.T) {
	hello := func(c *smtp.Client) error {
		if err := c.Text.PrintfLine("HELO out.example.net"); err != nil {
			return err
		}
		_, _, err := c.Text.ReadResponse(250)
		return err
	}
	mail := func(c *smtp.Client) error { return c.Mail("a@example.net") }
	tests := map[string]struct {
		lists map[string]config.Blocklist
		send  func(*smtp.Client) error
		want  []int // the replies to the same command
		stage string
	}{
		"HELO": {map[string]config.Blocklist{"bl.example": {Action: config.Reject, Stage: config.AtHelo}}, hello, []int{554, 554, 421}, "helo"},
		"MAIL": {map[string]config.Blocklist{"bl.example": {Action: config.Reject, Stage: config.AtMail}}, mail, []int{554, 554, 421}, "sender"},
		"the first stage wins": {map[string]config.Blocklist{
			"bl.example":  {Action: config.Reject, Stage: config.AtData},
			"dul.example": {Action: config.Reject, Stage: config.AtHelo},
		}, hello, []int{554}, "helo"},
		"tag at HELO": {map[string]config.Blocklist{"bl.example": {Action: config.Tag, Stage: config.AtHelo}}, hello, []int{250}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := blocklists(tt.lists, nil)
			setLists := o.config
			o.config = func(c *config.Config) {
				setLists(c)
				c.Limits.MaxRejectedRecipients = 2
			}
			w := newWorld(t, o)
			c := w.dial()
			for i, want := range tt.want {
				if got := code(t, tt.send(c)); got != want {
					t.Fatalf("command %d: got %d, want %d", i+1, got, want)
				}
			}
			if tt.want[len(tt.want)-1] == 421 {
				if err := c.Noop(); err == nil {
					t.Error("the session is still open after the reply 421")
				}
			}
			if n := len(w.upstream.Sessions()); n != 0 {
				t.Errorf("the relay opened %d sessions with the upstream, want 0", n)
			}
			_ = c.Close() // events waits for the end of the session
			events := w.events()
			if tt.stage == "" {
				if len(events) != 0 {
					t.Errorf("got the audit events %+v, want none", events)
				}
				return
			}
			if len(events) != len(tt.want) || events[0].Stage != tt.stage || events[0].Action != audit.Rejected {
				t.Errorf("got the audit events %+v, want %d at the stage %s", events, len(tt.want), tt.stage)
			}
		})
	}
}

// Each line of the log about a refusal or a tag holds what the relay knows at
// that stage.
func TestBlocklistsLog(t *testing.T) {
	const refused, tagged = "rbl refusal", "rbl tagged"
	type line struct {
		Msg        string
		Session    string
		ID         string
		ClientIP   string `json:"client_ip"`
		Helo       string
		Stage      string
		Sender     string
		Recipients []string
		Lists      []string
	}
	list := []string{"bl.example"}
	user := []string{"user@example.com"}
	tests := map[string]struct {
		list config.Blocklist
		want line
	}{
		"HELO": {config.Blocklist{Action: config.Reject, Stage: config.AtHelo}, line{Msg: refused, Stage: "helo", Lists: list}},
		"MAIL": {config.Blocklist{Action: config.Reject, Stage: config.AtMail}, line{Msg: refused, Stage: "mail", Sender: "a@example.net", Lists: list}},
		"RCPT": {config.Blocklist{Action: config.Reject, Stage: config.AtRcpt}, line{Msg: refused, Stage: "rcpt", Sender: "a@example.net", Recipients: user, Lists: list}},
		"DATA": {config.Blocklist{Action: config.Reject, Stage: config.AtData}, line{Msg: refused, Stage: "data", Sender: "a@example.net", Recipients: user, Lists: list}},
		"tag":  {config.Blocklist{Action: config.Tag, Stage: config.AtRcpt}, line{Msg: tagged, Stage: "data", Sender: "a@example.net", Recipients: user, Lists: list}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// The client is also in dul.example, which does nothing here.
			w := newWorld(t, blocklists(map[string]config.Blocklist{
				"bl.example":  tt.list,
				"dul.example": {Action: config.Off, Stage: config.AtRcpt},
			}, map[string]config.Action{"dul.example": config.Tag}))
			var log bytes.Buffer
			w.app.Logger = slog.New(slog.NewJSONHandler(&log, nil))

			c := w.dial()
			// The server answers each command, also after a refusal.
			for _, command := range []string{"HELO out.example.net", "MAIL FROM:<a@example.net>", "RCPT TO:<user@example.com>", "DATA", good + ".", "QUIT"} {
				if err := c.Text.PrintfLine("%s", command); err != nil {
					t.Fatal(err)
				}
				reply, _, err := c.Text.ReadResponse(0)
				if err != nil {
					t.Fatal(err)
				}
				if reply >= 400 {
					break
				}
			}
			_ = c.Close()
			w.relay.Close()

			var got []line
			for dec := json.NewDecoder(&log); dec.More(); {
				var l line
				if err := dec.Decode(&l); err != nil {
					t.Fatal(err)
				}
				if l.Msg == refused || l.Msg == tagged {
					got = append(got, l)
				}
			}
			if len(got) != 1 {
				t.Fatalf("got %d lines, want 1: %+v", len(got), got)
			}
			if got[0].Session == "" || (got[0].ID == "") != (tt.want.Sender == "") {
				t.Errorf("got the session %q and the ID %q", got[0].Session, got[0].ID)
			}
			tt.want.Session, tt.want.ID = got[0].Session, got[0].ID
			tt.want.ClientIP, tt.want.Helo = "192.0.2.7", "out.example.net"
			if !reflect.DeepEqual(got[0], tt.want) {
				t.Errorf("got the line %+v, want %+v", got[0], tt.want)
			}
		})
	}
}
