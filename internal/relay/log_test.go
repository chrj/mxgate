package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
)

// TestServerLogHoldsTheSession fails a TLS handshake for a client in a
// blocklist. The relay writes the line about the list, and the SMTP library
// writes the line about the handshake.
func TestServerLogHoldsTheSession(t *testing.T) {
	w := newWorld(t, options{dns: func(r *dnstest.Resolver) { r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"} }})
	var log bytes.Buffer
	w.app.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	w.relay.Config.Logger = w.app.Logger

	conn, err := w.relay.DialContext(t.Context(), "tcp", w.relay.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Each write waits for the reply to the one before it: the greeting, and
	// the 220 to STARTTLS.
	for _, line := range []string{"STARTTLS\r\n", "this is not a TLS handshake\r\n"} {
		if _, err := conn.Read(make([]byte, 512)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatal(err)
	}
	w.relay.Close()

	wantOneSession(t, &log, "the client is in a block list", "tls handshake failed")
}

// wantOneSession makes sure that log holds the messages want, in that order and
// with the same session.
func wantOneSession(t *testing.T, log *bytes.Buffer, want ...string) {
	t.Helper()
	var msgs []string
	sessions := map[string]bool{}
	for dec := json.NewDecoder(log); dec.More(); {
		var line struct{ Msg, Session string }
		if err := dec.Decode(&line); err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, line.Msg)
		sessions[line.Session] = true
	}
	if !slices.Equal(msgs, want) {
		t.Errorf("got the lines %q, want %q", msgs, want)
	}
	if len(sessions) != 1 || sessions[""] {
		t.Errorf("got the sessions %v, want one", sessions)
	}
}

func TestRelayLogHoldsTheSession(t *testing.T) {
	const noAuthor = "Subject: hello\r\n\r\nbody\r\n"
	refused := smtpd.Error{Code: 552, Message: "Too large"}

	for name, tt := range map[string]struct {
		fault  smtptest.Fault
		rspamd config.Action
		want   []string
	}{
		"start of the transaction": {
			smtptest.Fault{At: smtptest.AtConnect, Reply: refused}, config.Off,
			[]string{"the client is in a block list", "the destination did not take the transaction"},
		},
		"recipient": {
			smtptest.Fault{At: smtptest.AtRcpt, Reply: smtpd.ErrDropConnection}, config.Off,
			[]string{"the client is in a block list", "the session with the destination broke"},
		},
		"message": {
			smtptest.Fault{At: smtptest.AtMessage, Reply: refused}, config.Tag,
			[]string{
				"the client is in a block list",
				"the message has no author domain for DMARC",
				"rbl tagged",
				"the rspamd scan failed, the message passes without it",
				"the destination did not take the message",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{
				dns:    func(r *dnstest.Resolver) { r.IP["7.2.0.192.bl.example"] = []string{"127.0.0.2"} },
				faults: []smtptest.Fault{tt.fault},
				config: func(c *config.Config) {
					c.Filter.Rspamd.Action, c.Filter.Rspamd.URL = tt.rspamd, "http://127.0.0.1:1"
				},
			})
			var log bytes.Buffer
			w.app.Logger = slog.New(slog.NewJSONHandler(&log, nil))

			if got := w.send("a@example.net", "user@example.com", noAuthor); got < 400 {
				t.Fatalf("got %d, want an error", got)
			}
			w.relay.Close()
			wantOneSession(t, &log, tt.want...)
		})
	}
}
