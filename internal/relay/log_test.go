package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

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

	type line struct{ Msg, Session string }
	var lines []line
	for dec := json.NewDecoder(&log); dec.More(); {
		var l line
		if err := dec.Decode(&l); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	if len(lines) != 2 || lines[0].Msg != "the client is in a block list" || lines[1].Msg != "tls handshake failed" {
		t.Fatalf("got the lines %+v, want one of the relay and one of the library", lines)
	}
	if lines[0].Session == "" || lines[1].Session != lines[0].Session {
		t.Errorf("got the sessions %q and %q, want the same one", lines[0].Session, lines[1].Session)
	}
}
