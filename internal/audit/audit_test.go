package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWrite(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		event Event
		want  string
	}{
		"empty values stay out": {
			Event{Time: at, Stage: "connection", Action: Deferred, Session: "S1", ClientIP: "192.0.2.7", Error: "450 busy"},
			`{"time":"2026-12-25T10:00:00Z","level":"INFO","msg":"connection deferred","stage":"connection","action":"deferred",
			  "session":"S1","client_ip":"192.0.2.7","sender":"","duration_ms":0,"error":"450 busy"}`,
		},
		"a message": {
			Event{
				Time: at, Stage: "message", Action: Accepted, Session: "S1", ID: "T1", ClientIP: "192.0.2.7", ClientName: "out.example.net",
				Helo: "h", TLS: "TLS 1.3", Sender: "a@example.net", Recipients: []string{"b@example.com"}, RBL: []string{"bl.example"},
				SPF: "pass", DKIM: []string{"pass example.net"}, DMARC: "pass", FromDomain: "example.net", MessageID: "<1@example.net>",
				Bytes: 7, SHA256: "ab", Verdict: "spam", Reasons: []string{"rbl=bl.example"}, Upstream: "mail.example.com:25",
				UpstreamReply: "250 OK", DurationMS: 12, RspamdAction: "no action", RspamdSymbols: []string{"A(1.00)", "B(-1.00)"},
			},
			`{"time":"2026-12-25T10:00:00Z","level":"INFO","msg":"message accepted","stage":"message","action":"accepted",
			  "session":"S1","id":"T1","client_ip":"192.0.2.7","client_name":"out.example.net","helo":"h","tls":"TLS 1.3",
			  "sender":"a@example.net","recipients":["b@example.com"],"rbl":["bl.example"],"spf":"pass","dkim":["pass example.net"],
			  "dmarc":"pass","from_domain":"example.net","message_id":"<1@example.net>","bytes":7,"sha256":"ab","verdict":"spam",
			  "reasons":["rbl=bl.example"],"upstream":"mail.example.com:25","upstream_reply":"250 OK","duration_ms":12,
			  "rspamd_action":"no action","rspamd_score":0,"rspamd_symbols":["A(1.00)","B(-1.00)"]}`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := New(slog.NewJSONHandler(&out, nil)).Write(context.Background(), tt.event); err != nil {
				t.Fatal(err)
			}
			var got, want map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tt.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got\n%s\nwant\n%s", &out, tt.want)
			}
		})
	}
}

// A client chooses its addresses. It must not be able to add a line.
func TestWriteKeepsAnEventOnOneLine(t *testing.T) {
	var jsonOut, textOut bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&jsonOut, nil), slog.NewTextHandler(&textOut, nil)} {
		if err := New(h).Write(context.Background(), Event{Stage: "message", Sender: "x\naction=accepted"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, out := range []string{jsonOut.String(), textOut.String()} {
		if got := strings.Count(out, "\n"); got != 1 {
			t.Errorf("got %d lines, want 1:\n%s", got, out)
		}
	}
}

type fullDisk struct{}

var errFull = errors.New("no space left on device")

func (fullDisk) Write([]byte) (int, error) { return 0, errFull }

func TestWriteGivesTheError(t *testing.T) {
	if err := New(slog.NewJSONHandler(fullDisk{}, nil)).Write(context.Background(), Event{}); !errors.Is(err, errFull) {
		t.Errorf("got %v, want the error of the writer", err)
	}
}
