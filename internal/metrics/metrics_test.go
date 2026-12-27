package metrics

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
)

func scrape(t *testing.T, s *Set) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("got the status %d: %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func TestSetStartsAtZero(t *testing.T) {
	body := scrape(t, New("v1.2.3"))
	for _, want := range []string{
		`mxgate_build_info{version="v1.2.3"} 1`,
		`mxgate_connections_total{result="over_limit"} 0`,
		`mxgate_connections_open 0`,
		`mxgate_messages_total{action="accepted"} 0`,
		`mxgate_recipients_total{action="rejected"} 0`,
		`mxgate_audit_events_lost_total 0`,
		`process_cpu_seconds_total `,
		`go_goroutines `,
	} {
		if !strings.Contains(body, "\n"+want) {
			t.Errorf("%q is missing in:\n%s", want, body)
		}
	}
}

func TestUpstreamOutcome(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"success":            {nil, "ok"},
		"permanent reply":    {fmt.Errorf("send: %w", &textproto.Error{Code: 550}), "rejected"},
		"temporary reply":    {fmt.Errorf("send: %w", &textproto.Error{Code: 451}), "deferred"},
		"permanent, program": {fmt.Errorf("run: %w", smtpd.Error{Code: 554}), "rejected"},
		"temporary, Maildir": {fmt.Errorf("write: %w", smtpd.Error{Code: 451}), "deferred"},
		"no answer":          {errors.New("connection reset"), "error"},
		"unexpected reply":   {&textproto.Error{Code: 250}, "error"},
	} {
		t.Run(name, func(t *testing.T) {
			s := New("test")
			s.Upstream("mail.example.com:25", Rcpt, time.Now().Add(-2*time.Second), tt.err)
			body := scrape(t, s)
			for _, want := range []string{
				`mxgate_upstream_duration_seconds_bucket{operation="rcpt",outcome="` + tt.want + `",upstream="mail.example.com:25",le="1"} 0`,
				`mxgate_upstream_duration_seconds_bucket{operation="rcpt",outcome="` + tt.want + `",upstream="mail.example.com:25",le="5"} 1`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("%q is missing", want)
				}
			}
		})
	}
}

func TestNilSetCountsNothing(t *testing.T) {
	var s *Set
	s.Connection(Accepted)
	s.Open(1)
	s.Recipient("accepted")
	s.Message("accepted")
	s.Received(1)
	s.Processed(time.Now())
	s.Filter("spf", "tag")
	s.Check("spf", time.Now(), "pass")
	s.Upstream("mail.example.com:25", Mail, time.Now(), nil)
	s.ClientTLS(nil)
	s.UpstreamTLS("mail.example.com:25", nil)
	s.AuditLost()
}
