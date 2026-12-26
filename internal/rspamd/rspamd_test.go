package rspamd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const body = "Subject: hi\r\n\r\nbody\r\n"

func message() Message {
	return Message{
		ID: "T1", ClientIP: netip.MustParseAddr("192.0.2.7"), ClientName: "out.example.net", Helo: "mail.example.net",
		Sender: "a@example.net", Recipients: []string{"b@example.com", "c@example.com"},
		Body: strings.NewReader(body), Size: int64(len(body)),
	}
}

func TestScanSendsTheMessageAndTheSession(t *testing.T) {
	var got *http.Request
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"action": "no action"}`)
	}))
	defer srv.Close()

	// A slash at the end of the URL is good too.
	if _, err := (Client{URL: srv.URL + "/", Timeout: 5 * time.Second}).Scan(context.Background(), message()); err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.URL.Path != "/checkv2" || got.ContentLength != int64(len(body)) || string(gotBody) != body {
		t.Errorf("got %s %s with %d bytes: %q", got.Method, got.URL.Path, got.ContentLength, gotBody)
	}
	for name, want := range map[string][]string{
		"Queue-Id": {"T1"},
		"Ip":       {"192.0.2.7"},
		"Hostname": {"out.example.net"},
		"Helo":     {"mail.example.net"},
		"From":     {"<a@example.net>"},
		"Rcpt":     {"<b@example.com>", "<c@example.com>"},
	} {
		if !reflect.DeepEqual(got.Header.Values(name), want) {
			t.Errorf("%s: got %q, want %q", name, got.Header.Values(name), want)
		}
	}
}

// The client chooses its HELO name and the addresses. No value can stop the
// scan or add a header.
func TestScanBoundsTheValuesOfTheClient(t *testing.T) {
	tests := map[string]struct{ value, want string }{
		"control characters": {"x\x01\r\nFile: /etc/hostname", "x???File: /etc/hostname"},
		"invalid UTF-8":      {"a\xffb", "a?b"},
		"not printable":      {"a\u202eb\u0085c", "a?b?c"},
		"Unicode":            {"bücher.example", "bücher.example"},
		"long":               {strings.Repeat("x", 60000), strings.Repeat("x", 320)},
		"long invalid UTF-8": {strings.Repeat("\xff", 30000), strings.Repeat("?", 320)},
		"long Unicode":       {"x" + strings.Repeat("é", 30000), "x" + strings.Repeat("é", 159)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var got http.Header
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header
				_, _ = io.WriteString(w, `{"action": "reject"}`)
			}))
			defer srv.Close()

			m := message()
			m.Helo, m.ClientName, m.Sender, m.Recipients = tt.value, tt.value, tt.value, []string{tt.value}
			res, err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Scan(context.Background(), m)
			if err != nil || res.Action != "reject" {
				t.Fatalf("got %+v, %v, want the action reject", res, err)
			}
			for name, want := range map[string]string{
				"Helo": tt.want, "Hostname": tt.want, "From": "<" + tt.want + ">", "Rcpt": "<" + tt.want + ">", "File": "",
			} {
				if got.Get(name) != want {
					t.Errorf("%s: got %d bytes %.80q, want %d bytes %.80q", name, len(got.Get(name)), got.Get(name), len(want), want)
				}
			}
		})
	}
}

func TestScanBoundsTheNumberOfRecipients(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Values("Rcpt")
		_, _ = io.WriteString(w, `{"action": "reject"}`)
	}))
	defer srv.Close()

	m := message()
	m.Recipients = slices.Repeat([]string{"b@example.com"}, 1000)
	if _, err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Scan(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if len(got) != 100 {
		t.Errorf("rspamd got %d recipients, want 100", len(got))
	}
}

func TestScanDoesNotFollowARedirect(t *testing.T) {
	followed := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		_, _ = io.WriteString(w, `{"action": "no action"}`)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	_, err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Scan(context.Background(), message())
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("got %v, want an error with 307", err)
	}
	if followed {
		t.Error("the client followed the redirect")
	}
}

func TestScanReadsTheReply(t *testing.T) {
	tests := map[string]struct {
		status  int
		reply   string
		want    Result
		wantErr string
	}{
		"spam": {200, `{"is_skipped": false, "score": 7.5, "required_score": 15.0, "action": "add header", "symbols": {
			"URL_BAD": {"name": "URL_BAD", "score": 8, "options": ["example.org"]}, "DKIM_OK": {"score": -0.5}, "GTUBE": {"score": 0}}}`,
			Result{Action: "add header", Score: 7.5, Symbols: []string{"DKIM_OK(-0.50)", "GTUBE(0.00)", "URL_BAD(8.00)"}}, ""},
		"clean":         {200, `{"action": "no action", "score": 0}`, Result{Action: "no action"}, ""},
		"no action":     {200, `{}`, Result{}, "no action"},
		"no JSON":       {200, `pong`, Result{}, "read the reply"},
		"error status":  {403, `{"action": "reject"}`, Result{}, "403"},
		"reply too big": {200, `{"action": "` + strings.Repeat("x", 9<<20) + `"}`, Result{}, "more than"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.reply)
			}))
			defer srv.Close()

			got, err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Scan(context.Background(), message())
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("got %v, want an error with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, %v, want %+v", got, err, tt.want)
			}
		})
	}
}

func TestScanStopsAfterTheTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	if _, err := (Client{URL: srv.URL, Timeout: 50 * time.Millisecond}).Scan(context.Background(), message()); err == nil {
		t.Error("got no error from a server that does not answer")
	}
}

func TestPing(t *testing.T) {
	tests := map[string]struct {
		status  int
		reply   string
		wantErr string
	}{
		"rspamd":          {200, "pong\r\n", ""},
		"another service": {200, "<html>welcome</html>", "pong"},
		"error status":    {404, "pong\r\n", "404"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var path string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path = r.URL.Path
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.reply)
			}))
			defer srv.Close()

			err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Ping(context.Background())
			if tt.wantErr == "" && err != nil {
				t.Errorf("got %v, want no error", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("got %v, want an error with %q", err, tt.wantErr)
			}
			if path != "/ping" {
				t.Errorf("got the path %q, want /ping", path)
			}
		})
	}
}

func TestPingWithoutAServer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Ping(context.Background()); err == nil {
		t.Error("got no error from a server that is down")
	}
}
