package rspamd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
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

// The client chooses its HELO name. No name can stop the scan or add a header.
func TestScanWithAControlCharacterInTheHELOName(t *testing.T) {
	var helo, file string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		helo, file = r.Header.Get("Helo"), r.Header.Get("File")
		_, _ = io.WriteString(w, `{"action": "reject"}`)
	}))
	defer srv.Close()

	m := message()
	m.Helo = "x\x01\r\nFile: /etc/hostname"
	res, err := (Client{URL: srv.URL, Timeout: 5 * time.Second}).Scan(context.Background(), m)
	if err != nil || res.Action != "reject" {
		t.Fatalf("got %+v, %v, want the action reject", res, err)
	}
	if helo != "x???File: /etc/hostname" || file != "" {
		t.Errorf("got the HELO name %q and the file %q", helo, file)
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	c := Client{URL: srv.URL, Timeout: 5 * time.Second}
	if err := c.Ping(context.Background()); err != nil {
		t.Errorf("got %v from a server that answers", err)
	}
	srv.Close()
	if err := c.Ping(context.Background()); err == nil {
		t.Error("got no error from a server that is down")
	}
}
