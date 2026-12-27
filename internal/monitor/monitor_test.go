package monitor

import (
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrj/mxgate/internal/metrics"
)

func TestServer(t *testing.T) {
	ok := func() error { return nil }
	notReady := func() error { return errors.New("the disk is full") }

	for name, tt := range map[string]struct {
		ready        func() error
		method, path string
		code         int
		body         string
	}{
		"live":                {ok, "GET", "/livez", 200, "ok\n"},
		"live, but not ready": {notReady, "GET", "/livez", 200, "ok\n"},
		"ready":               {ok, "GET", "/readyz", 200, "ok\n"},
		"not ready":           {notReady, "GET", "/readyz", 503, "not ready: the disk is full\n"},
		"metrics":             {ok, "GET", "/metrics", 200, "mxgate_connections_open 0\n"},
		"other path":          {ok, "GET", "/", 404, ""},
		"other method":        {ok, "POST", "/readyz", 405, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := NewServer(tt.ready, metrics.New("test"), slog.New(slog.DiscardHandler))
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, nil))
			if rec.Code != tt.code || !strings.Contains(rec.Body.String(), tt.body) {
				t.Errorf("got %d %q, want %d with %q", rec.Code, rec.Body, tt.code, tt.body)
			}
		})
	}
}
