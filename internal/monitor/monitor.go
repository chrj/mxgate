// Package monitor serves the health checks and the metrics over HTTP.
package monitor

import (
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/chrj/mxgate/internal/metrics"
)

// NewServer returns a server with these paths:
//
//   - /livez says that the process answers. It checks nothing else, because a
//     restart repairs no other fault.
//   - /readyz says that the relay can take mail. ready returns the reason if it
//     cannot.
//   - /metrics holds the metrics for Prometheus.
func NewServer(ready func() error, set *metrics.Set, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := ready(); err != nil {
			logger.WarnContext(r.Context(), "the relay is not ready", "error", err)
			reply(w, http.StatusServiceUnavailable, "not ready: "+err.Error()+"\n")
			return
		}
		reply(w, http.StatusOK, "ok\n")
	})
	mux.Handle("GET /metrics", set.Handler())

	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

func reply(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, text) // the client is gone if this fails
}
