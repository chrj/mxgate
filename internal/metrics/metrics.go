// Package metrics counts what the relay does, for Prometheus.
//
// No label holds a value that a client can choose, such as an address or a
// domain. Each new value makes a series that stays until the relay stops.
package metrics

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/textproto"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// The results of a connection.
const (
	Accepted    = "accepted"
	RateLimited = "rate_limited"
	OverLimit   = "over_limit"
)

// The operations of an upstream.
const (
	Lookup  = "lookup"  // the MX lookup of a forward
	Connect = "connect" // the connection, EHLO and STARTTLS
	Mail    = "mail"
	Rcpt    = "rcpt"
	Message = "message" // the message and the wait for the answer
)

// actions holds the actions of the audit log.
var actions = []string{"accepted", "rejected", "deferred", "failed", "aborted"}

// The last bucket for a time is outgoing.data_timeout by default.
var (
	seconds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}
	sizes   = []float64{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20}
)

// Set holds the metrics of a relay. New makes one. A nil Set counts nothing.
type Set struct {
	registry        *prometheus.Registry
	connections     *prometheus.CounterVec
	open            prometheus.Gauge
	recipients      *prometheus.CounterVec
	messages        *prometheus.CounterVec
	messageSize     prometheus.Histogram
	messageDuration prometheus.Histogram
	filters         *prometheus.CounterVec
	checkDuration   *prometheus.HistogramVec
	checkResults    *prometheus.CounterVec
	upstream        *prometheus.HistogramVec
	clientTLS       *prometheus.CounterVec
	upstreamTLS     *prometheus.CounterVec
	auditLost       prometheus.Counter
}

// New returns a Set for the relay with this version. It has a registry of its
// own, with the metrics of the Go runtime and the process.
func New(version string) *Set {
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	auto := promauto.With(registry)

	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return auto.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
	}
	histogram := func(name, help string, buckets []float64) prometheus.HistogramOpts {
		return prometheus.HistogramOpts{Name: name, Help: help, Buckets: buckets}
	}

	s := &Set{
		registry:        registry,
		connections:     counter("mxgate_connections_total", "Connections of clients, by result.", "result"),
		open:            auto.NewGauge(prometheus.GaugeOpts{Name: "mxgate_connections_open", Help: "Connections of clients that are open now."}),
		recipients:      counter("mxgate_recipients_total", "Recipients that clients sent, by action.", "action"),
		messages:        counter("mxgate_messages_total", "Messages with at least one accepted recipient, by action.", "action"),
		messageSize:     auto.NewHistogram(histogram("mxgate_message_size_bytes", "Size of the messages that arrived whole.", sizes)),
		messageDuration: auto.NewHistogram(histogram("mxgate_message_duration_seconds", "Time from the end of a message to its result, which the client waits for.", seconds)),
		filters:         counter("mxgate_filter_matches_total", "Matches of a filter, by the action that the relay took.", "filter", "action"),
		checkDuration:   auto.NewHistogramVec(histogram("mxgate_check_duration_seconds", "Time of each check.", seconds), []string{"check"}),
		checkResults:    counter("mxgate_check_results_total", "Results of the checks.", "check", "result"),
		upstream:        auto.NewHistogramVec(histogram("mxgate_upstream_duration_seconds", "Time of each operation with an upstream or another destination, by outcome.", seconds), []string{"upstream", "operation", "outcome"}),
		clientTLS:       counter("mxgate_client_tls_total", "Transactions of clients, by the TLS of the session.", "version", "cipher"),
		upstreamTLS:     counter("mxgate_upstream_tls_total", "Sessions with an upstream or another server, by the TLS of the session.", "upstream", "version", "cipher"),
		auditLost:       auto.NewCounter(prometheus.CounterOpts{Name: "mxgate_audit_events_lost_total", Help: "Events that the relay did not write to the audit log."}),
	}
	auto.NewGaugeVec(prometheus.GaugeOpts{Name: "mxgate_build_info", Help: "The value is always 1, the label holds the version."}, []string{"version"}).
		WithLabelValues(version).Set(1)

	// A series that starts at 0 shows its first event as an increase.
	for _, result := range []string{Accepted, RateLimited, OverLimit} {
		s.connections.WithLabelValues(result)
	}
	for _, action := range actions {
		s.messages.WithLabelValues(action)
	}
	for _, action := range actions[:4] { // the audit log has no aborted recipient
		s.recipients.WithLabelValues(action)
	}
	return s
}

// Handler serves the metrics.
func (s *Set) Handler() http.Handler {
	if s == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{})
}

// Connection counts a connection with its result.
func (s *Set) Connection(result string) {
	if s == nil {
		return
	}
	s.connections.WithLabelValues(result).Inc()
}

// Open adds n to the number of open connections.
func (s *Set) Open(n int) {
	if s == nil {
		return
	}
	s.open.Add(float64(n))
}

// Recipient counts a recipient with an action of the audit log.
func (s *Set) Recipient(action string) {
	if s == nil {
		return
	}
	s.recipients.WithLabelValues(action).Inc()
}

// Message counts a message with an action of the audit log.
func (s *Set) Message(action string) {
	if s == nil {
		return
	}
	s.messages.WithLabelValues(action).Inc()
}

// Received records the size of a message that arrived whole.
func (s *Set) Received(bytes int64) {
	if s == nil {
		return
	}
	s.messageSize.Observe(float64(bytes))
}

// Processed records the time since the end of a message.
func (s *Set) Processed(end time.Time) {
	if s == nil {
		return
	}
	s.messageDuration.Observe(time.Since(end).Seconds())
}

// Filter counts a match. filter is the key of the filter in the configuration,
// and action is "tag", "reject" or "defer".
func (s *Set) Filter(filter, action string) {
	if s == nil {
		return
	}
	s.filters.WithLabelValues(filter, action).Inc()
}

// Check records a check that began at start, with each of its results.
func (s *Set) Check(check string, start time.Time, results ...string) {
	if s == nil {
		return
	}
	s.checkDuration.WithLabelValues(check).Observe(time.Since(start).Seconds())
	for _, result := range results {
		s.checkResults.WithLabelValues(check, result).Inc()
	}
}

// Upstream records an operation with the destination name that began at start.
// err is its result.
func (s *Set) Upstream(name, operation string, start time.Time, err error) {
	if s == nil {
		return
	}
	s.upstream.WithLabelValues(name, operation, outcome(err)).Observe(time.Since(start).Seconds())
}

// ClientTLS counts a transaction of a client. A nil state means no encryption.
func (s *Set) ClientTLS(state *tls.ConnectionState) {
	if s == nil {
		return
	}
	version, cipher := tlsNames(state)
	s.clientTLS.WithLabelValues(version, cipher).Inc()
}

// UpstreamTLS counts a session with the server name. A nil state means no
// encryption.
func (s *Set) UpstreamTLS(name string, state *tls.ConnectionState) {
	if s == nil {
		return
	}
	version, cipher := tlsNames(state)
	s.upstreamTLS.WithLabelValues(name, version, cipher).Inc()
}

func tlsNames(state *tls.ConnectionState) (version, cipher string) {
	if state == nil {
		return "none", "none"
	}
	return tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite)
}

// AuditLost counts an event that is not in the audit log.
func (s *Set) AuditLost() {
	if s == nil {
		return
	}
	s.auditLost.Inc()
}

// outcome is "ok", "rejected" for a permanent refusal, "deferred" for a
// temporary one, and "error" if there was no answer.
func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	code := 0
	var own smtpd.Error
	var reply *textproto.Error
	switch {
	case errors.As(err, &own):
		code = own.Code
	case errors.As(err, &reply):
		code = reply.Code
	}
	switch {
	case code >= 500 && code <= 599:
		return "rejected"
	case code >= 400 && code <= 499:
		return "deferred"
	default:
		return "error"
	}
}
