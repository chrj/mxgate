// Package audit logs each decision of the relay with log/slog.
package audit

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// Action is the result of the event.
type Action string

const (
	// Accepted means that the upstream took the message.
	Accepted Action = "accepted"
	// Rejected means that the client got a permanent error.
	Rejected Action = "rejected"
	// Deferred means that the client got a temporary error.
	Deferred Action = "deferred"
	// Failed means that the message did not arrive whole, or that the relay
	// had a fault of its own.
	Failed Action = "failed"
	// Aborted means that the client ended the transaction before the message.
	Aborted Action = "aborted"
)

// Event is one record of the audit log. It holds no subject and no content.
type Event struct {
	Time time.Time
	// Stage is "connection", "helo", "sender", "recipient" or "message".
	Stage   string
	Action  Action
	Session string
	// ID is the transaction. The Received header of the message holds it too.
	ID         string
	ClientIP   string
	ClientName string
	Helo       string
	TLS        string
	Sender     string
	Recipients []string
	RBL        []string
	SPF        string
	DKIM       []string
	DMARC      string
	FromDomain string
	MessageID  string
	Bytes      int64
	SHA256     string
	// Verdict is "clean" or "spam", and Reasons says which filters matched.
	Verdict string
	Reasons []string
	// RspamdAction is empty if rspamd did not scan the message.
	RspamdAction  string
	RspamdScore   float64
	RspamdSymbols []string
	// Error is the reply to the client, or the fault behind it.
	Error string
	// Upstream is the destination of the message: a server, a Maildir or a
	// program. UpstreamReply is its answer.
	Upstream      string
	UpstreamReply string
	DurationMS    int64
}

// Log writes events through a handler of log/slog. It is safe for concurrent
// use.
//
// It calls the handler and not an slog.Logger, because a Logger drops the
// error of a write. The caller must know that an event is lost.
type Log struct {
	handler slog.Handler
}

// New returns a Log that gives its events to h.
func New(h slog.Handler) *Log { return &Log{handler: h} }

// Write logs e. The message of the record is the stage and the action, such as
// "message accepted". The record leaves out each empty value but the sender,
// because an empty sender is the sender of a bounce.
func (l *Log) Write(ctx context.Context, e Event) error {
	r := slog.NewRecord(e.Time, slog.LevelInfo, e.Stage+" "+string(e.Action), 0)
	r.AddAttrs(e.attrs()...)
	if err := l.handler.Handle(ctx, r); err != nil {
		return fmt.Errorf("write audit event %s: %w", e.ID, err)
	}
	return nil
}

func (e Event) attrs() []slog.Attr {
	attrs := []slog.Attr{
		slog.String("stage", e.Stage),
		slog.String("action", string(e.Action)),
		slog.String("session", e.Session),
		slog.String("client_ip", e.ClientIP),
		slog.String("sender", e.Sender),
		slog.Int64("duration_ms", e.DurationMS),
	}
	for _, v := range []struct{ key, value string }{
		{"id", e.ID},
		{"client_name", e.ClientName},
		{"helo", e.Helo},
		{"tls", e.TLS},
		{"spf", e.SPF},
		{"dmarc", e.DMARC},
		{"from_domain", e.FromDomain},
		{"message_id", e.MessageID},
		{"sha256", e.SHA256},
		{"verdict", e.Verdict},
		{"rspamd_action", e.RspamdAction},
		{"error", e.Error},
		{"upstream", e.Upstream},
		{"upstream_reply", e.UpstreamReply},
	} {
		if v.value != "" {
			attrs = append(attrs, slog.String(v.key, v.value))
		}
	}
	for _, v := range []struct {
		key    string
		values []string
	}{
		{"recipients", e.Recipients},
		{"rbl", e.RBL},
		{"dkim", e.DKIM},
		{"reasons", e.Reasons},
		{"rspamd_symbols", e.RspamdSymbols},
	} {
		if len(v.values) > 0 {
			attrs = append(attrs, slog.Any(v.key, v.values))
		}
	}
	if e.RspamdAction != "" {
		attrs = append(attrs, slog.Float64("rspamd_score", e.RspamdScore))
	}
	if e.Bytes > 0 {
		attrs = append(attrs, slog.Int64("bytes", e.Bytes))
	}
	return attrs
}
