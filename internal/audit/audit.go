// Package audit writes one line of JSON for each decision of the relay.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Action is the result of the event.
type Action string

const (
	// Accepted means that Google took the message.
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

// Event is one line of the audit log. It holds no subject and no content.
type Event struct {
	Time time.Time `json:"time"`
	// Stage is "connection", "recipient" or "message".
	Stage   string `json:"stage"`
	Action  Action `json:"action"`
	Session string `json:"session"`
	// ID is the transaction. The Received header of the message holds it too.
	ID         string   `json:"id,omitempty"`
	ClientIP   string   `json:"client_ip"`
	ClientName string   `json:"client_name,omitempty"`
	Helo       string   `json:"helo,omitempty"`
	TLS        string   `json:"tls,omitempty"`
	Sender     string   `json:"sender"`
	Recipients []string `json:"recipients,omitempty"`
	RBL        []string `json:"rbl,omitempty"`
	SPF        string   `json:"spf,omitempty"`
	DKIM       []string `json:"dkim,omitempty"`
	DMARC      string   `json:"dmarc,omitempty"`
	FromDomain string   `json:"from_domain,omitempty"`
	MessageID  string   `json:"message_id,omitempty"`
	Bytes      int64    `json:"bytes,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
	// Verdict is "clean" or "spam", and Reasons says which filters matched.
	Verdict string   `json:"verdict,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
	// Error is the reply to the client, or the fault behind it.
	Error string `json:"error,omitempty"`
	// Upstream is the server that took the message, and UpstreamReply is its
	// answer.
	Upstream      string `json:"upstream,omitempty"`
	UpstreamReply string `json:"upstream_reply,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
}

// Log writes events. It is safe for concurrent use.
type Log struct {
	mu sync.Mutex
	w  io.Writer
}

// New returns a Log that writes to w.
func New(w io.Writer) *Log { return &Log{w: w} }

// Open returns a Log that appends to the file at path, and a function that
// closes the file. The path "-" is the standard output.
func Open(path string) (*Log, func() error, error) {
	if path == "-" {
		return New(os.Stdout), func() error { return nil }, nil
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open the audit log: %w", err)
	}
	return New(f), f.Close, nil
}

// Write appends e to the log.
func (l *Log) Write(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode audit event %s: %w", e.ID, err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write audit event %s: %w", e.ID, err)
	}
	return nil
}
