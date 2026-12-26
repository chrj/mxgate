// Package rspamd asks an rspamd server about a message over HTTP.
package rspamd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The actions of rspamd that the relay makes decisions on.
const (
	Reject         = "reject"
	SoftReject     = "soft reject"
	AddHeader      = "add header"
	RewriteSubject = "rewrite subject"
	Quarantine     = "quarantine"
	Discard        = "discard"
)

// maxReply bounds the reply that the client reads.
const maxReply = 8 << 20

// Client asks the server at URL, such as http://127.0.0.1:11333. Timeout
// bounds each request.
type Client struct {
	URL     string
	Timeout time.Duration
}

// httpClient opens a connection for each request. A server can close an idle
// connection at any time, and net/http does not send a message again after
// that. It also takes no proxy from the environment, because a request holds
// a whole message.
var httpClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

// Message is a message with what the SMTP session says about it.
type Message struct {
	ID         string
	ClientIP   netip.Addr
	ClientName string // the validated reverse name, or empty
	Helo       string
	Sender     string
	Recipients []string
	Body       io.Reader
	Size       int64
}

// Result is what rspamd says about a message.
type Result struct {
	Action string
	Score  float64
	// Symbols are the rules that matched, with their scores, such as
	// "SUBJ_ALL_CAPS(2.10)", in the order of their names. A rule that forces
	// an action can have a score of 0.
	Symbols []string
}

// Scan sends m to the server and returns its result.
func (c Client) Scan(ctx context.Context, m Message) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("/checkv2"), m.Body)
	if err != nil {
		return Result{}, fmt.Errorf("make the request for rspamd: %w", err)
	}
	req.ContentLength = m.Size
	req.Header = m.header()

	body, err := do(req)
	if err != nil {
		return Result{}, err
	}
	return parse(body)
}

// Ping returns an error if the server does not answer.
func (c Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/ping"), nil)
	if err != nil {
		return fmt.Errorf("make the request for rspamd: %w", err)
	}
	_, err = do(req)
	return err
}

func (c Client) endpoint(path string) string { return strings.TrimSuffix(c.URL, "/") + path }

func do(req *http.Request) ([]byte, error) {
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ask rspamd: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, fmt.Errorf("read the reply of rspamd: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rspamd answered %s to %s", resp.Status, req.URL.Path)
	}
	if len(body) > maxReply {
		return nil, fmt.Errorf("the reply of rspamd has more than %d bytes", maxReply)
	}
	return body, nil
}

// header writes the session as the rspamd protocol asks for.
func (m Message) header() http.Header {
	h := http.Header{}
	h.Set("Queue-Id", headerValue(m.ID))
	h.Set("Ip", m.ClientIP.String())
	h.Set("Helo", headerValue(m.Helo))
	h.Set("From", "<"+headerValue(m.Sender)+">")
	for _, rcpt := range m.Recipients {
		h.Add("Rcpt", "<"+headerValue(rcpt)+">")
	}
	if m.ClientName != "" {
		h.Set("Hostname", headerValue(m.ClientName))
	}
	return h
}

// headerValue replaces the control characters of s. net/http refuses a request
// that has one, and a client could then get past the scan with its HELO name.
func headerValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func parse(body []byte) (Result, error) {
	var reply struct {
		Action  string  `json:"action"`
		Score   float64 `json:"score"`
		Symbols map[string]struct {
			Score float64 `json:"score"`
		} `json:"symbols"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return Result{}, fmt.Errorf("read the reply of rspamd: %w", err)
	}
	if reply.Action == "" {
		return Result{}, errors.New("the reply of rspamd has no action, does the URL point at the normal worker?")
	}

	res := Result{Action: reply.Action, Score: reply.Score}
	for name, s := range reply.Symbols {
		res.Symbols = append(res.Symbols, fmt.Sprintf("%s(%.2f)", name, s.Score))
	}
	slices.Sort(res.Symbols)
	return res, nil
}
