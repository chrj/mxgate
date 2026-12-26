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
	"unicode"
	"unicode/utf8"
)

// The actions of rspamd.
const (
	NoAction       = "no action"
	Greylist       = "greylist"
	Reject         = "reject"
	SoftReject     = "soft reject"
	AddHeader      = "add header"
	RewriteSubject = "rewrite subject"
	Quarantine     = "quarantine"
	Discard        = "discard"
)

// maxReply bounds the reply that the client reads.
const maxReply = 8 << 20

// rspamd refuses a request with more than 80 KiB of headers, and the message
// then passes without a scan. These limits keep the headers below that size,
// whatever the client sends. The length is the one of the longest address, from
// RFC 5321 section 4.5.3.1.
const (
	maxValue      = 320
	maxRecipients = 100
)

// Client asks the server at URL, such as http://127.0.0.1:11333. Timeout
// bounds each request.
type Client struct {
	URL     string
	Timeout time.Duration
}

// httpClient opens a connection for each request. A server can close an idle
// connection at any time, and net/http does not send a message again after
// that. It also takes no proxy from the environment, because a request holds
// a whole message. For the same reason, it does not follow a redirect.
var httpClient = &http.Client{
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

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

// Ping returns an error if the server does not answer as rspamd does.
func (c Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/ping"), nil)
	if err != nil {
		return fmt.Errorf("make the request for rspamd: %w", err)
	}
	body, err := do(req)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(body)) != "pong" {
		return errors.New("the reply to /ping is not pong, does the URL point at rspamd?")
	}
	return nil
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
	for _, rcpt := range m.Recipients[:min(len(m.Recipients), maxRecipients)] {
		h.Add("Rcpt", "<"+headerValue(rcpt)+">")
	}
	if m.ClientName != "" {
		h.Set("Hostname", headerValue(m.ClientName))
	}
	return h
}

// headerValue replaces each character of s that is not printable, and it cuts a
// long value. net/http refuses a request with a control character, and a client
// could then get past the scan with its HELO name.
func headerValue(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	return strings.ToValidUTF8(s[:min(len(s), maxValue)], "")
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
