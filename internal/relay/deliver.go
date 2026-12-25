package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/google-workspace-relay/internal/audit"
	"github.com/chrj/google-workspace-relay/internal/check"
	"github.com/chrj/google-workspace-relay/internal/config"
	"github.com/chrj/google-workspace-relay/internal/message"
)

const (
	verdictClean = "clean"
	verdictSpam  = "spam"
)

// deliver is the handler of the server.
func (r *Relay) deliver(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
	s, err := sessionFrom(ctx)
	if err != nil {
		return ctx, err
	}
	if s.tx == nil || s.tx.up == nil {
		return ctx, errors.New("the message came without an upstream transaction")
	}

	e := r.event(s, peer, "message", nil)
	err = r.process(ctx, s, peer, env, &e)
	if err != nil {
		e.Action = actionFor(err)
		e.Error = err.Error()
		s.tx.up.Close()
	}
	e.DurationMS = time.Since(s.tx.started).Milliseconds()
	r.record(ctx, e)
	s.tx = nil
	return ctx, err
}

// process checks the message and sends it to Google. It writes what it learns
// to e.
func (r *Relay) process(ctx context.Context, s *session, peer smtpd.Peer, env *smtpd.Envelope, e *audit.Event) error {
	if s.tx.broken != nil {
		return clientError(s.tx.broken)
	}

	spool, err := newSpool(r.Config.SpoolDir)
	if err != nil {
		return err
	}
	defer spool.close()
	if err := spool.fill(env.Data); err != nil {
		return err
	}
	e.Bytes = spool.size
	e.SHA256 = spool.sum

	if env.BodyType == smtpd.BodyBinaryMIME && !spool.lines {
		return smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 6, 1}, Message: "The next server takes no binary content, send the message with BODY=8BITMIME"}
	}

	header, body, err := message.ReadHeader(spool.reader(), r.Config.Limits.MaxHeaderBytes)
	if errors.Is(err, message.ErrHeaderTooLarge) {
		return smtpd.Error{Code: 552, Enhanced: smtpd.EnhancedCode{5, 3, 4}, Message: fmt.Sprintf("The message header has more than %d bytes", r.Config.Limits.MaxHeaderBytes)}
	}
	if err != nil {
		return err
	}
	if hops := header.Count("Received"); hops > r.Config.Limits.MaxHops {
		return smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 4, 6}, Message: fmt.Sprintf("The message made %d hops, there is a mail loop", hops)}
	}

	f := findings{malformed: header.Malformed}
	f.dkim, err = r.Checker.DKIM(ctx, spool.reader())
	if err != nil {
		// The library cannot read the header. Without a result, DMARC fails.
		r.Logger.WarnContext(ctx, "the DKIM check failed", "id", s.tx.id, "error", err)
	}
	from, err := header.FromDomain()
	if err != nil {
		r.Logger.InfoContext(ctx, "the message has no author domain for DMARC", "id", s.tx.id, "error", err)
		f.malformed = true
		f.dmarc = message.Result{Result: check.PermError}
	} else {
		f.dmarc, f.policy = r.Checker.DMARC(ctx, from, s.tx.spf, f.dkim)
	}

	e.FromDomain = from
	e.MessageID = truncate(header.Get("Message-ID"), 998)
	e.DMARC = f.dmarc.Result
	for _, d := range f.dkim {
		e.DKIM = append(e.DKIM, d.Result+" "+d.Domain)
	}

	// The end of the session or a stop of the server cancels ctx. The lookups
	// then failed for that reason, and their results say nothing.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("the checks of the message stopped: %w", err)
	}

	if !s.trusted {
		reasons, refusal := r.judge(s, header, f)
		e.Reasons = reasons
		if refusal != nil {
			return refusal
		}
	}
	e.Verdict = verdictClean
	if len(e.Reasons) > 0 {
		e.Verdict = verdictSpam
	}

	trace := message.Trace{
		Headers:    r.Config.Headers,
		Hostname:   r.Config.Hostname,
		ID:         s.tx.id,
		Time:       time.Now(),
		ClientIP:   s.ip,
		ClientName: s.clientName,
		Helo:       peer.HeloName,
		Protocol:   string(peer.Protocol),
		SMTPUTF8:   env.SMTPUTF8,
		TLS:        peer.TLS,
		Sender:     s.tx.sender,
		Recipients: s.tx.rcpts,
		SPF:        s.tx.spf.Result,
		SPFDomain:  s.tx.spf.Domain,
		DKIM:       f.dkim,
		DMARC:      f.dmarc,
		Verdict:    e.Verdict,
		Reasons:    e.Reasons,
	}
	e.Upstream = s.tx.up.Addr
	reply, err := s.tx.up.Send(io.MultiReader(bytes.NewReader(trace.Prepend(header)), body))
	if err != nil {
		r.Logger.WarnContext(ctx, "the upstream did not take the message", "id", s.tx.id, "error", err)
		return clientError(err)
	}
	e.UpstreamReply = reply
	s.tx.up.Quit()
	return nil
}

// findings is what the checks say about a message.
type findings struct {
	malformed bool
	dkim      []message.Result
	dmarc     message.Result
	policy    check.Policy
}

// judge applies the filters. Each reason is a filter that tags the message.
// The error is not nil if a filter refuses it.
func (r *Relay) judge(s *session, header message.Header, f findings) ([]string, error) {
	cfg := r.Config.Filter
	var reasons []string

	// refuse is true if the message must be refused. Otherwise it tags the
	// message, unless the filter is off.
	refuse := func(action config.Action, reason string) bool {
		if action == config.Off {
			return false
		}
		reasons = append(reasons, reason)
		return action == config.Reject
	}

	if f.malformed && refuse(cfg.Malformed, "malformed") {
		return reasons, smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 6, 0}, Message: "The header is not valid, it must have one From field with an address"}
	}

	if cfg.DMARC == config.Reject && f.dmarc.Result == check.TempError && f.policy == check.PolicyReject {
		return reasons, smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 7, 0}, Message: "A lookup for the SPF or DKIM check of " + f.dmarc.Domain + " failed"}
	}
	if f.dmarc.Result == check.Fail && f.policy != check.PolicyNone {
		action := cfg.DMARC
		if action == config.Reject && f.policy != check.PolicyReject {
			action = config.Tag
		}
		if refuse(action, "dmarc=fail") {
			return reasons, smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The DMARC policy of " + f.dmarc.Domain + " refuses this message"}
		}
	}

	// A forwarder breaks SPF. If DMARC passes, the DKIM signature shows that
	// the message is good. The action Reject applied at RCPT TO.
	if s.tx.spf.Result == check.Fail && f.dmarc.Result != check.Pass && cfg.SPF == config.Tag {
		reasons = append(reasons, "spf=fail")
	}
	for _, zone := range s.rbl {
		reasons = append(reasons, "rbl="+zone)
	}
	if s.clientName == "" && cfg.NoReverseDNS == config.Tag {
		reasons = append(reasons, "no-reverse-dns")
	}

	for _, rule := range cfg.HeaderRules {
		for _, field := range header.Fields {
			if !field.Is(rule.Header) || !rule.Pattern.MatchString(field.Value()) {
				continue
			}
			if refuse(rule.Action, "header="+rule.Header) {
				return reasons, smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The content of the message is blocked here"}
			}
			break
		}
	}
	return reasons, nil
}

// spool holds one message on disk, because the relay reads it more than once.
type spool struct {
	file  *os.File
	size  int64
	sum   string
	lines bool // the message holds only whole lines, so DATA can carry it
}

func newSpool(dir string) (*spool, error) {
	f, err := os.CreateTemp(dir, "message-*")
	if err != nil {
		return nil, fmt.Errorf("make a spool file, is spool_dir writable: %w", err)
	}
	// The open file stays readable without its name, and a crash leaves
	// nothing behind.
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("remove the name of the spool file: %w", err)
	}
	return &spool{file: f}, nil
}

// fill stores the message with CRLF at the end of each line. The server gives
// a message from DATA with LF only, and one from BDAT as it came. A DKIM
// signature covers the form with CRLF.
func (s *spool) fill(r io.Reader) error {
	hash := sha256.New()
	var lines lineChecker
	out := &crlfWriter{w: bufio.NewWriter(io.MultiWriter(s.file, hash))}
	n, err := io.Copy(io.MultiWriter(out, &lines), r)
	if err != nil {
		return fmt.Errorf("receive the message after %d bytes: %w", n, err)
	}
	if err := out.w.Flush(); err != nil {
		return fmt.Errorf("write the spool file: %w", err)
	}
	s.size = out.size
	s.sum = hex.EncodeToString(hash.Sum(nil))
	s.lines = lines.ok()
	return nil
}

// reader returns a new reader from the start of the message.
func (s *spool) reader() io.Reader { return io.NewSectionReader(s.file, 0, s.size) }

func (s *spool) close() { _ = s.file.Close() }

// crlfWriter writes a CR before each LF that has none.
type crlfWriter struct {
	w    *bufio.Writer
	last byte
	size int64
}

func (c *crlfWriter) Write(p []byte) (int, error) {
	for i, b := range p {
		if b == '\n' && c.last != '\r' {
			if err := c.w.WriteByte('\r'); err != nil {
				return i, err
			}
			c.size++
		}
		if err := c.w.WriteByte(b); err != nil {
			return i, err
		}
		c.size++
		c.last = b
	}
	return len(p), nil
}

// lineChecker finds what DATA cannot carry: a NUL, a CR or an LF on its own,
// and a last line without an end.
type lineChecker struct {
	last byte
	bad  bool
	any  bool
}

func (l *lineChecker) Write(p []byte) (int, error) {
	for _, c := range p {
		if c == 0 || (l.last == '\r') != (c == '\n') {
			l.bad = true
		}
		l.last = c
		l.any = true
	}
	return len(p), nil
}

func (l *lineChecker) ok() bool { return !l.bad && (!l.any || l.last == '\n') }
