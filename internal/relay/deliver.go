package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/audit"
	"github.com/chrj/mxgate/internal/check"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/message"
	"github.com/chrj/mxgate/internal/rspamd"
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
		return ctx, errors.New("the message came without a transaction with a destination")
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
	r.Metrics.Message(string(e.Action))
	s.tx = nil
	return ctx, err
}

// process checks the message and sends it to the destination. It writes what it
// learns to e.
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
	r.Metrics.Received(spool.size)
	defer r.Metrics.Processed(time.Now())

	header, _, err := message.ReadHeader(spool.reader(), r.Config.Limits.MaxHeaderBytes)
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
	start := time.Now()
	f.dkim, err = r.Checker.DKIM(ctx, spool.reader())
	r.Metrics.Check("dkim", start, dkimResults(f.dkim, err)...)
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
		start = time.Now()
		f.dmarc, f.policy = r.Checker.DMARC(ctx, from, s.tx.spf, f.dkim)
		r.Metrics.Check("dmarc", start, f.dmarc.Result)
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
		reasons, refusal := r.judge(ctx, s, peer, header, f)
		e.Reasons = reasons
		if refusal != nil {
			return refusal
		}
		if err := r.scan(ctx, s, peer, spool, e); err != nil {
			return err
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
		Peer:       peer,
		SMTPUTF8:   env.SMTPUTF8,
		Sender:     s.tx.sender,
		Recipients: s.tx.rcpts,
		SPF:        s.tx.spf.Result,
		SPFDomain:  s.tx.spf.Domain,
		DKIM:       f.dkim,
		DMARC:      f.dmarc,
		Verdict:    e.Verdict,
		Reasons:    e.Reasons,
	}
	e.Upstream = s.tx.up.Name()
	newHeader := trace.Prepend(header)
	receipt, err := s.tx.up.Send(ctx, func() io.Reader {
		return io.MultiReader(bytes.NewReader(newHeader), spool.readerFrom(header.Len()))
	})
	if err != nil {
		r.Logger.WarnContext(ctx, "the destination did not take the message", "id", s.tx.id, "destination", s.tx.up.Name(), "error", err)
		return clientError(err)
	}
	if receipt.Refused != nil {
		r.Logger.WarnContext(ctx, "a destination refused its copy of the message, and another one took it",
			"id", s.tx.id, "error", receipt.Refused)
	}
	e.UpstreamReply = receipt.Reply
	s.tx.up.Quit()
	return nil
}

// dkimResults returns the result of each signature for the metrics.
func dkimResults(signatures []message.Result, err error) []string {
	if err != nil {
		return []string{check.PermError}
	}
	if len(signatures) == 0 {
		return []string{check.None}
	}
	results := make([]string, 0, len(signatures))
	for _, s := range signatures {
		results = append(results, s.Result)
	}
	return results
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
func (r *Relay) judge(ctx context.Context, s *session, peer smtpd.Peer, header message.Header, f findings) ([]string, error) {
	cfg := r.Config.Filter
	var reasons []string

	tag := func(filter, reason string) {
		reasons = append(reasons, reason)
		r.Metrics.Filter(filter, "tag")
	}
	// refuse is true if the message must be refused. Otherwise it tags the
	// message, unless the filter is off.
	refuse := func(filter string, action config.Action, reason string) bool {
		switch action {
		case config.Reject:
			reasons = append(reasons, reason)
			return true
		case config.Tag:
			tag(filter, reason)
		}
		return false
	}

	if f.malformed && refuse("malformed", cfg.Malformed, "malformed") {
		return reasons, r.refusal("malformed", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 6, 0}, Message: "The header is not valid, it must have one From field with an address"})
	}

	if cfg.DMARC == config.Reject && f.dmarc.Result == check.TempError && f.policy == check.PolicyReject {
		return reasons, r.refusal("dmarc", smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 7, 0}, Message: "A lookup for the SPF or DKIM check of " + f.dmarc.Domain + " failed"})
	}
	if f.dmarc.Result == check.Fail && f.policy != check.PolicyNone {
		action := cfg.DMARC
		if action == config.Reject && f.policy != check.PolicyReject {
			action = config.Tag
		}
		if refuse("dmarc", action, "dmarc=fail") {
			return reasons, r.refusal("dmarc", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The DMARC policy of " + f.dmarc.Domain + " refuses this message"})
		}
	}

	// A forwarder breaks SPF. If DMARC passes, the DKIM signature shows that
	// the message is good. The action Reject applied at RCPT TO.
	if s.tx.spf.Result == check.Fail && f.dmarc.Result != check.Pass && cfg.SPF == config.Tag {
		tag("spf", "spf=fail")
	}
	if refusing := cfg.RBL.Refusing(config.AtData, s.tx.policy, s.rbl); len(refusing) > 0 {
		for _, zone := range refusing {
			reasons = append(reasons, "rbl="+zone)
		}
		return reasons, r.refuseListed(ctx, s, peer, config.AtData, refusing, s.tx.rcpts...)
	}
	tagging := cfg.RBL.Tagging(s.tx.policy, s.rbl)
	if len(tagging) > 0 {
		r.Metrics.Filter("rbl", "tag")
		r.logListed(ctx, s, peer, "a block list tagged the message", config.AtData, tagging, s.tx.rcpts)
	}
	for _, zone := range tagging {
		reasons = append(reasons, "rbl="+zone)
	}
	if s.clientName == "" && cfg.NoReverseDNS == config.Tag {
		tag("no_reverse_dns", "no-reverse-dns")
	}

	for _, rule := range cfg.HeaderRules {
		for _, field := range header.Fields {
			if !field.Is(rule.Header) || !rule.Pattern.MatchString(field.Value()) {
				continue
			}
			if refuse("header_rules", rule.Action, "header="+rule.Header) {
				return reasons, r.refusal("header_rules", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The content of the message is blocked here"})
			}
			break
		}
	}
	return reasons, nil
}

// scan asks rspamd about the message and writes the result to e. If rspamd
// gives no result, the message passes. The error is not nil if the relay must
// refuse the message.
func (r *Relay) scan(ctx context.Context, s *session, peer smtpd.Peer, msg *spool, e *audit.Event) error {
	filter := r.Config.Filter.Rspamd.Action
	if filter == config.Off {
		return nil
	}

	start := time.Now()
	res, err := r.Rspamd.Scan(ctx, rspamd.Message{
		ID:         s.tx.id,
		ClientIP:   s.ip,
		ClientName: s.clientName,
		Helo:       peer.HeloName,
		Sender:     s.tx.sender,
		Recipients: s.tx.rcpts,
		Body:       msg.reader(),
		Size:       msg.size,
	})
	r.Metrics.Check("rspamd", start, rspamdResult(res.Action, err))
	if ctx.Err() != nil {
		return fmt.Errorf("the scan of the message stopped: %w", ctx.Err())
	}
	if err != nil {
		r.Logger.WarnContext(ctx, "the rspamd scan failed, the message passes without it",
			"id", s.tx.id, "client_ip", s.ip, "error", err)
		return nil
	}
	e.RspamdAction, e.RspamdScore, e.RspamdSymbols = res.Action, res.Score, res.Symbols

	spam, err := judgeRspamd(filter, res.Action)
	if spam {
		e.Reasons = append(e.Reasons, "rspamd")
	}
	var refusal smtpd.Error
	if errors.As(err, &refusal) {
		return r.refusal("rspamd", refusal)
	}
	if spam {
		r.Metrics.Filter("rspamd", "tag")
	}
	return err
}

// rspamdResult returns the action for the metrics. It is a fixed set, so that
// the reply of a server cannot make new series.
func rspamdResult(action string, err error) string {
	if err != nil {
		return "error"
	}
	switch action {
	case rspamd.NoAction, rspamd.Greylist, rspamd.AddHeader, rspamd.RewriteSubject, rspamd.SoftReject, rspamd.Reject, rspamd.Quarantine, rspamd.Discard:
		return action
	}
	return "other"
}

// judgeRspamd reports whether the action of rspamd marks spam. The error is
// not nil if the filter refuses the message.
func judgeRspamd(filter config.Action, action string) (bool, error) {
	switch action {
	case rspamd.Reject:
		if filter == config.Reject {
			return true, smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The spam filter refuses this message"}
		}
		return true, nil
	case rspamd.AddHeader, rspamd.RewriteSubject, rspamd.Quarantine, rspamd.Discard:
		return true, nil
	case rspamd.SoftReject:
		// This action asks for a later delivery, and it does not mark spam.
		if filter == config.Reject {
			return false, smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 7, 1}, Message: "The spam filter does not take this message now, send it again in some minutes"}
		}
	}
	return false, nil
}

// spool holds one message on disk, because the relay reads it more than once.
type spool struct {
	file *os.File
	size int64
	sum  string
}

// Ready returns an error if the relay cannot store a message. It does not ask
// the destinations: a client already gets a temporary error if a server is not
// there, and each check costs that server a connection.
func (r *Relay) Ready() error {
	spool, err := newSpool(r.Config.SpoolDir)
	if err != nil {
		return err
	}
	defer spool.close()
	if err := spool.fill(strings.NewReader("ready")); err != nil {
		return fmt.Errorf("write a spool file, has the disk of spool_dir free space: %w", err)
	}
	return nil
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

// fill stores the message as the client sent it. A DKIM signature covers that
// form.
func (s *spool) fill(r io.Reader) error {
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(s.file, hash), r)
	if err != nil {
		return fmt.Errorf("receive the message after %d bytes: %w", n, err)
	}
	s.size = n
	s.sum = hex.EncodeToString(hash.Sum(nil))
	return nil
}

// reader returns a new reader from the start of the message.
func (s *spool) reader() io.Reader { return s.readerFrom(0) }

// readerFrom returns a new reader that leaves out the first n bytes.
func (s *spool) readerFrom(n int64) io.Reader { return io.NewSectionReader(s.file, n, s.size-n) }

func (s *spool) close() { _ = s.file.Close() }
