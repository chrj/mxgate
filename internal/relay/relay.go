// Package relay connects the SMTP server to the filters, the audit log and the
// destinations.
//
// The relay keeps no queue. It opens the transaction with the destination while
// the client waits, and it gives the client the answer of the destination. As a
// result, it never holds a message that it took, and it never sends a bounce.
package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/audit"
	"github.com/chrj/mxgate/internal/check"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/message"
	"github.com/chrj/mxgate/internal/metrics"
	"github.com/chrj/mxgate/internal/route"
	"github.com/chrj/mxgate/internal/rspamd"
)

// Relay is the application. Set every field, and then call Install.
type Relay struct {
	Config  *config.Config
	Checker check.Checker
	Rspamd  rspamd.Client
	Router  route.Router
	Audit   *audit.Log
	Logger  *slog.Logger
	Metrics *metrics.Set

	limits *limits // Install sets it
}

// session is the state of one client connection. The server runs the hooks of
// a session one after the other, so the state needs no lock.
type session struct {
	id         string
	ip         netip.Addr
	trusted    bool
	open       bool // the metrics count the connection as open
	clientName string
	rbl        []string
	rejected   int // the number of refused greetings, senders and recipients
	tx         *transaction
}

// transaction is the state from MAIL FROM to the end of the message.
type transaction struct {
	id      string
	started time.Time
	sender  string
	spf     message.Result
	rcpts   []string
	// up is the transaction with the destination that the first recipient
	// chose, and dest is the key of that destination.
	up   *route.Transaction
	dest string
	// counted is true after the message counted for the rate limits. overLimit
	// is then the key of the limit that refused it, or empty, with the reply.
	counted    bool
	overLimit  string
	limitReply smtpd.Error
	// policy is the blocklist policy of the recipients. Two recipients can have
	// different policies if both give the same result for the client.
	policy string
	// broken is the error that ended the session with the destination early.
	broken error
}

type sessionKey struct{}

func sessionFrom(ctx context.Context) (*session, error) {
	s, ok := ctx.Value(sessionKey{}).(*session)
	if !ok {
		return nil, errors.New("the context holds no relay session, is another hook replacing it?")
	}
	return s, nil
}

// Install sets the limits, the hooks and the handler of srv.
func (r *Relay) Install(srv *smtpd.Server) {
	limits := r.Config.Limits
	srv.Hostname = r.Config.Hostname
	srv.WelcomeMessage = r.Config.Greeting
	if srv.WelcomeMessage == "" {
		srv.WelcomeMessage = r.Config.Hostname + " ESMTP mxgate (https://github.com/chrj/mxgate)"
	}
	srv.Logger = r.Logger
	srv.MaxConnections = limits.MaxConnections
	srv.MaxRecipients = limits.MaxRecipients
	srv.MaxMessageSize = limits.MaxMessageBytes
	srv.ReadTimeout = limits.ReadTimeout.D()
	srv.WriteTimeout = limits.WriteTimeout.D()
	srv.DataTimeout = limits.DataTimeout.D()
	srv.EnableSMTPUTF8 = true
	srv.DisableBinaryMIME = true // the relay sends with DATA, and BINARYMIME needs BDAT

	r.limits = newLimits(r.Config.RateLimit)

	srv.Use(smtpd.Middleware{
		CheckConnection: r.connect,
		CheckHelo:       r.helo,
		CheckSender:     r.mail,
		CheckRecipient:  r.rcpt,
		Reset: func(ctx context.Context, peer smtpd.Peer) context.Context {
			r.abort(ctx, peer)
			return ctx
		},
		Disconnect: r.disconnect,
	})
	srv.Handler = r.deliver
}

func (r *Relay) connect(ctx context.Context, peer smtpd.Peer) (context.Context, error) {
	// The session comes first, so that disconnect can tell each error here from
	// a connection over the limit.
	s := &session{id: rand.Text()}
	ctx = context.WithValue(ctx, sessionKey{}, s)

	addr, ok := peer.Addr.(*net.TCPAddr)
	if !ok {
		return ctx, fmt.Errorf("the client address %v is not a TCP address", peer.Addr)
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return ctx, fmt.Errorf("the client address %v holds no IP address", peer.Addr)
	}

	s.ip = ip.Unmap()
	s.trusted = contains(r.Config.Filter.TrustedNetworks, s.ip)

	if !s.trusted {
		if err := r.limits.connection(s.ip); err != nil {
			r.Metrics.Connection(metrics.RateLimited)
			r.record(ctx, r.event(s, peer, "connection", err))
			return ctx, err
		}
	}
	s.open = true
	r.Metrics.Connection(metrics.Accepted)
	r.Metrics.Open(1)

	start := time.Now()
	var err error
	s.clientName, err = r.Checker.ReverseName(ctx, s.ip)
	r.Metrics.Check("reverse_dns", start, reverseResult(s.clientName, err))
	if err != nil {
		r.Logger.WarnContext(ctx, "the reverse lookup failed, the client gets no name",
			"session", s.id, "client_ip", s.ip, "error", err)
	}
	zones := r.Config.Filter.RBL.Zones()
	if len(zones) == 0 || s.trusted {
		return ctx, nil
	}
	start = time.Now()
	s.rbl = r.Checker.Listed(ctx, peer, zones)
	result := "clean"
	if len(s.rbl) > 0 {
		result = "listed"
		r.Logger.InfoContext(ctx, "the client is in a block list",
			"session", s.id, "client_ip", s.ip, "lists", s.rbl)
	}
	r.Metrics.Check("rbl", start, result)
	return ctx, nil
}

func reverseResult(name string, err error) string {
	switch {
	case err != nil:
		return check.TempError
	case name == "":
		return check.None
	default:
		return check.Pass
	}
}

func (r *Relay) disconnect(ctx context.Context, peer smtpd.Peer, cause error) {
	r.abort(ctx, peer)
	s, err := sessionFrom(ctx)
	if err != nil {
		// The server refuses a connection over max_connections before the
		// other hooks run, and it gives no cause.
		if cause == nil {
			r.Metrics.Connection(metrics.OverLimit)
		}
		return
	}
	if s.open {
		s.open = false
		r.Metrics.Open(-1)
	}
}

// helo applies the blocklists of this stage.
func (r *Relay) helo(ctx context.Context, peer smtpd.Peer, name string) (context.Context, error) {
	s, err := sessionFrom(ctx)
	if err != nil {
		return ctx, err
	}
	peer.HeloName = name // the server sets it after this hook
	if err := r.refuseEarly(ctx, s, peer, config.AtHelo); err != nil {
		r.record(ctx, r.event(s, peer, "helo", err))
		return ctx, err
	}
	return ctx, nil
}

// refuseEarly applies the blocklists of a stage that has no recipient. It limits
// the refusals, because the client can repeat the command.
func (r *Relay) refuseEarly(ctx context.Context, s *session, peer smtpd.Peer, stage config.Stage) error {
	refusing := r.Config.Filter.RBL.Refusing(stage, "", s.rbl)
	if len(refusing) == 0 {
		return nil
	}
	if s.rejected >= r.Config.Limits.MaxRejectedRecipients {
		return errTooManyRefused
	}
	s.rejected++
	return r.refuseListed(ctx, s, peer, stage, refusing)
}

// mail applies the blocklists of this stage and does the SPF check. All other
// filters refuse at RCPT TO, so that the audit log holds the recipient as well.
func (r *Relay) mail(ctx context.Context, peer smtpd.Peer, sender string) (context.Context, error) {
	s, err := sessionFrom(ctx)
	if err != nil {
		return ctx, err
	}
	s.tx = &transaction{id: rand.Text(), started: time.Now(), sender: sender}
	if err := r.refuseEarly(ctx, s, peer, config.AtMail); err != nil {
		r.record(ctx, r.event(s, peer, "sender", err))
		s.tx = nil
		return ctx, err
	}
	s.tx.spf = r.Checker.SPF(ctx, peer, sender)
	r.Metrics.ClientTLS(peer.TLS)
	r.Metrics.Check("spf", s.tx.started, s.tx.spf.Result)
	return ctx, nil
}

func (r *Relay) rcpt(ctx context.Context, peer smtpd.Peer, rcpt string) (context.Context, error) {
	s, err := sessionFrom(ctx)
	if err != nil {
		return ctx, err
	}
	if s.tx == nil {
		return ctx, errors.New("RCPT TO came without a transaction")
	}

	if err := r.takeRecipient(ctx, s, peer, rcpt); err != nil {
		if !errors.Is(err, errOtherDestination) && !errors.Is(err, errOtherPolicy) {
			s.rejected++
		}
		e := r.event(s, peer, "recipient", err)
		e.Recipients = []string{rcpt}
		r.record(ctx, e)
		r.Metrics.Recipient(string(e.Action))
		return ctx, err
	}
	s.tx.rcpts = append(s.tx.rcpts, rcpt)
	r.Metrics.Recipient(string(audit.Accepted))
	return ctx, nil
}

// errNoMailbox is the reply for a mailbox that is not in the list of its domain
// or has no route. Both get the same one, because the client needs no more.
var errNoMailbox = smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "The mailbox does not exist here"}

// errOtherDestination asks the client to send the message to the recipient in a
// transaction of its own. The client gets one reply to a message, and two
// destinations can give two answers. RFC 5321 section 4.5.3.1.10 has this reply
// for a recipient that does not fit in the transaction.
var errOtherDestination = smtpd.Error{Code: 452, Enhanced: smtpd.EnhancedCode{4, 5, 3}, Message: "This recipient has another destination, send the message to it in a new transaction"}

// errOtherPolicy is the same for a recipient whose blocklist policy gives another
// result, because the message has one verdict.
var errOtherPolicy = smtpd.Error{Code: 452, Enhanced: smtpd.EnhancedCode{4, 5, 3}, Message: "This recipient has another filter policy, send the message to it in a new transaction"}

var errTooManyRefused = smtpd.Error{Code: 421, Enhanced: smtpd.EnhancedCode{4, 7, 0}, Message: "Too many refused commands, closing the connection"}

// takeRecipient asks the filters and then the destination. Each error is an
// smtpd.Error.
func (r *Relay) takeRecipient(ctx context.Context, s *session, peer smtpd.Peer, rcpt string) error {
	if s.rejected >= r.Config.Limits.MaxRejectedRecipients {
		return errTooManyRefused
	}
	// A recipient without a route has the empty policy.
	to, _ := r.Config.Route(rcpt)
	if err := r.checkEnvelope(ctx, s, peer, rcpt, to.RBL); err != nil {
		return err
	}

	dest, ok := r.Router.Find(rcpt)
	if !ok {
		return r.refusal("routes", errNoMailbox)
	}
	if err := r.limitMessage(s); err != nil {
		return err
	}
	if len(s.tx.rcpts) > 0 && !r.sameVerdict(s, s.tx.policy, to.RBL) {
		return errOtherPolicy
	}
	s.tx.policy = to.RBL
	if s.tx.up != nil && s.tx.dest != dest.Key {
		if len(s.tx.rcpts) > 0 {
			return errOtherDestination
		}
		// The destination refused each recipient until now.
		s.tx.up.Close()
		s.tx.up, s.tx.broken = nil, nil
	}
	if s.tx.up == nil {
		up, err := r.Router.Begin(ctx, dest, s.tx.sender)
		if err != nil {
			r.Logger.WarnContext(ctx, "the destination did not take the transaction",
				"id", s.tx.id, "recipient", rcpt, "error", err)
			return clientError(err)
		}
		s.tx.up, s.tx.dest = up, dest.Key
	}
	if s.tx.broken != nil {
		return clientError(s.tx.broken)
	}

	err := s.tx.up.Rcpt(dest)
	if err == nil {
		return nil
	}
	var reply *textproto.Error
	if !errors.As(err, &reply) || reply.Code == 421 {
		r.Logger.WarnContext(ctx, "the session with the destination broke", "id", s.tx.id, "error", err)
		s.tx.broken = err
		s.tx.up.Close()
	} else if s.tx.up.Partial() && len(s.tx.rcpts) == 0 {
		s.tx.up.Close()
		s.tx.up = nil // the next recipient starts a new transaction
	}
	return clientError(err)
}

// limitMessage counts the message at its first valid recipient. The other
// recipients of the message get the same answer.
func (r *Relay) limitMessage(s *session) error {
	if s.trusted {
		return nil
	}
	if !s.tx.counted {
		s.tx.counted = true
		s.tx.overLimit, s.tx.limitReply = r.limits.message(s.ip, s.tx.spf)
	}
	if s.tx.overLimit == "" {
		return nil
	}
	return r.refusal(s.tx.overLimit, s.tx.limitReply)
}

// checkEnvelope makes the decisions that need no message. The mailbox comes
// last, so that a client that a filter refuses does not learn which mailboxes
// exist.
func (r *Relay) checkEnvelope(ctx context.Context, s *session, peer smtpd.Peer, rcpt, policy string) error {
	if !containsFold(r.Config.Domains, strings.ToLower(message.Domain(rcpt))) {
		return r.refusal("domains", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "Relay access denied, this server takes no mail for the domain of the recipient"})
	}
	if !s.trusted {
		if err := r.filterEnvelope(ctx, s, peer, rcpt, policy); err != nil {
			return err
		}
	}
	if peer.TLS == nil {
		if err := r.requireTLS(s.tx.sender, rcpt); err != nil {
			return err
		}
	}
	if !r.Config.RouteNames(rcpt) && !hasMailbox(r.Config.Mailboxes, rcpt) {
		return r.refusal("mailboxes", errNoMailbox)
	}
	return nil
}

// requireTLS refuses mail that needs encryption. It also applies to a trusted
// client, because it is not a filter for spam.
func (r *Relay) requireTLS(sender, rcpt string) error {
	reply := smtpd.Error{Code: 530, Enhanced: smtpd.EnhancedCode{5, 7, 10}}
	if r.Config.TLS.Require {
		reply.Message = "This server takes mail only with encryption, use STARTTLS"
		return r.refusal("tls.require", reply)
	}
	if needsTLS(r.Config.TLS.RequireFrom, sender) {
		reply.Message = "Mail from this sender needs encryption, use STARTTLS"
		return r.refusal("tls.require_from", reply)
	}
	if needsTLS(r.Config.TLS.RequireFor, rcpt) {
		reply.Message = "Mail for this recipient needs encryption, use STARTTLS"
		return r.refusal("tls.require_for", reply)
	}
	return nil
}

// needsTLS reports whether the list holds addr. A tag does not avoid the list.
func needsTLS(list []string, addr string) bool {
	return matchesAddress(list, addr) || matchesAddress(list, withoutTag(addr))
}

// withoutTag returns alice@example.com for alice+news@example.com. The empty
// sender of a bounce stays empty.
func withoutTag(addr string) string {
	if !strings.Contains(addr, "@") {
		return addr
	}
	domain := message.Domain(addr)
	base, _, _ := strings.Cut(strings.TrimSuffix(addr, "@"+domain), "+")
	return base + "@" + domain
}

// filterEnvelope applies the filters that need no message. The recipient comes
// last, for the same reason as the mailbox in checkEnvelope.
func (r *Relay) filterEnvelope(ctx context.Context, s *session, peer smtpd.Peer, rcpt, policy string) error {
	f := r.Config.Filter
	refusing := f.RBL.Refusing(config.AtRcpt, policy, s.rbl)

	switch {
	case contains(f.BlockedNetworks, s.ip):
		return r.refusal("blocked_networks", blocked("The network of "+s.ip.String()+" is blocked here"))
	case matchesAddress(f.BlockedSenders, s.tx.sender):
		return r.refusal("blocked_senders", blocked("The sender is blocked here"))
	case len(refusing) > 0:
		return r.refuseListed(ctx, s, peer, config.AtRcpt, refusing, rcpt)
	case f.NoReverseDNS == config.Reject && s.clientName == "":
		return r.refusal("no_reverse_dns", blocked(fmt.Sprintf("The address %s has no reverse name that resolves back to it, add a PTR record", s.ip)))
	case f.SPF == config.Reject && s.tx.spf.Result == check.Fail:
		return r.refusal("spf", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 23}, Message: fmt.Sprintf("The SPF record of %s does not permit %s", s.tx.spf.Domain, s.ip)})
	case f.SPF == config.Reject && s.tx.spf.Result == check.TempError:
		return r.refusal("spf", smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 7, 24}, Message: "The lookup of the SPF record of " + s.tx.spf.Domain + " failed"})
	case matchesAddress(f.BlockedRecipients, rcpt):
		return r.refusal("blocked_recipients", smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "The recipient takes no mail"})
	}
	return nil
}

// refusal counts the match of a filter and returns the reply for the client.
func (r *Relay) refusal(filter string, reply smtpd.Error) error {
	action := "reject"
	if reply.Code < 500 {
		action = "defer"
	}
	r.Metrics.Filter(filter, action)
	return reply
}

// sameVerdict reports whether both blocklist policies give a message of the
// client the same result.
func (r *Relay) sameVerdict(s *session, a, b string) bool {
	rbl := r.Config.Filter.RBL
	return slices.Equal(rbl.Refusing(config.AtData, a, s.rbl), rbl.Refusing(config.AtData, b, s.rbl)) &&
		slices.Equal(rbl.Tagging(a, s.rbl), rbl.Tagging(b, s.rbl))
}

// refuseListed logs and returns the reply for a client that zones refuse.
func (r *Relay) refuseListed(ctx context.Context, s *session, peer smtpd.Peer, stage config.Stage, zones []string, rcpts ...string) error {
	r.logListed(ctx, s, peer, "rbl refusal", stage, zones, rcpts)
	return r.refusal("rbl", blocked(fmt.Sprintf("The address %s is listed in %s, ask that list for a removal", s.ip, strings.Join(zones, ", "))))
}

// logListed logs what zones did at stage. The sender and the recipients are not
// there at each stage.
func (r *Relay) logListed(ctx context.Context, s *session, peer smtpd.Peer, msg string, stage config.Stage, zones, rcpts []string) {
	attrs := []any{"session", s.id, "client_ip", s.ip, "helo", peer.HeloName, "stage", stage, "lists", zones}
	if s.tx != nil {
		attrs = append(attrs, "id", s.tx.id, "sender", s.tx.sender)
	}
	if len(rcpts) > 0 {
		attrs = append(attrs, "recipients", rcpts)
	}
	r.Logger.InfoContext(ctx, msg, attrs...)
}

func blocked(msg string) smtpd.Error {
	return smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: msg}
}

// abort ends a transaction that got no message.
func (r *Relay) abort(ctx context.Context, peer smtpd.Peer) {
	s, err := sessionFrom(ctx)
	if err != nil || s.tx == nil {
		return // a connection that ended before MAIL FROM
	}
	tx := s.tx
	if tx.up != nil {
		tx.up.Close()
	}
	if len(tx.rcpts) > 0 {
		e := r.event(s, peer, "message", nil)
		e.Action = audit.Aborted
		r.record(ctx, e)
		r.Metrics.Message(string(e.Action))
	}
	s.tx = nil
}

// event starts an audit event for the state of the session. A nil err means
// that the relay took what the client sent.
func (r *Relay) event(s *session, peer smtpd.Peer, stage string, err error) audit.Event {
	e := audit.Event{
		Time:       time.Now().UTC(),
		Stage:      stage,
		Action:     audit.Accepted,
		Session:    s.id,
		ClientIP:   s.ip.String(),
		ClientName: s.clientName,
		Helo:       peer.HeloName,
		RBL:        s.rbl,
	}
	if peer.TLS != nil {
		e.TLS = tls.VersionName(peer.TLS.Version)
	}
	if s.tx != nil {
		e.ID = s.tx.id
		e.Sender = s.tx.sender
		e.Recipients = s.tx.rcpts
		e.SPF = s.tx.spf.Result
		e.DurationMS = time.Since(s.tx.started).Milliseconds()
	}
	if err != nil {
		e.Action = actionFor(err)
		e.Error = err.Error()
	}
	return e
}

func actionFor(err error) audit.Action {
	var reply smtpd.Error
	switch {
	case !errors.As(err, &reply):
		return audit.Failed
	case reply.Code >= 500:
		return audit.Rejected
	default:
		return audit.Deferred
	}
}

// record writes e to the audit log. The client already has its answer from
// the upstream at that point, so a fault here goes to the operational log.
func (r *Relay) record(ctx context.Context, e audit.Event) {
	if err := r.Audit.Write(ctx, e); err != nil {
		r.Metrics.AuditLost()
		r.Logger.ErrorContext(ctx, "the audit log lost an event",
			"session", e.Session, "id", e.ID, "stage", e.Stage, "action", e.Action, "error", err)
	}
}

// enhancedPrefix matches the status code of RFC 3463 at the start of a line.
var enhancedPrefix = regexp.MustCompile(`^([245])\.(\d{1,3})\.(\d{1,3})\s+`)

// clientError returns the reply for the client: the answer of the destination,
// or a temporary error if there is none.
func clientError(err error) smtpd.Error {
	var own smtpd.Error
	if errors.As(err, &own) {
		return own
	}
	var reply *textproto.Error
	if !errors.As(err, &reply) || reply.Code < 400 || reply.Code > 599 {
		return smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 4, 1}, Message: "The connection to the mailbox server failed, the message is not delivered"}
	}

	out := smtpd.Error{Code: reply.Code}
	// 421 closes the upstream session, which the client knows nothing about.
	if out.Code == 421 {
		out.Code = 451
	}
	lines := strings.Split(reply.Msg, "\n")
	for i, line := range lines {
		if m := enhancedPrefix.FindStringSubmatch(line); m != nil {
			// The pattern permits only short numbers, so Sscan reads them.
			_, _ = fmt.Sscan(m[1]+" "+m[2]+" "+m[3], &out.Enhanced[0], &out.Enhanced[1], &out.Enhanced[2])
			line = line[len(m[0]):]
		}
		lines[i] = strings.TrimSpace(line)
	}
	// RFC 5321 limits a reply line to 512 octets.
	out.Message = truncate(strings.Join(lines, " "), 480)
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func contains(networks []netip.Prefix, ip netip.Addr) bool {
	for _, n := range networks {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// hasMailbox reports whether rcpt can exist. A domain without a list can hold
// each mailbox. A listed mailbox also takes mail with a tag, such as
// alice+news. RFC 5321 section 4.5.1 asks each domain to take mail for the
// postmaster.
func hasMailbox(mailboxes map[string][]string, rcpt string) bool {
	rcpt = strings.ToLower(rcpt)
	domain := message.Domain(rcpt)
	names, ok := mailboxes[domain]
	if !ok {
		return true
	}
	local := strings.TrimSuffix(rcpt, "@"+domain)
	base, _, _ := strings.Cut(local, "+")
	return base == "postmaster" || slices.Contains(names, local) || slices.Contains(names, base)
}

// matchesAddress reports whether the list holds addr, its domain or a parent
// of its domain.
func matchesAddress(list []string, addr string) bool {
	addr = strings.ToLower(addr)
	// The list holds an international domain in the form that DNS uses.
	if ascii, err := config.ASCIIDomain(addr); err == nil {
		addr = ascii
	}
	domain := message.Domain(addr)
	for _, entry := range list {
		if strings.Contains(entry, "@") {
			if entry == addr {
				return true
			}
			continue
		}
		if domain == entry || strings.HasSuffix(domain, "."+entry) {
			return true
		}
	}
	return false
}
