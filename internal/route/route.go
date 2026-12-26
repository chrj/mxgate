// Package route finds the destination of a recipient and opens a transaction
// with it.
package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/local"
	"github.com/chrj/mxgate/internal/message"
	"github.com/chrj/mxgate/internal/upstream"
)

// maxMX bounds the servers that the relay tries for a forward, because the
// client waits.
const maxMX = 5

// MXResolver finds the mail servers of a domain. *net.Resolver satisfies it.
type MXResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Router opens transactions. Dialer holds the configuration of the upstream,
// which also gives the timeouts of each other destination.
type Router struct {
	Config   *config.Config
	Dialer   upstream.Dialer
	Resolver MXResolver
}

// Transaction is one mail transaction with a destination. After an error of
// Send, the caller must call Close.
type Transaction interface {
	// Name says where the message goes, for the audit log.
	Name() string
	Rcpt(addr string) error
	// Send sends the message and returns the reply of the destination.
	Send(ctx context.Context, msg io.Reader) (string, error)
	Quit()
	Close()
}

// Destination is where the mail of a recipient goes.
type Destination struct {
	// Key is equal for two recipients that can share a transaction.
	Key string
	// Recipient is the address that the destination gets.
	Recipient string
	route     config.Route
}

// Find returns the destination of rcpt. A mailbox without a route goes to the
// upstream.
func (r Router) Find(rcpt string) Destination {
	route, ok := r.Config.Route(rcpt)
	if !ok {
		return Destination{Key: "upstream", Recipient: rcpt}
	}
	d := Destination{Recipient: rcpt, route: route}
	switch {
	case route.Maildir != "":
		d.Key = "maildir " + route.Maildir
	case len(route.Command) > 0:
		// A program gets one recipient.
		d.Key = "command " + strings.ToLower(rcpt)
	case route.Forward != "":
		d.Recipient = route.Forward
		d.Key = fmt.Sprintf("forward %s %s %t", strings.ToLower(message.Domain(route.Forward)), route.Sender, r.requireTLS(route))
	default:
		d.Key = fmt.Sprintf("smtp %s %t", strings.Join(route.SMTP, " "), r.requireTLS(route))
	}
	return d
}

// Begin opens a transaction with d for a message from sender.
func (r Router) Begin(ctx context.Context, d Destination, sender string) (Transaction, error) {
	switch {
	case d.route.Maildir != "":
		return &maildir{dir: local.Maildir(d.route.Maildir), sender: sender, hostname: r.Config.Hostname}, nil
	case len(d.route.Command) > 0:
		return &program{command: d.route.Command, sender: sender, recipient: d.Recipient, timeout: r.Dialer.Config.DataTimeout}, nil
	}

	dialer, err := r.dialer(ctx, d.route)
	if err != nil {
		return nil, err
	}
	// The null sender marks a bounce. It stays, so that a bounce never causes
	// another one.
	if d.route.Sender != "" && sender != "" {
		sender = d.route.Sender
	}
	t, err := dialer.Begin(ctx, sender)
	if err != nil {
		return nil, err
	}
	return remote{t}, nil
}

// Probe makes sure that the relay can reach the upstream and the destination of
// each route. It delivers nothing.
func (r Router) Probe(ctx context.Context) error {
	var errs []error
	if err := r.Dialer.Probe(ctx); err != nil {
		errs = append(errs, fmt.Errorf("upstream.addresses: %w", err))
	}
	for addr, route := range r.Config.Routes {
		if err := r.probe(ctx, route); err != nil {
			errs = append(errs, fmt.Errorf("routes: %q: %w", addr, err))
		}
	}
	return errors.Join(errs...)
}

func (r Router) probe(ctx context.Context, route config.Route) error {
	switch {
	case route.Maildir != "":
		return local.Maildir(route.Maildir).Check()
	case len(route.Command) > 0:
		return local.Program(route.Command).Check()
	}
	dialer, err := r.dialer(ctx, route)
	if err != nil {
		return err
	}
	return dialer.Probe(ctx)
}

func (r Router) requireTLS(route config.Route) bool {
	if route.RequireTLS != nil {
		return *route.RequireTLS
	}
	return r.Dialer.Config.RequireTLS
}

// dialer returns the dialer for a route to another server. The zero route is
// the upstream.
func (r Router) dialer(ctx context.Context, route config.Route) (upstream.Dialer, error) {
	d := r.Dialer
	d.Config.RequireTLS = r.requireTLS(route)
	switch {
	case route.Forward != "":
		addrs, err := r.exchangers(ctx, message.Domain(route.Forward))
		if err != nil {
			return d, err
		}
		d.Config.Addresses = addrs
	case len(route.SMTP) > 0:
		d.Config.Addresses = route.SMTP
	}
	return d, nil
}

// exchangers returns the mail servers of domain in the order of RFC 5321
// section 5.1.
func (r Router) exchangers(ctx context.Context, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Config.DNS.Timeout.D())
	defer cancel()

	// The dot at the end keeps the search domains of the host out.
	records, err := r.Resolver.LookupMX(ctx, domain+".")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return []string{net.JoinHostPort(domain, "25")}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look the mail servers of %s up: %w", domain, err)
	}

	if len(records) == 0 {
		return []string{net.JoinHostPort(domain, "25")}, nil // the name has only a CNAME
	}

	// A server sends the message back here if its preference is not better than
	// the one of this relay.
	own := slices.IndexFunc(records, func(mx *net.MX) bool {
		return strings.EqualFold(strings.TrimSuffix(mx.Host, "."), r.Config.Hostname)
	})
	var addrs []string
	for _, mx := range records {
		if own >= 0 && mx.Pref >= records[own].Pref {
			break
		}
		host := strings.TrimSuffix(mx.Host, ".")
		if host == "" {
			return nil, fmt.Errorf("%w: %s has a null MX record, correct the route", errNoMail, domain)
		}
		addrs = append(addrs, net.JoinHostPort(host, "25"))
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("the best MX record of %s is this relay, correct the route", domain)
	}
	return addrs[:min(len(addrs), maxMX)], nil
}

// errNoMail is the reply of RFC 7505 for a domain that takes no mail.
var errNoMail = smtpd.Error{Code: 556, Enhanced: smtpd.EnhancedCode{5, 1, 10}, Message: "The address that this mailbox forwards to takes no mail"}

type remote struct{ *upstream.Transaction }

func (t remote) Name() string { return t.Addr }

func (t remote) Send(_ context.Context, msg io.Reader) (string, error) {
	return t.Transaction.Send(msg)
}

// atOnce is the part of a local transaction that does nothing: a local
// destination does its work in Send.
type atOnce struct{}

func (atOnce) Rcpt(string) error { return nil }
func (atOnce) Quit()             {}
func (atOnce) Close()            {}

type maildir struct {
	atOnce
	dir              local.Maildir
	sender, hostname string
}

func (t *maildir) Name() string { return "maildir:" + string(t.dir) }

func (t *maildir) Send(_ context.Context, msg io.Reader) (string, error) {
	return t.dir.Deliver(t.sender, t.hostname, msg)
}

type program struct {
	atOnce
	command           local.Program
	sender, recipient string
	timeout           config.Duration
}

func (t *program) Name() string { return "command:" + t.command[0] }

func (t *program) Send(ctx context.Context, msg io.Reader) (string, error) {
	return t.command.Deliver(ctx, t.timeout.D(), t.sender, t.recipient, msg)
}
