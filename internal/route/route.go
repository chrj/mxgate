// Package route finds the destination of a recipient and opens a transaction
// with it.
package route

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/local"
	"github.com/chrj/mxgate/internal/message"
	"github.com/chrj/mxgate/internal/metrics"
	"github.com/chrj/mxgate/internal/upstream"
)

// maxMX bounds the servers that the relay tries for a forward, because the
// client waits.
const maxMX = 5

// MXResolver finds the mail servers of a domain. *net.Resolver satisfies it.
type MXResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// Router opens transactions. Dialer holds what all destinations share, and the
// router sets its addresses.
type Router struct {
	Config   *config.Config
	Dialer   upstream.Dialer
	Resolver MXResolver
}

// Destination is where the mail of a recipient goes.
type Destination struct {
	// Key is equal for two recipients that can share a transaction.
	Key   string
	parts []part
}

// part is one target of a destination.
type part struct {
	route     config.Route
	recipient string // the address that the target gets
}

// Find returns the destination of rcpt. It returns false if rcpt has no route.
func (r Router) Find(rcpt string) (Destination, bool) {
	route, ok := r.Config.Route(rcpt)
	if !ok {
		return Destination{}, false
	}

	var d Destination
	var keys []string
	servers := 0
	for _, t := range route.Targets() {
		p := part{route: t, recipient: rcpt}
		switch {
		case t.Maildir != "":
			keys = append(keys, "maildir "+t.Maildir)
		case len(t.Command) > 0:
			// A program gets one recipient.
			keys = append(keys, "command "+strings.ToLower(rcpt))
		case t.Forward != "":
			servers++
			p.recipient = t.Forward
			keys = append(keys, fmt.Sprintf("forward %s %s %v", strings.ToLower(message.Domain(t.Forward)), t.Sender, r.settings(t)))
		default:
			servers++
			p.recipient = cmp.Or(t.Recipient, rcpt)
			keys = append(keys, fmt.Sprintf("smtp %s %v", strings.Join(t.SMTP, " "), r.settings(t)))
		}
		d.parts = append(d.parts, p)
	}
	if servers > 1 {
		// SMTP cannot take a recipient back. If one server refuses a second
		// recipient, another one can already have it.
		keys = append(keys, "for "+strings.ToLower(rcpt))
	}
	d.Key = strings.Join(keys, ", ")
	return d, true
}

// Begin opens a transaction with each target of d for a message from sender.
func (r Router) Begin(ctx context.Context, d Destination, sender string) (*Transaction, error) {
	t := &Transaction{metrics: r.Dialer.Metrics}
	for _, p := range d.parts {
		target, err := r.begin(ctx, p, sender)
		if err != nil {
			t.Close()
			return nil, err
		}
		t.targets = append(t.targets, target)
	}
	return t, nil
}

func (r Router) begin(ctx context.Context, p part, sender string) (target, error) {
	switch {
	case p.route.Maildir != "":
		return &maildir{dir: local.Maildir(p.route.Maildir), sender: sender, hostname: r.Config.Hostname}, nil
	case len(p.route.Command) > 0:
		return &program{command: p.route.Command, sender: sender, recipient: p.recipient, timeout: r.Dialer.Config.DataTimeout}, nil
	}

	start := time.Now()
	dialer, err := r.dialer(ctx, p.route)
	if p.route.Forward != "" {
		r.Dialer.Metrics.Upstream(message.Domain(p.route.Forward), metrics.Lookup, start, err)
	}
	if err != nil {
		return nil, err
	}
	// The null sender marks a bounce. It stays, so that a bounce never causes
	// another one.
	if p.route.Sender != "" && sender != "" {
		sender = p.route.Sender
	}
	tx, err := dialer.Begin(ctx, sender)
	if err != nil {
		return nil, err
	}
	return server{tx: tx}, nil
}

// Probe makes sure that the relay can reach each destination. It delivers
// nothing.
func (r Router) Probe(ctx context.Context) error {
	var errs []error
	for name, d := range r.Config.Destinations {
		if err := r.probe(ctx, d); err != nil {
			errs = append(errs, fmt.Errorf("destinations.%s: %w", name, err))
		}
	}
	for addr, route := range r.Config.Routes {
		for _, target := range route.Targets() {
			if target.To != "" {
				continue // the loop over the destinations has it
			}
			if err := r.probe(ctx, target); err != nil {
				errs = append(errs, fmt.Errorf("routes: %q: %w", addr, err))
			}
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

// settings returns the settings for the connections of route.
func (r Router) settings(route config.Route) config.Outgoing {
	o := r.Dialer.Config
	if route.RequireTLS != nil {
		o.RequireTLS = *route.RequireTLS
	}
	o.MinTLSVersion = cmp.Or(route.MinTLSVersion, o.MinTLSVersion)
	return o
}

// dialer returns the dialer for a route to a server.
func (r Router) dialer(ctx context.Context, route config.Route) (upstream.Dialer, error) {
	d := r.Dialer
	d.Config = r.settings(route)
	d.Addresses = route.SMTP
	if route.Forward != "" {
		var err error
		if d.Addresses, err = r.exchangers(ctx, message.Domain(route.Forward)); err != nil {
			return d, err
		}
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
		host := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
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
