// Package check looks up what the DNS says about a client and a message: the
// reverse name, DNS blocklists, SPF, DKIM and DMARC. It makes no decision.
package check

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/middleware"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/chrj/google-workspace-relay/internal/message"
)

// The results of RFC 8601 that the relay makes decisions on.
const (
	Pass      = "pass"
	Fail      = "fail"
	None      = "none"
	TempError = "temperror"
	PermError = "permerror"
)

// Resolver does the DNS lookups. *net.Resolver satisfies it.
type Resolver interface {
	spf.DNSResolver
	middleware.DNSResolver
}

// Checker does the checks. Timeout bounds each of them.
type Checker struct {
	Resolver          Resolver
	Timeout           time.Duration
	MaxDKIMSignatures int
}

// ReverseName returns a name of ip that also resolves to ip, or the empty
// string if there is none. The owner of an address can give it any reverse
// name, so a name that does not resolve back proves nothing.
func (c Checker) ReverseName(ctx context.Context, ip netip.Addr) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	names, err := c.Resolver.LookupAddr(ctx, ip.String())
	if err != nil {
		return "", ignoreNotFound(err)
	}

	var errs []error
	for _, name := range names[:min(len(names), 5)] {
		addrs, err := c.Resolver.LookupIPAddr(ctx, name)
		if err != nil {
			errs = append(errs, ignoreNotFound(err))
			continue
		}
		for _, a := range addrs {
			if got, ok := netip.AddrFromSlice(a.IP); ok && got.Unmap() == ip {
				return strings.TrimSuffix(name, "."), nil
			}
		}
	}
	return "", errors.Join(errs...)
}

// Listed returns the zones that list the client. A zone whose lookup fails
// counts as clean, and the checker of smtpd writes the error to the log.
func (c Checker) Listed(ctx context.Context, peer smtpd.Peer, zones []string) []string {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	// The dot at the end keeps the search domains of the host out.
	names := make([]string, 0, len(zones))
	for _, zone := range zones {
		names = append(names, strings.TrimSuffix(zone, ".")+".")
	}

	var listed []string
	for _, l := range middleware.RBL(names, middleware.WithRBLResolver(c.Resolver)).Check(ctx, peer) {
		listed = append(listed, strings.TrimSuffix(l.List, "."))
	}
	return listed
}

func ignoreNotFound(err error) error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil
	}
	return err
}

// SPF checks the sender, or the HELO name if the sender is empty. The Domain
// of the result is the one that the client address speaks for.
func (c Checker) SPF(ctx context.Context, peer smtpd.Peer, sender string) message.Result {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	res := middleware.SPF(middleware.WithSPFResolver(c.Resolver)).Check(ctx, peer, sender)
	return message.Result{Result: string(res.Result), Domain: strings.ToLower(res.Domain)}
}

// asciiDomain returns domain in lower case, with A-labels for its labels of
// Unicode. A domain in US-ASCII takes no IDNA rules, because the DNS holds
// names that those rules refuse.
func asciiDomain(domain string) (string, error) {
	for i := range len(domain) {
		if domain[i] >= 0x80 {
			return idna.Lookup.ToASCII(domain)
		}
	}
	return strings.ToLower(domain), nil
}

// orgDomain returns the domain under the public suffix. A public suffix is its
// own organizational domain.
func orgDomain(domain string) string {
	org, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return domain
	}
	return org
}
