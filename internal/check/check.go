// Package check looks up what the DNS says about a client and a message: the
// reverse name, DNS blocklists, SPF, DKIM and DMARC. It makes no decision.
package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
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

// Checker does the checks. Timeout bounds each of them.
type Checker struct {
	Resolver          spf.DNSResolver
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

// Listed returns the zones that list ip. An error for one zone does not stop
// the lookups in the others.
func (c Checker) Listed(ctx context.Context, ip netip.Addr, zones []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	var listed []string
	var errs []error
	for _, zone := range zones {
		// The dot at the end keeps the search domains of the host out.
		addrs, err := c.Resolver.LookupIPAddr(ctx, reverseLabels(ip)+"."+zone+".")
		if err != nil {
			if err := ignoreNotFound(err); err != nil {
				errs = append(errs, fmt.Errorf("look %s up in %s: %w", ip, zone, err))
			}
			continue
		}
		ok, err := isListing(addrs)
		if err != nil {
			errs = append(errs, fmt.Errorf("look %s up in %s: %w", ip, zone, err))
		}
		if ok {
			listed = append(listed, zone)
		}
	}
	return listed, errors.Join(errs...)
}

var (
	listingNet = netip.MustParsePrefix("127.0.0.0/8")
	refusalNet = netip.MustParsePrefix("127.255.255.0/24")
)

// isListing reads the answer of a blocklist. An answer in 127.255.255.0/24 is
// an error of the list, for example because the query came through a public
// resolver. Such a list gives that answer for every client.
func isListing(addrs []net.IPAddr) (bool, error) {
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if refusalNet.Contains(ip) {
			return false, fmt.Errorf("the list refused the query with %s, use a resolver that the list permits", ip)
		}
		if listingNet.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

// reverseLabels writes ip as RFC 5782 asks for: the octets of IPv4 or the
// nibbles of IPv6, the last one first.
func reverseLabels(ip netip.Addr) string {
	var labels []string
	for _, b := range ip.AsSlice() {
		if ip.Is4() {
			labels = append([]string{fmt.Sprint(b)}, labels...)
			continue
		}
		labels = append([]string{fmt.Sprintf("%x", b&0xf), fmt.Sprintf("%x", b>>4)}, labels...)
	}
	return strings.Join(labels, ".")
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
func (c Checker) SPF(ctx context.Context, ip netip.Addr, helo, sender string) message.Result {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	domain := message.Domain(sender)
	if sender == "" {
		domain = helo
	}
	ascii, err := asciiDomain(domain)
	if err != nil {
		return message.Result{Result: PermError, Domain: domain}
	}

	// The library takes the domain after the first at sign. A quoted local
	// part can hold one, and the library would then check the wrong domain.
	if sender != "" {
		local := strings.TrimSuffix(sender, "@"+domain)
		sender = strings.ReplaceAll(local, "@", "%40") + "@" + ascii
	} else {
		helo = ascii
	}

	result, _ := spf.CheckHostWithSender(ip.AsSlice(), helo, sender,
		spf.WithContext(ctx), spf.WithResolver(c.Resolver))
	return message.Result{Result: string(result), Domain: ascii}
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
