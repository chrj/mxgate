package relay

import (
	"fmt"
	"net/netip"

	"github.com/chrj/keyrate"
	"github.com/chrj/smtpd/v2"
	"golang.org/x/time/rate"

	"github.com/chrj/mxgate/internal/check"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/message"
)

// maxBuckets is the number of networks or domains that a limit remembers. The
// one without mail for the longest time goes first. A client that takes many
// addresses can then not fill the memory.
const maxBuckets = 1 << 16

// limits holds the buckets of the rate limits. A limit that is off is nil.
type limits struct {
	config      config.RateLimit
	connections *keyrate.Limiters[netip.Prefix]
	messages    *keyrate.Limiters[netip.Prefix]
	domains     *keyrate.Limiters[string]
	exceptions  map[string]*rate.Limiter
}

func newLimits(c config.RateLimit) *limits {
	l := &limits{config: c}
	if c.Connections.Enabled {
		l.connections = newBuckets[netip.Prefix](c.Connections.Rate)
	}
	if c.Messages.Enabled {
		l.messages = newBuckets[netip.Prefix](c.Messages.Rate)
	}
	if c.SenderDomains.Enabled {
		l.domains = newBuckets[string](c.SenderDomains.Rate)
		l.exceptions = make(map[string]*rate.Limiter, len(c.SenderDomains.Exceptions))
		for domain, r := range c.SenderDomains.Exceptions {
			l.exceptions[domain] = rate.NewLimiter(perSecond(r), r.Burst)
		}
	}
	return l
}

func newBuckets[K comparable](r config.Rate) *keyrate.Limiters[K] {
	return keyrate.New[K](perSecond(r), r.Burst, keyrate.WithMaxSize(maxBuckets))
}

func perSecond(r config.Rate) rate.Limit {
	return rate.Limit(r.PerMinute / 60)
}

// network returns the network that shares one bucket with ip.
func (l *limits) network(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := l.config.IPv6Prefix
	if ip.Is4() {
		bits = l.config.IPv4Prefix
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

// connection counts a connection. An error is the reply for a client over the
// limit.
func (l *limits) connection(ip netip.Addr) error {
	network := l.network(ip)
	if l.connections == nil || l.connections.Allow(network) {
		return nil
	}
	return overLimit(421, "connections from "+network.String(), l.config.Connections.Rate)
}

// message counts a message for the network of the client, and for the domain
// that SPF confirms. It returns the key of the limit that the client is over,
// and the reply. The key is empty if the client is over no limit.
//
// A sender without the SPF result pass does not count for its domain. Its
// address can be false, and one client could then use up the limit of another
// domain.
func (l *limits) message(ip netip.Addr, spf message.Result) (string, smtpd.Error) {
	network := l.network(ip)
	if l.messages != nil && !l.messages.Allow(network) {
		return "rate_limit.messages", overLimit(450, "messages from "+network.String(), l.config.Messages.Rate)
	}
	if l.domains == nil || spf.Result != check.Pass {
		return "", smtpd.Error{}
	}

	domain := spf.Domain
	if ascii, err := config.ASCIIDomain(domain); err == nil { // SPF took the name, so it stays as it is after an error
		domain = ascii
	}
	domain = config.OrgDomain(domain)
	if exception, ok := l.exceptions[domain]; ok {
		if exception.Allow() {
			return "", smtpd.Error{}
		}
		return "rate_limit.sender_domains", overLimit(450, "messages from "+domain, l.config.SenderDomains.Exceptions[domain])
	}
	if l.domains.Allow(domain) {
		return "", smtpd.Error{}
	}
	return "rate_limit.sender_domains", overLimit(450, "messages from "+domain, l.config.SenderDomains.Rate)
}

// overLimit returns the reply for a client over a limit. The code is 421 if the
// connection closes after the reply, and 450 if it stays open.
func overLimit(code int, what string, r config.Rate) smtpd.Error {
	return smtpd.Error{
		Code:     code,
		Enhanced: smtpd.EnhancedCode{4, 7, 1},
		Message:  fmt.Sprintf("Too many %s, the limit is %g each minute after a burst of %d", what, r.PerMinute, r.Burst),
	}
}
