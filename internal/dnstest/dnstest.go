// Package dnstest gives the tests a resolver that answers from maps.
package dnstest

import (
	"context"
	"net"
	"strings"
)

// Resolver answers DNS lookups from its maps. The names have no dot at the
// end. A name in Broken gives a temporary error, and each name that no map
// holds gives "not found".
type Resolver struct {
	TXT    map[string][]string
	IP     map[string][]string
	PTR    map[string][]string
	MX     map[string][]net.MX
	Broken map[string]bool
}

func (r Resolver) find(ctx context.Context, m map[string][]string, name string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: name, IsTimeout: true, IsTemporary: true}
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if r.Broken[name] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	if v, ok := m[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// LookupTXT looks name up in TXT.
func (r Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.find(ctx, r.TXT, name)
}

// LookupMX looks name up in MX. The records keep their order. A name without
// records gives no error, as net.Resolver does for a name that has only a CNAME.
func (r Resolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	found, ok := r.MX[strings.ToLower(strings.TrimSuffix(name, "."))]
	if !ok {
		_, err := r.find(ctx, nil, name)
		return nil, err
	}
	var records []*net.MX
	for _, mx := range found {
		records = append(records, &mx)
	}
	return records, nil
}

// LookupIPAddr looks host up in IP.
func (r Resolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	found, err := r.find(ctx, r.IP, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]net.IPAddr, 0, len(found))
	for _, s := range found {
		addrs = append(addrs, net.IPAddr{IP: net.ParseIP(s)})
	}
	return addrs, nil
}

// LookupHost looks host up in IP.
func (r Resolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return r.find(ctx, r.IP, host)
}

// LookupAddr looks addr up in PTR.
func (r Resolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return r.find(ctx, r.PTR, addr)
}
