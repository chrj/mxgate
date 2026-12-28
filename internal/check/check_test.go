package check

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/emersion/go-msgauth/dkim"

	"github.com/chrj/mxgate/internal/dnstest"
	"github.com/chrj/mxgate/internal/message"
)

func peer(ip, helo string) smtpd.Peer {
	return smtpd.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}, HeloName: helo}
}

func checker(r dnstest.Resolver) Checker {
	return Checker{Resolver: r, Timeout: 5 * time.Second, MaxDKIMSignatures: 10}
}

func TestReverseName(t *testing.T) {
	c := checker(dnstest.Resolver{
		PTR: map[string][]string{"192.0.2.7": {"out.example.net."}, "192.0.2.8": {"mail.google.com."}},
		IP:  map[string][]string{"out.example.net": {"192.0.2.7"}, "mail.google.com": {"198.51.100.1"}},
	})
	for ip, want := range map[string]string{
		"192.0.2.7": "out.example.net",
		"192.0.2.8": "", // the name does not resolve back
		"192.0.2.9": "",
	} {
		got, err := c.ReverseName(context.Background(), netip.MustParseAddr(ip))
		if got != want || err != nil {
			t.Errorf("%s: got %q, %v; want %q", ip, got, err, want)
		}
	}
}

func TestListed(t *testing.T) {
	c := checker(dnstest.Resolver{
		IP: map[string][]string{
			"7.2.0.192.listed.example":  {"127.0.0.2"},
			"7.2.0.192.refused.example": {"127.255.255.254"},
			"7.2.0.192.parked.example":  {"203.0.113.1"},
			"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.listed.example": {"127.0.0.3"},
		},
		Broken: map[string]bool{"7.2.0.192.broken.example": true},
	})
	tests := map[string]struct {
		ip, zone string
		listed   bool
	}{
		"listed":         {"192.0.2.7", "listed.example", true},
		"listed IPv6":    {"2001:db8::1", "listed.example", true},
		"clean":          {"192.0.2.7", "clean.example", false},
		"refused query":  {"192.0.2.7", "refused.example", false},
		"parked domain":  {"192.0.2.7", "parked.example", false},
		"broken service": {"192.0.2.7", "broken.example", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := c.Listed(context.Background(), peer(tt.ip, ""), []string{tt.zone})
			if slices.Contains(got, tt.zone) != tt.listed {
				t.Errorf("got %v, want listed %t", got, tt.listed)
			}
		})
	}
}

// One zone without an answer must not hide the listing in the next one.
func TestListedAsksEveryZone(t *testing.T) {
	r := &names{Resolver: dnstest.Resolver{
		IP:     map[string][]string{"7.2.0.192.listed.example": {"127.0.0.2"}},
		Broken: map[string]bool{"7.2.0.192.broken.example": true},
	}}
	c := Checker{Resolver: r, Timeout: 5 * time.Second}

	got := c.Listed(context.Background(), peer("192.0.2.7", ""), []string{"broken.example", "listed.example"})
	if !slices.Equal(got, []string{"listed.example"}) {
		t.Errorf("got %v, want [listed.example]", got)
	}
	// Without the dot at the end, the resolver also tries the search domains
	// of the host.
	if want := []string{"7.2.0.192.broken.example.", "7.2.0.192.listed.example."}; !slices.Equal(r.hosts, want) {
		t.Errorf("looked %v up, want %v", r.hosts, want)
	}
}

// names records the host names that a check looks up.
type names struct {
	dnstest.Resolver
	hosts []string
}

func (n *names) LookupHost(ctx context.Context, host string) ([]string, error) {
	n.hosts = append(n.hosts, host)
	return n.Resolver.LookupHost(ctx, host)
}

func TestSPF(t *testing.T) {
	c := checker(dnstest.Resolver{
		TXT: map[string][]string{
			"example.net":            {"v=spf1 ip4:192.0.2.7 -all"},
			"example.org":            {"v=spf1 -all"},
			"xn--mnchen-3ya.example": {"v=spf1 -all"},
		},
		Broken: map[string]bool{"broken.example": true},
	})
	tests := []struct{ helo, sender, result, domain string }{
		{"mail.example", "a@Example.net", "pass", "example.net"},
		{"mail.example", "a@example.org", "fail", "example.org"},
		{"mail.example", `"x@example.net"@example.org`, "fail", "example.org"},
		{"mail.example", "a@münchen.example", "fail", "xn--mnchen-3ya.example"},
		{"mail.example", "a@none.example", "none", "none.example"},
		{"mail.example", "a@broken.example", "temperror", "broken.example"},
		{"example.net", "", "pass", "example.net"},
		{"Example.net.", "", "pass", "example.net"},
	}
	for _, tt := range tests {
		t.Run(tt.sender, func(t *testing.T) {
			got := c.SPF(context.Background(), peer("192.0.2.7", tt.helo), tt.sender)
			if got.Result != tt.result || got.Domain != tt.domain {
				t.Errorf("got %+v, want %s for %s", got, tt.result, tt.domain)
			}
		})
	}
}

func TestDKIM(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const msg = "From: a@example.net\r\nSubject: hi\r\n\r\nbody\r\n"
	var signed bytes.Buffer
	if err := dkim.Sign(&signed, strings.NewReader(msg), &dkim.SignOptions{Domain: "example.net", Selector: "s", Signer: key}); err != nil {
		t.Fatal(err)
	}
	record := map[string][]string{"s._domainkey.example.net": {"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}}

	tests := map[string]struct {
		resolver dnstest.Resolver
		msg      string
		want     []string
	}{
		"good":      {dnstest.Resolver{TXT: record}, signed.String(), []string{"pass"}},
		"changed":   {dnstest.Resolver{TXT: record}, strings.Replace(signed.String(), "body", "evil", 1), []string{"fail"}},
		"no key":    {dnstest.Resolver{}, signed.String(), []string{"permerror"}},
		"DNS fault": {dnstest.Resolver{Broken: map[string]bool{"s._domainkey.example.net": true}}, signed.String(), []string{"temperror"}},
		"unsigned":  {dnstest.Resolver{}, msg, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			results, err := checker(tt.resolver).DKIM(context.Background(), strings.NewReader(tt.msg))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range results {
				got = append(got, r.Result)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDMARC(t *testing.T) {
	c := checker(dnstest.Resolver{
		TXT: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; sp=quarantine"},
			"_dmarc.strict.com":  {"v=DMARC1; p=reject; aspf=s; adkim=s"},
			"_dmarc.testing.com": {"v=DMARC1; p=reject; pct=10"},
			"_dmarc.bad.com":     {"v=DMARC1; p=maybe"},
		},
		Broken: map[string]bool{"_dmarc.broken.com": true},
	})
	tests := map[string]struct {
		from   string
		spf    message.Result
		dkim   []message.Result
		result string
		policy Policy
	}{
		"SPF aligned":                 {"example.com", message.Result{Result: "pass", Domain: "bounce.example.com"}, nil, "pass", "reject"},
		"DKIM aligned":                {"example.com", message.Result{Result: "fail", Domain: "example.com"}, []message.Result{{Result: "pass", Domain: "example.com"}}, "pass", "reject"},
		"pass for another domain":     {"example.com", message.Result{Result: "pass", Domain: "evil.net"}, []message.Result{{Result: "pass", Domain: "evil.net"}}, "fail", "reject"},
		"public suffix is no match":   {"example.co.uk", message.Result{Result: "pass", Domain: "evil.co.uk"}, nil, "none", "none"},
		"subdomain policy":            {"sub.example.com", message.Result{Result: "none"}, nil, "fail", "quarantine"},
		"strict SPF":                  {"strict.com", message.Result{Result: "pass", Domain: "bounce.strict.com"}, nil, "fail", "reject"},
		"strict DKIM":                 {"strict.com", message.Result{}, []message.Result{{Result: "pass", Domain: "strict.com"}}, "pass", "reject"},
		"pct below 100":               {"testing.com", message.Result{}, nil, "fail", "quarantine"},
		"no record":                   {"example.org", message.Result{}, nil, "none", "none"},
		"bad record":                  {"bad.com", message.Result{}, nil, "permerror", "none"},
		"record lookup fault":         {"broken.com", message.Result{}, nil, "temperror", "none"},
		"aligned DKIM lookup fault":   {"example.com", message.Result{Result: "fail", Domain: "example.com"}, []message.Result{{Result: "temperror", Domain: "example.com"}}, "temperror", "reject"},
		"unrelated DKIM lookup fault": {"example.com", message.Result{}, []message.Result{{Result: "temperror", Domain: "evil.net"}}, "fail", "reject"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got, policy := c.DMARC(context.Background(), tt.from, tt.spf, tt.dkim)
			if got.Result != tt.result || policy != tt.policy {
				t.Errorf("got %s with policy %s, want %s with policy %s", got.Result, policy, tt.result, tt.policy)
			}
		})
	}
}
