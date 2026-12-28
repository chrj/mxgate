package relay

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
	"github.com/chrj/mxgate/internal/message"
)

func TestNetworkOfAClient(t *testing.T) {
	for name, tt := range map[string]struct {
		ipv4, ipv6 int
		ip, want   string
	}{
		"IPv4 address":     {32, 64, "192.0.2.7", "192.0.2.7/32"},
		"IPv4 network":     {24, 64, "192.0.2.7", "192.0.2.0/24"},
		"IPv4 in IPv6":     {24, 64, "::ffff:192.0.2.7", "192.0.2.0/24"},
		"IPv6 network":     {32, 64, "2001:db8:1:2:3::7", "2001:db8:1:2::/64"},
		"IPv6 site":        {32, 48, "2001:db8:1:2:3::7", "2001:db8:1::/48"},
		"IPv6 with a zone": {32, 64, "fe80::1%eth0", "fe80::/64"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimits(config.RateLimit{IPv4Prefix: tt.ipv4, IPv6Prefix: tt.ipv6})
			if got := l.network(netip.MustParseAddr(tt.ip)).String(); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMessageLimits(t *testing.T) {
	one := config.Rate{PerMinute: 0.001, Burst: 1}
	messages := func(c *config.Config) { c.RateLimit.Messages = config.Limit{Enabled: true, Rate: one} }
	domains := func(c *config.Config) {
		c.RateLimit.SenderDomains.Limit = config.Limit{Enabled: true, Rate: one}
	}

	for name, tt := range map[string]struct {
		config  func(*config.Config)
		senders []string
		to      string // the recipient of the first message
		want    []int
		metric  string
	}{
		"defaults": {
			senders: []string{"a@example.net", "a@example.net", "a@example.net"},
			want:    []int{250, 250, 250},
		},
		"network, any sender": {
			config:  messages,
			senders: []string{"a@example.net", "a@forwarded.example"},
			want:    []int{250, 450},
			metric:  `mxgate_filter_matches_total{action="defer",filter="rate_limit.messages"} 1`,
		},
		"network, a refused recipient does not count": {
			config:  messages,
			senders: []string{"a@example.net", "a@example.net"},
			to:      "user@example.org",
			want:    []int{550, 250},
		},
		"trusted network": {
			config: func(c *config.Config) {
				messages(c)
				domains(c)
				c.Filter.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			},
			senders: []string{"a@example.net", "a@example.net"},
			want:    []int{250, 250},
		},
		"domain": {
			config:  domains,
			senders: []string{"a@example.net", "b@example.net"},
			want:    []int{250, 450},
			metric:  `mxgate_filter_matches_total{action="defer",filter="rate_limit.sender_domains"} 1`,
		},
		"domain and its subdomain": {
			config:  domains,
			senders: []string{"a@example.net", "a@news.example.net"},
			want:    []int{250, 450},
		},
		"domain without SPF pass": {
			config:  domains,
			senders: []string{"a@forwarded.example", "a@forwarded.example"},
			want:    []int{250, 250},
		},
		"a false sender does not use up the limit": {
			config: func(c *config.Config) {
				domains(c)
				c.Filter.SPF = config.Off
			},
			senders: []string{"a@neutral.example.net", "a@neutral.example.net", "a@example.net"},
			want:    []int{250, 250, 250},
		},
		"exception": {
			config: func(c *config.Config) {
				domains(c)
				c.RateLimit.SenderDomains.Exceptions = map[string]config.Rate{"example.net": {PerMinute: 0.001, Burst: 2}}
			},
			senders: []string{"a@example.net", "a@news.example.net", "a@example.net"},
			want:    []int{250, 250, 450},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{config: tt.config, dns: func(r *dnstest.Resolver) {
				r.TXT["news.example.net"] = []string{"v=spf1 ip4:192.0.2.7 -all"}
				r.TXT["neutral.example.net"] = []string{"v=spf1 ?all"}
			}})
			for i, sender := range tt.senders {
				to := "user@example.com"
				if i == 0 && tt.to != "" {
					to = tt.to
				}
				if got := w.send(sender, to, good); got != tt.want[i] {
					t.Errorf("message %d from %s: got %d, want %d", i+1, sender, got, tt.want[i])
				}
			}
			if got := w.scrape(); !strings.Contains(got, tt.metric) {
				t.Errorf("%q is missing in:\n%s", tt.metric, got)
			}
		})
	}
}

func TestMessageWithManyRecipientsCountsOnce(t *testing.T) {
	w := newWorld(t, options{config: func(c *config.Config) {
		c.RateLimit.Messages = config.Limit{Enabled: true, Rate: config.Rate{PerMinute: 0.001, Burst: 1}}
	}})
	c := w.relay.Dial()
	defer func() { _ = c.Close() }()
	begin := func(recipients ...string) error {
		if err := c.Mail("a@example.net"); err != nil {
			return err
		}
		for _, rcpt := range recipients {
			if err := c.Rcpt(rcpt); err != nil {
				return err
			}
		}
		return c.Reset()
	}
	if err := begin("a@example.com", "b@example.com"); err != nil {
		t.Fatalf("the first message: %v", err)
	}

	err := begin("a@example.com")
	if code(t, err) != 450 || !strings.Contains(err.Error(), "Too many messages from 192.0.2.7/32, the limit is 0.001 each minute after a burst of 1") {
		t.Errorf("the second message in the session: got %v, want 450 with the limit", err)
	}

	_ = c.Close() // events waits for the end of the session

	var deferred []string
	for _, e := range w.events() {
		if e.Action == "deferred" {
			deferred = append(deferred, e.Stage)
		}
	}
	if !slices.Equal(deferred, []string{"recipient"}) {
		t.Errorf("got the deferred audit events %v, want one for the recipient", deferred)
	}
}

func TestBothFormsOfADomainShareALimit(t *testing.T) {
	l := newLimits(config.RateLimit{IPv4Prefix: 32, IPv6Prefix: 64, SenderDomains: config.SenderDomains{
		Limit: config.Limit{Enabled: true, Rate: config.Rate{PerMinute: 0.001, Burst: 1}},
	}})
	ip := netip.MustParseAddr("192.0.2.7")
	if key, _ := l.message(ip, message.Result{Result: "pass", Domain: "b\u00fccher.example"}); key != "" {
		t.Fatalf("the first message is over the limit %s", key)
	}
	if key, _ := l.message(ip, message.Result{Result: "pass", Domain: "xn--bcher-kva.example"}); key != "rate_limit.sender_domains" {
		t.Errorf("got the limit %q for the second message, want rate_limit.sender_domains", key)
	}
}

// SPF checks the HELO name of a bounce, and that name can have a dot at the end.
func TestDomainWithADotAtTheEndSharesTheLimit(t *testing.T) {
	rate := config.Rate{PerMinute: 0.001, Burst: 1}
	for name, domains := range map[string]config.SenderDomains{
		"domain":    {Limit: config.Limit{Enabled: true, Rate: rate}},
		"exception": {Limit: config.Limit{Enabled: true, Rate: config.Rate{PerMinute: 1, Burst: 9}}, Exceptions: map[string]config.Rate{"example.net": rate}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, options{
				config: func(c *config.Config) { c.RateLimit.SenderDomains = domains },
				dns:    func(r *dnstest.Resolver) { r.TXT["news.example.net"] = []string{"v=spf1 ip4:192.0.2.7 -all"} },
			})
			c := w.relay.Dial()
			defer func() { _ = c.Close() }()
			for _, step := range []struct {
				command string
				want    int
			}{
				{"EHLO example.net", 250}, {"MAIL FROM:<>", 250}, {"RCPT TO:<user@example.com>", 250}, {"RSET", 250},
				{"EHLO news.example.net.", 250}, {"MAIL FROM:<>", 250}, {"RCPT TO:<user@example.com>", 450},
			} {
				if err := c.Text.PrintfLine("%s", step.command); err != nil {
					t.Fatal(err)
				}
				if got, msg, err := c.Text.ReadResponse(0); err != nil || got != step.want {
					t.Fatalf("%s: got %d %s, %v, want %d", step.command, got, msg, err, step.want)
				}
			}
		})
	}
}
