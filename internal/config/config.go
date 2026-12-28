// Package config reads the TOML configuration file of the relay.
package config

import (
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Action is what the relay does with a message that a filter matches.
type Action string

const (
	// Off disables the filter.
	Off Action = "off"
	// Tag relays the message with the verdict "spam" in its header.
	Tag Action = "tag"
	// Reject refuses the message. For DMARC, it applies the policy that the
	// domain of the From header publishes.
	Reject Action = "reject"
)

// prefixPattern keeps the relay from the removal of a standard field, such as
// Received.
var prefixPattern = regexp.MustCompile(`^X-([A-Za-z0-9]+-)+$`)

// Config is the configuration of the relay. The README describes each key.
type Config struct {
	Listen   []string `toml:"listen"`
	Hostname string   `toml:"hostname"`
	Greeting string   `toml:"greeting"`
	Domains  []string `toml:"domains"`
	// Mailboxes holds the local parts of the addresses that exist, by domain.
	// For a domain without an entry, the routes and their servers decide.
	Mailboxes map[string][]string `toml:"mailboxes"`
	// Routes holds the destination of each mailbox, by address. An address can
	// be a pattern of path.Match. A mailbox without a route does not exist.
	Routes map[string]Route `toml:"routes"`
	// Destinations holds the routes that To can name. Parse puts them in Routes.
	Destinations    map[string]Route `toml:"destinations"`
	SpoolDir        string           `toml:"spool_dir"`
	ShutdownTimeout Duration         `toml:"shutdown_timeout"`
	Log             Log              `toml:"log"`
	Audit           Audit            `toml:"audit"`
	HTTP            HTTP             `toml:"http"`
	TLS             TLS              `toml:"tls"`
	Outgoing        Outgoing         `toml:"outgoing"`
	DNS             DNS              `toml:"dns"`
	Limits          Limits           `toml:"limits"`
	RateLimit       RateLimit        `toml:"rate_limit"`
	Headers         Headers          `toml:"headers"`
	Filter          Filter           `toml:"filter"`
}

// Duration is a time.Duration that the file holds as a string, such as "30s".
type Duration time.Duration

// UnmarshalText reads the form of time.ParseDuration.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// D returns d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Log configures the operational log on the standard error.
type Log struct {
	Level  slog.Level `toml:"level"`
	Format string     `toml:"format"` // text or json
}

// Audit configures the audit log. The file "-" is the standard output.
type Audit struct {
	File   string `toml:"file"`
	Format string `toml:"format"` // text or json
}

// HTTP configures the server for the health checks and the metrics. Without an
// address, the relay does not start it.
type HTTP struct {
	Listen string `toml:"listen"`
}

// TLS configures STARTTLS for the clients. Without a certificate, the relay
// does not offer STARTTLS.
type TLS struct {
	CertFile   string `toml:"cert_file"`
	KeyFile    string `toml:"key_file"`
	MinVersion string `toml:"min_version"` // 1.2 or 1.3
	// Require refuses mail from a client that does not use STARTTLS.
	// RequireFrom and RequireFor do this only for some senders and recipients.
	// They hold addresses and domains. A domain also matches its subdomains.
	Require     bool     `toml:"require"`
	RequireFrom []string `toml:"require_from"`
	RequireFor  []string `toml:"require_for"`
}

// Version returns MinVersion as a constant of crypto/tls.
func (t TLS) Version() uint16 { return tlsVersion(t.MinVersion) }

func tlsVersion(v string) uint16 {
	if v == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// Outgoing configures the connections to all other mail servers.
type Outgoing struct {
	// RequireTLS refuses a server that does not offer STARTTLS. The relay always
	// checks the certificate of a server that offers it. A route can replace
	// this value.
	RequireTLS bool `toml:"require_tls"`
	// MinTLSVersion is for a server that offers STARTTLS. A route can replace it.
	MinTLSVersion string `toml:"min_tls_version"` // 1.2 or 1.3
	// LocalAddress is the address of this host that the connections come from.
	// Without it, the system selects one.
	LocalAddress   netip.Addr `toml:"local_address"`
	ConnectTimeout Duration   `toml:"connect_timeout"`
	CommandTimeout Duration   `toml:"command_timeout"`
	DataTimeout    Duration   `toml:"data_timeout"`
}

// Version returns MinTLSVersion as a constant of crypto/tls.
func (o Outgoing) Version() uint16 { return tlsVersion(o.MinTLSVersion) }

// Route is the destination of a mailbox. Exactly one of Copy, To, Maildir,
// Command, Forward and SMTP is set.
type Route struct {
	// Copy holds the routes that each get the message.
	Copy []Route `toml:"copy"`
	// To is the name of a destination. After Parse, the route also holds the
	// values of that destination.
	To string `toml:"to"`
	// Maildir is the path of a Maildir on this host.
	Maildir string `toml:"maildir"`
	// Command is a program with its arguments. It reads the message from its
	// standard input.
	Command []string `toml:"command"`
	// Forward is an address at another domain. The relay sends the message to
	// the mail servers of that domain.
	Forward string `toml:"forward"`
	// Sender replaces the envelope sender of a forward, so that its SPF check
	// can pass. The null sender stays.
	Sender string `toml:"sender"`
	// SMTP holds the "host:port" of servers. The relay tries them in order.
	SMTP []string `toml:"smtp"`
	// Recipient replaces the recipient that a server of SMTP gets.
	Recipient string `toml:"recipient"`
	// RequireTLS and MinTLSVersion are for Forward and SMTP. Without them, the
	// values of Outgoing apply.
	RequireTLS    *bool  `toml:"require_tls"`
	MinTLSVersion string `toml:"min_tls_version"`
	// RBL is the name of an entry in the Policies of Filter.RBL. Without it, the
	// actions of the lists apply. Only a route of a mailbox can have it.
	RBL string `toml:"rbl"`
}

// Targets returns the routes that each get the message: the ones of Copy, or r
// itself.
func (r Route) Targets() []Route {
	if len(r.Copy) > 0 {
		return r.Copy
	}
	return []Route{r}
}

// Route returns the route of the mailbox rcpt.
func (c *Config) Route(rcpt string) (Route, bool) {
	route, ok := c.Routes[c.findRoute(rcpt)]
	return route, ok
}

// RouteNames reports whether a route names the mailbox rcpt. A route for each
// mailbox of a domain, such as *@example.com, names none of them.
func (c *Config) RouteNames(rcpt string) bool {
	local, _ := splitAddress(c.findRoute(rcpt))
	return strings.Trim(local, "*?") != ""
}

// findRoute returns the address of the most specific route that matches rcpt,
// or the empty string.
func (c *Config) findRoute(rcpt string) string {
	if !strings.Contains(rcpt, "@") {
		return ""
	}
	best := ""
	for pattern := range c.Routes {
		if matchesMailbox(pattern, rcpt) && (best == "" || moreSpecific(pattern, best)) {
			best = pattern
		}
	}
	return best
}

// matchesMailbox reports whether pattern matches rcpt, with or without its tag.
// A star does not match the at sign before the domain.
func matchesMailbox(pattern, rcpt string) bool {
	patternLocal, patternDomain := splitAddress(pattern)
	local, domain := splitAddress(strings.ToLower(rcpt))
	base, _, _ := strings.Cut(local, "+")
	return matches(patternDomain, domain) && (matches(patternLocal, local) || matches(patternLocal, base))
}

// matches reports whether the pattern matches the whole of s. The pattern has
// the syntax of path.Match. For path.Match, a star does not match a slash. An
// address can hold a slash, so matches hides it.
func matches(pattern, s string) bool {
	hide := func(s string) string { return strings.ReplaceAll(s, "/", "\x00") }
	ok, err := path.Match(hide(pattern), hide(s))
	return ok && err == nil // validateRoute refuses a bad pattern
}

// wildcard matches each part of a pattern that does not stand for itself.
var wildcard = regexp.MustCompile(`[*?]|\[(\\.|[^\]\\])+\]|\\.`)

// moreSpecific reports whether the pattern a wins over b. The part before the at
// sign decides first, so that abuse@* wins over *@example.com. The order of the
// characters comes last, so that the result is always the same.
func moreSpecific(a, b string) bool {
	aLocal, aDomain := splitAddress(a)
	bLocal, bDomain := splitAddress(b)
	return cmp.Or(
		cmp.Compare(fixed(aLocal), fixed(bLocal)),
		cmp.Compare(fixed(aDomain), fixed(bDomain)),
		cmp.Compare(strings.Count(b, "*"), strings.Count(a, "*")),
		cmp.Compare(a, b),
	) > 0
}

// fixed returns the number of bytes of pattern that stand for themselves.
func fixed(pattern string) int { return len(wildcard.ReplaceAllString(pattern, "")) }

// splitAddress returns the part of addr before the last at sign and the part
// after it.
func splitAddress(addr string) (local, domain string) {
	at := strings.LastIndex(addr, "@")
	return addr[:max(at, 0)], addr[at+1:]
}

// DNS configures the lookups of the relay.
type DNS struct {
	// Server is the "host:port" of a resolver. Empty means the resolver of
	// the system.
	Server string `toml:"server"`
	// Timeout bounds each check, such as SPF, with all of its lookups.
	Timeout Duration `toml:"timeout"`
}

// Limits bounds what one client can use.
type Limits struct {
	MaxConnections        int      `toml:"max_connections"`
	MaxRecipients         int      `toml:"max_recipients"`
	MaxRejectedRecipients int      `toml:"max_rejected_recipients"`
	MaxMessageBytes       int      `toml:"max_message_bytes"`
	MaxHeaderBytes        int      `toml:"max_header_bytes"`
	MaxHops               int      `toml:"max_hops"`
	MaxDKIMSignatures     int      `toml:"max_dkim_signatures"`
	ReadTimeout           Duration `toml:"read_timeout"`
	WriteTimeout          Duration `toml:"write_timeout"`
	DataTimeout           Duration `toml:"data_timeout"`
}

// RateLimit limits what one network or one domain sends. The addresses of a
// network share its limits.
type RateLimit struct {
	IPv4Prefix    int           `toml:"ipv4_prefix"`
	IPv6Prefix    int           `toml:"ipv6_prefix"`
	Connections   Limit         `toml:"connections"`
	Messages      Limit         `toml:"messages"`
	SenderDomains SenderDomains `toml:"sender_domains"`
}

// SenderDomains limits the messages of each organizational domain that SPF
// confirms. Exceptions holds the domains with a rate of their own.
type SenderDomains struct {
	Limit
	Exceptions map[string]Rate `toml:"exceptions"`
}

// Limit is a Rate that the configuration can disable.
type Limit struct {
	Enabled bool `toml:"enabled"`
	Rate
}

// Rate permits a burst of events, and then PerMinute events each minute.
type Rate struct {
	PerMinute float64 `toml:"per_minute"`
	Burst     int     `toml:"burst"`
}

// Headers configures the fields that the relay adds to a message. It always
// adds Received, because the upstream can read the address of the client there.
type Headers struct {
	// Prefix starts the names of the fields that belong to the relay.
	Prefix                string `toml:"prefix"`
	AuthenticationResults bool   `toml:"authentication_results"`
	ReceivedSPF           bool   `toml:"received_spf"`
	Verdict               bool   `toml:"verdict"`
}

// Filter says which mail the relay refuses and which mail it tags.
type Filter struct {
	SPF   Action `toml:"spf"`
	DMARC Action `toml:"dmarc"`
	RBL   RBL    `toml:"rbl"`
	// NoReverseDNS matches a client address without a valid reverse name.
	NoReverseDNS Action `toml:"no_reverse_dns"`
	// Malformed matches a header that mail programs can read in different
	// ways, such as one with two From fields.
	Malformed Action `toml:"malformed"`
	// BlockedSenders and BlockedRecipients hold addresses and domains. A
	// domain also matches its subdomains.
	BlockedSenders    []string `toml:"blocked_senders"`
	BlockedRecipients []string `toml:"blocked_recipients"`
	// BlockedNetworks are refused. TrustedNetworks skip every filter and the
	// rate limit, but they can still send only to Domains.
	BlockedNetworks []netip.Prefix `toml:"blocked_networks"`
	TrustedNetworks []netip.Prefix `toml:"trusted_networks"`
	HeaderRules     []HeaderRule   `toml:"header_rules"`
	Rspamd          Rspamd         `toml:"rspamd"`
}

// Rspamd configures the scan of a message with an rspamd server.
type Rspamd struct {
	Action Action `toml:"action"`
	// URL is the address of the normal worker of rspamd. The relay sends it
	// each message as a whole.
	URL     string   `toml:"url"`
	Timeout Duration `toml:"timeout"`
}

// RBL holds the DNS blocklists that the relay asks about a client address.
type RBL struct {
	// Lists holds each blocklist by the name of its DNS zone.
	Lists map[string]Blocklist `toml:"lists"`
	// Policies holds other actions for some lists. A route selects a policy by
	// its name.
	Policies map[string]map[string]Action `toml:"policies"`
}

// Blocklist says what the relay does with a client that the list holds. Without
// a value, Action is Tag and Stage is AtRcpt.
type Blocklist struct {
	Action Action `toml:"action"`
	// Stage is the point at which Reject applies. Tag always applies to the
	// message.
	Stage Stage `toml:"stage"`
}

// Stage is a point in the SMTP session.
type Stage string

// The stages, in the order of the session. AtData is after the message arrived.
const (
	AtHelo Stage = "helo"
	AtMail Stage = "mail"
	AtRcpt Stage = "rcpt"
	AtData Stage = "data"
)

// Zones returns the lists to ask, in alphabetical order. It leaves out each list
// that no route uses.
func (b RBL) Zones() []string {
	var zones []string
	for zone, list := range b.Lists {
		used := list.Action != Off
		for _, policy := range b.Policies {
			action, ok := policy[zone]
			used = used || ok && action != Off
		}
		if used {
			zones = append(zones, zone)
		}
	}
	slices.Sort(zones)
	return zones
}

// Action returns the action of the list zone under the policy. The policy can be
// empty.
func (b RBL) Action(policy, zone string) Action {
	return cmp.Or(b.Policies[policy][zone], b.Lists[zone].Action)
}

// Refusing returns the zones that refuse a client at stage under the policy.
func (b RBL) Refusing(stage Stage, policy string, zones []string) []string {
	var refusing []string
	for _, zone := range zones {
		if b.Lists[zone].Stage == stage && b.Action(policy, zone) == Reject {
			refusing = append(refusing, zone)
		}
	}
	return refusing
}

// Tagging returns the zones that tag a message under the policy.
func (b RBL) Tagging(policy string, zones []string) []string {
	var tagging []string
	for _, zone := range zones {
		if b.Action(policy, zone) == Tag {
			tagging = append(tagging, zone)
		}
	}
	return tagging
}

// normalize gives each zone the form that the relay compares, and sets the
// defaults.
func (b *RBL) normalize() error {
	lists, err := lowerZones(b.Lists)
	if err != nil {
		return fmt.Errorf("filter.rbl.lists: %w", err)
	}
	for zone, list := range lists {
		lists[zone] = Blocklist{Action: cmp.Or(list.Action, Tag), Stage: cmp.Or(list.Stage, AtRcpt)}
	}
	b.Lists = lists
	for name, policy := range b.Policies {
		if b.Policies[name], err = lowerZones(policy); err != nil {
			return fmt.Errorf("filter.rbl.policies.%s: %w", name, err)
		}
	}
	return nil
}

func lowerZones[V any](in map[string]V) (map[string]V, error) {
	out := make(map[string]V, len(in))
	for zone, v := range in {
		zone = strings.ToLower(strings.TrimSuffix(zone, "."))
		if _, ok := out[zone]; ok {
			return nil, fmt.Errorf("%q is there two times, remove one of them", zone)
		}
		out[zone] = v
	}
	return out, nil
}

func (b RBL) validate() error {
	for zone, list := range b.Lists {
		if !strings.Contains(zone, ".") || !isAddress("x@"+zone) || strings.ContainsAny(zone, "@*?[") {
			return fmt.Errorf("filter.rbl.lists: %q is not a DNS zone, write its whole name in quotation marks, such as \"zen.spamhaus.org\"", zone)
		}
		if !isAction(list.Action) {
			return fmt.Errorf("filter.rbl.lists: the action of %q is %q, use %q, %q or %q", zone, list.Action, Off, Tag, Reject)
		}
		if !slices.Contains([]Stage{AtHelo, AtMail, AtRcpt, AtData}, list.Stage) {
			return fmt.Errorf("filter.rbl.lists: the stage of %q is %q, use %q, %q, %q or %q", zone, list.Stage, AtHelo, AtMail, AtRcpt, AtData)
		}
	}
	for name, policy := range b.Policies {
		if name == "" {
			return errors.New("filter.rbl.policies: a name is empty, write one that a route can use in rbl")
		}
		for zone, action := range policy {
			list, ok := b.Lists[zone]
			if !ok {
				return fmt.Errorf("filter.rbl.policies.%s: %q is not in filter.rbl.lists, add it there or correct its name", name, zone)
			}
			if list.Stage == AtHelo || list.Stage == AtMail {
				return fmt.Errorf("filter.rbl.policies.%s: the relay does not know the recipient at the stage %q of %q, set that stage to %q or %q, or remove the list from the policy", name, list.Stage, zone, AtRcpt, AtData)
			}
			if !isAction(action) {
				return fmt.Errorf("filter.rbl.policies.%s: the action of %q is %q, use %q, %q or %q", name, zone, action, Off, Tag, Reject)
			}
		}
	}
	return nil
}

// HeaderRule matches a header field against a regular expression.
type HeaderRule struct {
	Header  string         `toml:"header"`
	Pattern *regexp.Regexp `toml:"pattern"`
	Action  Action         `toml:"action"`
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("open the configuration: %w", err)
	}
	defer func() { _ = f.Close() }()

	c, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("read the configuration %s: %w", path, err)
	}
	return c, nil
}

func defaults() *Config {
	return &Config{
		Listen:          []string{":25"},
		ShutdownTimeout: Duration(30 * time.Second),
		Log:             Log{Level: slog.LevelInfo, Format: "text"},
		Audit:           Audit{File: "-", Format: "json"},
		TLS:             TLS{MinVersion: "1.2"},
		Outgoing: Outgoing{
			RequireTLS:     true,
			MinTLSVersion:  "1.2",
			ConnectTimeout: Duration(15 * time.Second),
			CommandTimeout: Duration(time.Minute),
			DataTimeout:    Duration(5 * time.Minute),
		},
		DNS: DNS{Timeout: Duration(10 * time.Second)},
		Limits: Limits{
			MaxConnections:        100,
			MaxRecipients:         100,
			MaxRejectedRecipients: 10,
			MaxMessageBytes:       50 << 20,
			MaxHeaderBytes:        512 << 10,
			MaxHops:               100,
			MaxDKIMSignatures:     10,
			ReadTimeout:           Duration(time.Minute),
			WriteTimeout:          Duration(time.Minute),
			DataTimeout:           Duration(10 * time.Minute),
		},
		RateLimit: RateLimit{
			IPv4Prefix:    32,
			IPv6Prefix:    64,
			Connections:   Limit{Enabled: true, Rate: Rate{PerMinute: 60, Burst: 20}},
			Messages:      Limit{Enabled: true, Rate: Rate{PerMinute: 60, Burst: 100}},
			SenderDomains: SenderDomains{Limit: Limit{Rate: Rate{PerMinute: 60, Burst: 100}}},
		},
		Headers: Headers{
			Prefix:                "X-MXGate-",
			AuthenticationResults: true,
			ReceivedSPF:           true,
			Verdict:               true,
		},
		Filter: Filter{
			SPF:          Tag,
			DMARC:        Reject,
			NoReverseDNS: Off,
			Malformed:    Tag,
			// rspamd stops a scan after 8 seconds by default.
			Rspamd: Rspamd{Action: Off, URL: "http://127.0.0.1:11333", Timeout: Duration(10 * time.Second)},
		},
	}
}

// Parse reads a configuration, applies the defaults and validates the result.
// A key that it does not know is an error, so a typing error in the name of a
// filter does not disable that filter.
func Parse(r io.Reader) (*Config, error) {
	c := defaults()
	meta, err := toml.NewDecoder(r).Decode(c)
	if err != nil {
		return nil, err
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return nil, fmt.Errorf("unknown key %s, correct its name or put it under the right table", unknown[0])
	}

	for i := range c.Domains {
		c.Domains[i] = strings.ToLower(c.Domains[i])
	}
	for key, list := range c.addressLists() {
		for i := range list {
			if list[i], err = ASCIIDomain(strings.ToLower(list[i])); err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	if err := c.RateLimit.SenderDomains.normalize(); err != nil {
		return nil, err
	}
	if c.Mailboxes, err = lowerMailboxes(c.Mailboxes); err != nil {
		return nil, err
	}
	if c.Routes, err = normalRoutes(c.Routes); err != nil {
		return nil, err
	}
	for name, d := range c.Destinations {
		if err := d.normalize(); err != nil {
			return nil, fmt.Errorf("destinations.%s: %w", name, err)
		}
		c.Destinations[name] = d
	}
	if err := c.Filter.RBL.normalize(); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	for addr, route := range c.Routes {
		for i := range route.Copy {
			route.Copy[i] = c.resolve(route.Copy[i])
		}
		c.Routes[addr] = c.resolve(route)
	}
	return c, nil
}

// resolve puts the values of the destination that r names in r.
func (c *Config) resolve(r Route) Route {
	if r.To == "" {
		return r
	}
	d := c.Destinations[r.To]
	d.To = r.To
	d.Recipient = cmp.Or(r.Recipient, d.Recipient)
	d.RBL = r.RBL
	return d
}

// normalRoutes gives each address and each path the form that the relay
// compares and sends.
func normalRoutes(in map[string]Route) (map[string]Route, error) {
	out := make(map[string]Route, len(in))
	for addr, route := range in {
		addr = strings.ToLower(addr)
		if _, ok := out[addr]; ok {
			return nil, fmt.Errorf("routes: %q is there two times, remove one of them", addr)
		}
		if err := route.normalize(); err != nil {
			return nil, fmt.Errorf("routes: %q: %w", addr, err)
		}
		out[addr] = route
	}
	return out, nil
}

func (r *Route) normalize() error {
	if r.Maildir != "" {
		r.Maildir = filepath.Clean(r.Maildir)
	}
	var err error
	if r.Forward, err = ASCIIDomain(r.Forward); err != nil {
		return fmt.Errorf("forward: %w", err)
	}
	if r.Sender, err = ASCIIDomain(r.Sender); err != nil {
		return fmt.Errorf("sender: %w", err)
	}
	if r.Recipient, err = ASCIIDomain(r.Recipient); err != nil {
		return fmt.Errorf("recipient: %w", err)
	}
	for i := range r.SMTP {
		r.SMTP[i] = strings.ToLower(r.SMTP[i])
	}
	for i := range r.Copy {
		if err := r.Copy[i].normalize(); err != nil {
			return fmt.Errorf("copy[%d]: %w", i, err)
		}
	}
	return nil
}

func lowerMailboxes(in map[string][]string) (map[string][]string, error) {
	out := make(map[string][]string, len(in))
	for domain, names := range in {
		domain = strings.ToLower(domain)
		if _, ok := out[domain]; ok {
			return nil, fmt.Errorf("mailboxes: %q is there two times, join the two lists", domain)
		}
		for _, name := range names {
			out[domain] = append(out[domain], strings.ToLower(name))
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("mailboxes: %q has no mailbox, add one, or remove the domain from the table", domain)
		}
	}
	return out, nil
}

func (c *Config) validate() error {
	if !strings.Contains(c.Hostname, ".") {
		return fmt.Errorf("hostname %q must be the full name of the MX host, for example mx.example.com", c.Hostname)
	}
	if len(c.Listen) == 0 {
		return errors.New("listen must hold at least one address, for example \":25\"")
	}
	for _, addr := range c.Listen {
		if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
			return fmt.Errorf("listen: %q must have the form host:port, for example \":25\", \"192.0.2.1:25\" or \"[2001:db8::1]:25\"", addr)
		}
	}
	if len(c.Domains) == 0 {
		return errors.New("domains must hold at least one domain to take mail for")
	}
	for _, d := range c.Domains {
		if d == "" || strings.ContainsAny(d, "@ ") {
			return fmt.Errorf("domains: %q is not a domain, write it as example.com", d)
		}
	}
	for domain, names := range c.Mailboxes {
		if !slices.Contains(c.Domains, domain) {
			return fmt.Errorf("mailboxes: %q is not in domains, add it there or correct its name", domain)
		}
		for _, name := range names {
			if name == "" || strings.ContainsAny(name, "@ ") {
				return fmt.Errorf("mailboxes: %q is not the name of a mailbox, write only the part before the at sign", name)
			}
		}
	}
	for name, d := range c.Destinations {
		if name == "" {
			return errors.New("destinations: a name is empty, write one that a route can use in to")
		}
		if len(d.Copy) > 0 || d.To != "" {
			return fmt.Errorf("destinations.%s: use copy and to only in routes", name)
		}
		if d.RBL != "" {
			return fmt.Errorf("destinations.%s: use rbl only in routes", name)
		}
		if err := c.validateTarget(d); err != nil {
			return fmt.Errorf("destinations.%s: %w", name, err)
		}
	}
	for addr, route := range c.Routes {
		if err := c.validateRoute(addr, route); err != nil {
			return fmt.Errorf("routes: %q: %w", addr, err)
		}
	}
	if err := c.validateCoverage(); err != nil {
		return err
	}
	for key, format := range map[string]string{"log.format": c.Log.Format, "audit.format": c.Audit.Format} {
		if format != "text" && format != "json" {
			return fmt.Errorf("%s is %q, use text or json", key, format)
		}
	}
	if c.Audit.File == "" {
		return errors.New("audit.file must be a path, or - for the standard output")
	}
	if c.HTTP.Listen != "" {
		if _, port, err := net.SplitHostPort(c.HTTP.Listen); err != nil || port == "" {
			return fmt.Errorf("http.listen is %q, use the form host:port, for example 127.0.0.1:9090", c.HTTP.Listen)
		}
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls.cert_file and tls.key_file go together, set both or none")
	}
	if err := c.validateAddressLists(); err != nil {
		return err
	}
	if err := c.validateRequireTLS(); err != nil {
		return err
	}
	for key, v := range map[string]string{"tls.min_version": c.TLS.MinVersion, "outgoing.min_tls_version": c.Outgoing.MinTLSVersion} {
		if !isTLSVersion(v) {
			return fmt.Errorf("%s is %q, use 1.2 or 1.3", key, v)
		}
	}
	if c.DNS.Server != "" && !isHostPort(c.DNS.Server) {
		return fmt.Errorf("dns.server: %q must have the form host:port", c.DNS.Server)
	}
	if !prefixPattern.MatchString(c.Headers.Prefix) {
		return fmt.Errorf("headers.prefix is %q, use letters, digits and hyphens, with X- at the start and a hyphen at the end", c.Headers.Prefix)
	}
	if err := c.RateLimit.validate(); err != nil {
		return err
	}

	l := c.Limits
	for _, v := range []struct {
		key   string
		value int64
	}{
		{"shutdown_timeout", int64(c.ShutdownTimeout)},
		{"outgoing.connect_timeout", int64(c.Outgoing.ConnectTimeout)},
		{"outgoing.command_timeout", int64(c.Outgoing.CommandTimeout)},
		{"outgoing.data_timeout", int64(c.Outgoing.DataTimeout)},
		{"dns.timeout", int64(c.DNS.Timeout)},
		{"limits.max_connections", int64(l.MaxConnections)},
		{"limits.max_recipients", int64(l.MaxRecipients)},
		{"limits.max_rejected_recipients", int64(l.MaxRejectedRecipients)},
		{"limits.max_message_bytes", int64(l.MaxMessageBytes)},
		{"limits.max_header_bytes", int64(l.MaxHeaderBytes)},
		{"limits.max_hops", int64(l.MaxHops)},
		{"limits.max_dkim_signatures", int64(l.MaxDKIMSignatures)},
		{"limits.read_timeout", int64(l.ReadTimeout)},
		{"limits.write_timeout", int64(l.WriteTimeout)},
		{"limits.data_timeout", int64(l.DataTimeout)},
		{"filter.rspamd.timeout", int64(c.Filter.Rspamd.Timeout)},
	} {
		if v.value <= 0 {
			return fmt.Errorf("%s must be more than 0", v.key)
		}
	}
	return c.Filter.validate()
}

// addressLists returns the lists of addresses and domains by their keys.
func (c *Config) addressLists() map[string][]string {
	return map[string][]string{
		"tls.require_from":          c.TLS.RequireFrom,
		"tls.require_for":           c.TLS.RequireFor,
		"filter.blocked_senders":    c.Filter.BlockedSenders,
		"filter.blocked_recipients": c.Filter.BlockedRecipients,
	}
}

// validateAddressLists finds each entry that can never match, because the relay
// then takes mail that it must refuse.
func (c *Config) validateAddressLists() error {
	for key, list := range c.addressLists() {
		for _, entry := range list {
			addr := entry
			if !strings.Contains(entry, "@") {
				addr = "x@" + entry
			}
			// The characters of a pattern are valid in an address, but the lists
			// hold no patterns.
			if !isAddress(addr) || strings.ContainsAny(entry, "*?[") {
				return fmt.Errorf("%s: %q is not an address or a domain, write it as alice@example.com or example.com", key, entry)
			}
		}
	}
	return nil
}

func (c *Config) validateRequireTLS() error {
	t := c.TLS
	if t.CertFile == "" && (t.Require || len(t.RequireFrom) > 0 || len(t.RequireFor) > 0) {
		return errors.New("tls.require, tls.require_from and tls.require_for need tls.cert_file and tls.key_file")
	}
	for _, entry := range t.RequireFor {
		isOwn := func(domain string) bool {
			domain, err := ASCIIDomain(domain)
			if err != nil {
				return false
			}
			return domain == domainOf(entry) || !strings.Contains(entry, "@") && strings.HasSuffix(domain, "."+entry)
		}
		if !slices.ContainsFunc(c.Domains, isOwn) {
			return fmt.Errorf("tls.require_for: %q is not in domains, add its domain there or correct it", entry)
		}
	}
	return nil
}

func isTLSVersion(v string) bool { return v == "1.2" || v == "1.3" }

// validateCoverage finds each domain and each mailbox that takes no mail,
// because it has no route.
func (c *Config) validateCoverage() error {
	for _, domain := range c.Domains {
		hasRoute := false
		for addr := range c.Routes {
			hasRoute = hasRoute || matches(domainOf(addr), domain)
		}
		if !hasRoute {
			return fmt.Errorf("domains: %q has no route, add one to routes, for example %q = { smtp = [\"mail.example.com:25\"] }", domain, "*@"+domain)
		}
	}
	for domain, names := range c.Mailboxes {
		for _, name := range names {
			if _, ok := c.Route(name + "@" + domain); !ok {
				return fmt.Errorf("mailboxes: %q of %s has no route, add one to routes", name, domain)
			}
		}
	}
	return nil
}

func (c *Config) validateRoute(addr string, r Route) error {
	matchesDomain := func(domain string) bool { return matches(domainOf(addr), domain) }
	local, domain := splitAddress(addr)
	for _, pattern := range []string{local, domain} {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("close each bracket, and put only characters or ranges such as 0-9 between them: %w", err)
		}
	}
	if !isAddress(wildcard.ReplaceAllString(addr, "x")) || !slices.ContainsFunc(c.Domains, matchesDomain) {
		return errors.New("write a whole address, such as alice@example.com or *@example.com, with a domain that is in domains")
	}

	if _, ok := c.Filter.RBL.Policies[r.RBL]; r.RBL != "" && !ok {
		return fmt.Errorf("rbl is %q, and filter.rbl.policies holds no such name", r.RBL)
	}

	if err := c.validateTarget(r); err != nil {
		return err
	}
	for i, target := range r.Copy {
		if len(target.Copy) > 0 {
			return fmt.Errorf("copy[%d]: put the routes of the inner copy in the outer one", i)
		}
		if target.RBL != "" {
			return fmt.Errorf("copy[%d]: move rbl out of the copy and into the route, because it applies to the recipient", i)
		}
		if err := c.validateTarget(target); err != nil {
			return fmt.Errorf("copy[%d]: %w", i, err)
		}
	}
	return nil
}

func (c *Config) validateTarget(r Route) error {
	set := 0
	for _, isSet := range []bool{len(r.Copy) > 0, r.To != "", r.Maildir != "", len(r.Command) > 0, r.Forward != "", len(r.SMTP) > 0} {
		if isSet {
			set++
		}
	}
	if set != 1 {
		return errors.New("set exactly one of copy, to, maildir, command, forward and smtp")
	}
	if _, ok := c.Destinations[r.To]; r.To != "" && !ok {
		return fmt.Errorf("to is %q, and destinations holds no such name", r.To)
	}

	if r.Maildir != "" && !filepath.IsAbs(r.Maildir) {
		return fmt.Errorf("maildir is %q, use a path that starts with a slash", r.Maildir)
	}
	if len(r.Command) > 0 && !filepath.IsAbs(r.Command[0]) {
		return fmt.Errorf("command starts with %q, use the path of the program, with a slash at the start", r.Command[0])
	}
	if r.Forward != "" && !isAddress(r.Forward) {
		return fmt.Errorf("forward is %q, use an address such as alice@example.org", r.Forward)
	}
	isOwn := func(domain string) bool {
		ascii, err := ASCIIDomain(domain)
		return err == nil && ascii == domainOf(r.Forward)
	}
	if r.Forward != "" && slices.ContainsFunc(c.Domains, isOwn) {
		return fmt.Errorf("forward is %q, and its domain is in domains, so the message comes back to the relay. Use the destination of that address, with that address as its recipient", r.Forward)
	}
	if r.Sender != "" && (r.Forward == "" || !isAddress(r.Sender)) {
		return errors.New("sender must be an address, and it needs forward")
	}
	hasServers := len(r.SMTP) > 0 || len(c.Destinations[r.To].SMTP) > 0
	if r.Recipient != "" && (!hasServers || !isAddress(r.Recipient)) {
		return errors.New("recipient must be an address, and it needs smtp, or a destination with smtp")
	}
	if (r.RequireTLS != nil || r.MinTLSVersion != "") && r.Forward == "" && len(r.SMTP) == 0 {
		return errors.New("require_tls and min_tls_version need forward or smtp")
	}
	if r.MinTLSVersion != "" && !isTLSVersion(r.MinTLSVersion) {
		return fmt.Errorf("min_tls_version is %q, use 1.2 or 1.3", r.MinTLSVersion)
	}
	for _, a := range r.SMTP {
		if !isHostPort(a) {
			return fmt.Errorf("smtp: %q must have the form host:port", a)
		}
	}
	return nil
}

// ASCIIDomain writes the domain of addr in lower case, and an international one
// in the form that DNS uses.
func ASCIIDomain(addr string) (string, error) {
	at := strings.LastIndex(addr, "@")
	domain := addr[at+1:]
	if !strings.ContainsFunc(domain, func(r rune) bool { return r > unicode.MaxASCII }) {
		return addr[:at+1] + strings.ToLower(domain), nil
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", fmt.Errorf("%q is not a domain, correct it: %w", domain, err)
	}
	return addr[:at+1] + ascii, nil
}

// OrgDomain returns the domain under the public suffix, such as example.com for
// mail.example.com. A public suffix is its own organizational domain.
func OrgDomain(domain string) string {
	org, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return domain
	}
	return org
}

func domainOf(addr string) string {
	return strings.ToLower(addr[strings.LastIndex(addr, "@")+1:])
}

// isAddress reports whether s is an address without a display name and without
// brackets.
func isAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

func isHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	return err == nil && host != "" && port != ""
}

func (s *SenderDomains) normalize() error {
	exceptions := make(map[string]Rate, len(s.Exceptions))
	for key, rate := range s.Exceptions {
		domain, err := ASCIIDomain(key)
		if err != nil {
			return fmt.Errorf("rate_limit.sender_domains.exceptions: %w", err)
		}
		if _, ok := exceptions[domain]; ok {
			return fmt.Errorf("rate_limit.sender_domains.exceptions: %q is there two times, remove one", domain)
		}
		exceptions[domain] = rate
	}
	s.Exceptions = exceptions
	return nil
}

func (l *RateLimit) validate() error {
	if l.IPv4Prefix < 1 || l.IPv4Prefix > 32 {
		return fmt.Errorf("rate_limit.ipv4_prefix is %d, use a number from 1 to 32", l.IPv4Prefix)
	}
	if l.IPv6Prefix < 1 || l.IPv6Prefix > 128 {
		return fmt.Errorf("rate_limit.ipv6_prefix is %d, use a number from 1 to 128", l.IPv6Prefix)
	}
	for _, v := range []struct {
		key   string
		limit Limit
	}{
		{"connections", l.Connections},
		{"messages", l.Messages},
		{"sender_domains", l.SenderDomains.Limit},
	} {
		if v.limit.Enabled && !v.limit.isValid() {
			return fmt.Errorf("rate_limit.%s: per_minute and burst must be finite numbers more than 0, set enabled to false to disable the limit", v.key)
		}
	}
	for domain, rate := range l.SenderDomains.Exceptions {
		if !isAddress("x@"+domain) || strings.ContainsAny(domain, "@*?[") {
			return fmt.Errorf("rate_limit.sender_domains.exceptions: %q is not a domain, write it as example.com", domain)
		}
		if org := OrgDomain(domain); org != domain {
			return fmt.Errorf("rate_limit.sender_domains.exceptions: %q shares the limit of %q, use that domain", domain, org)
		}
		if !rate.isValid() {
			return fmt.Errorf("rate_limit.sender_domains.exceptions: %q needs per_minute and burst, both finite numbers more than 0", domain)
		}
	}
	return nil
}

// isValid refuses the TOML numbers nan and inf too. nan <= 0 is false.
func (r Rate) isValid() bool {
	return r.PerMinute > 0 && !math.IsNaN(r.PerMinute) && !math.IsInf(r.PerMinute, 0) && r.Burst > 0
}

func (f *Filter) validate() error {
	u, err := url.Parse(f.Rspamd.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("filter.rspamd.url: %q must be a URL such as http://127.0.0.1:11333", f.Rspamd.URL)
	}

	actions := []struct {
		key    string
		action Action
	}{
		{"filter.spf", f.SPF},
		{"filter.dmarc", f.DMARC},
		{"filter.no_reverse_dns", f.NoReverseDNS},
		{"filter.malformed", f.Malformed},
		{"filter.rspamd.action", f.Rspamd.Action},
	}
	for i, rule := range f.HeaderRules {
		if rule.Header == "" || rule.Pattern == nil {
			return fmt.Errorf("filter.header_rules[%d]: header and pattern are required", i)
		}
		actions = append(actions, struct {
			key    string
			action Action
		}{fmt.Sprintf("filter.header_rules[%d].action", i), rule.Action})
	}
	for _, a := range actions {
		if !isAction(a.action) {
			return fmt.Errorf("%s is %q, use %q, %q or %q", a.key, a.action, Off, Tag, Reject)
		}
	}
	return f.RBL.validate()
}

func isAction(a Action) bool { return slices.Contains([]Action{Off, Tag, Reject}, a) }
