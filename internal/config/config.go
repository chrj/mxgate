// Package config reads the JSON configuration file of the relay.
package config

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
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
	Listen          string    `json:"listen"`
	Hostname        string    `json:"hostname"`
	Greeting        string    `json:"greeting"`
	Domains         []string  `json:"domains"`
	SpoolDir        string    `json:"spool_dir"`
	ShutdownTimeout Duration  `json:"shutdown_timeout"`
	Log             Log       `json:"log"`
	Audit           Audit     `json:"audit"`
	TLS             TLS       `json:"tls"`
	Upstream        Upstream  `json:"upstream"`
	DNS             DNS       `json:"dns"`
	Limits          Limits    `json:"limits"`
	RateLimit       RateLimit `json:"rate_limit"`
	Headers         Headers   `json:"headers"`
	Filter          Filter    `json:"filter"`
}

// Duration is a time.Duration that JSON holds as a string, such as "30s".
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
	Level  slog.Level `json:"level"`
	Format string     `json:"format"` // text or json
}

// Audit configures the audit log. The file "-" is the standard output.
type Audit struct {
	File   string `json:"file"`
	Format string `json:"format"` // text or json
}

// TLS configures STARTTLS for the clients. Without a certificate, the relay
// does not offer STARTTLS.
type TLS struct {
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	MinVersion string `json:"min_version"` // 1.2 or 1.3
	// Require refuses mail from a client that does not use STARTTLS.
	Require bool `json:"require"`
}

// Version returns MinVersion as a constant of crypto/tls.
func (t TLS) Version() uint16 {
	if t.MinVersion == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// Upstream configures the connection to Google.
type Upstream struct {
	// Addresses have the form "host:port". The relay tries them in order.
	Addresses []string `json:"addresses"`
	// RequireTLS refuses an upstream that does not offer STARTTLS. The relay
	// always checks the certificate of an upstream that offers it.
	RequireTLS     bool     `json:"require_tls"`
	ConnectTimeout Duration `json:"connect_timeout"`
	CommandTimeout Duration `json:"command_timeout"`
	DataTimeout    Duration `json:"data_timeout"`
}

// DNS configures the lookups of the filters.
type DNS struct {
	// Server is the "host:port" of a resolver. Empty means the resolver of
	// the system.
	Server string `json:"server"`
	// Timeout bounds each check, such as SPF, with all of its lookups.
	Timeout Duration `json:"timeout"`
}

// Limits bounds what one client can use.
type Limits struct {
	MaxConnections        int      `json:"max_connections"`
	MaxRecipients         int      `json:"max_recipients"`
	MaxRejectedRecipients int      `json:"max_rejected_recipients"`
	MaxMessageBytes       int      `json:"max_message_bytes"`
	MaxHeaderBytes        int      `json:"max_header_bytes"`
	MaxHops               int      `json:"max_hops"`
	MaxDKIMSignatures     int      `json:"max_dkim_signatures"`
	ReadTimeout           Duration `json:"read_timeout"`
	WriteTimeout          Duration `json:"write_timeout"`
	DataTimeout           Duration `json:"data_timeout"`
}

// RateLimit limits the connections of one client address.
type RateLimit struct {
	Enabled   bool    `json:"enabled"`
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

// Headers configures the fields that the relay adds to a message. It always
// adds Received, because Gmail reads the address of the client there.
type Headers struct {
	// Prefix starts the names of the fields that belong to the relay.
	Prefix                string `json:"prefix"`
	AuthenticationResults bool   `json:"authentication_results"`
	ReceivedSPF           bool   `json:"received_spf"`
	Verdict               bool   `json:"verdict"`
}

// Filter says which mail the relay refuses and which mail it tags.
type Filter struct {
	SPF   Action `json:"spf"`
	DMARC Action `json:"dmarc"`
	RBL   RBL    `json:"rbl"`
	// NoReverseDNS matches a client address without a valid reverse name.
	NoReverseDNS Action `json:"no_reverse_dns"`
	// Malformed matches a header that mail programs can read in different
	// ways, such as one with two From fields.
	Malformed Action `json:"malformed"`
	// BlockedSenders and BlockedRecipients hold addresses and domains. A
	// domain also matches its subdomains.
	BlockedSenders    []string `json:"blocked_senders"`
	BlockedRecipients []string `json:"blocked_recipients"`
	// BlockedNetworks are refused. TrustedNetworks skip every filter and the
	// rate limit, but they can still send only to Domains.
	BlockedNetworks []netip.Prefix `json:"blocked_networks"`
	TrustedNetworks []netip.Prefix `json:"trusted_networks"`
	HeaderRules     []HeaderRule   `json:"header_rules"`
}

// RBL holds the DNS blocklists that the relay asks about a client address.
type RBL struct {
	Zones  []string `json:"zones"`
	Action Action   `json:"action"`
}

// HeaderRule matches a header field against a regular expression.
type HeaderRule struct {
	Header  string         `json:"header"`
	Pattern *regexp.Regexp `json:"pattern"`
	Action  Action         `json:"action"`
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
		Listen:          ":25",
		ShutdownTimeout: Duration(30 * time.Second),
		Log:             Log{Level: slog.LevelInfo, Format: "text"},
		Audit:           Audit{File: "-", Format: "json"},
		TLS:             TLS{MinVersion: "1.2"},
		Upstream: Upstream{
			Addresses:      []string{"smtp.google.com:25"},
			RequireTLS:     true,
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
		RateLimit: RateLimit{Enabled: true, PerSecond: 1, Burst: 20},
		Headers: Headers{
			Prefix:                "X-Workspace-Relay-",
			AuthenticationResults: true,
			ReceivedSPF:           true,
			Verdict:               true,
		},
		Filter: Filter{
			SPF:          Tag,
			DMARC:        Reject,
			RBL:          RBL{Action: Tag},
			NoReverseDNS: Off,
			Malformed:    Tag,
		},
	}
}

// Parse reads a configuration, applies the defaults and validates the result.
// A key that it does not know is an error, so a typing error in the name of a
// filter does not disable that filter.
func Parse(r io.Reader) (*Config, error) {
	c := defaults()
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file must hold one JSON object, remove the text after it")
	}

	for _, list := range [][]string{c.Domains, c.Filter.BlockedSenders, c.Filter.BlockedRecipients} {
		for i := range list {
			list[i] = strings.ToLower(list[i])
		}
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) validate() error {
	if !strings.Contains(c.Hostname, ".") {
		return fmt.Errorf("hostname %q must be the full name of the MX host, for example mx.example.com", c.Hostname)
	}
	if len(c.Domains) == 0 {
		return errors.New("domains must hold at least one domain that Google Workspace receives mail for")
	}
	for _, d := range c.Domains {
		if d == "" || strings.ContainsAny(d, "@ ") {
			return fmt.Errorf("domains: %q is not a domain, write it as example.com", d)
		}
	}
	for key, format := range map[string]string{"log.format": c.Log.Format, "audit.format": c.Audit.Format} {
		if format != "text" && format != "json" {
			return fmt.Errorf("%s is %q, use text or json", key, format)
		}
	}
	if c.Audit.File == "" {
		return errors.New("audit.file must be a path, or - for the standard output")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls.cert_file and tls.key_file go together, set both or none")
	}
	if c.TLS.Require && c.TLS.CertFile == "" {
		return errors.New("tls.require needs tls.cert_file and tls.key_file")
	}
	if c.TLS.MinVersion != "1.2" && c.TLS.MinVersion != "1.3" {
		return fmt.Errorf("tls.min_version is %q, use 1.2 or 1.3", c.TLS.MinVersion)
	}
	if len(c.Upstream.Addresses) == 0 {
		return errors.New("upstream.addresses must hold at least one address, for example smtp.google.com:25")
	}
	for _, u := range c.Upstream.Addresses {
		if !isHostPort(u) {
			return fmt.Errorf("upstream.addresses: %q must have the form host:port", u)
		}
	}
	if c.DNS.Server != "" && !isHostPort(c.DNS.Server) {
		return fmt.Errorf("dns.server: %q must have the form host:port", c.DNS.Server)
	}
	if !prefixPattern.MatchString(c.Headers.Prefix) {
		return fmt.Errorf("headers.prefix is %q, use letters, digits and hyphens, with X- at the start and a hyphen at the end", c.Headers.Prefix)
	}
	if c.RateLimit.Enabled && (c.RateLimit.PerSecond <= 0 || c.RateLimit.Burst <= 0) {
		return errors.New("rate_limit.per_second and rate_limit.burst must be more than 0, set rate_limit.enabled to false to disable the limit")
	}

	l := c.Limits
	for _, v := range []struct {
		key   string
		value int64
	}{
		{"shutdown_timeout", int64(c.ShutdownTimeout)},
		{"upstream.connect_timeout", int64(c.Upstream.ConnectTimeout)},
		{"upstream.command_timeout", int64(c.Upstream.CommandTimeout)},
		{"upstream.data_timeout", int64(c.Upstream.DataTimeout)},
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
	} {
		if v.value <= 0 {
			return fmt.Errorf("%s must be more than 0", v.key)
		}
	}
	return c.Filter.validate()
}

func isHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	return err == nil && host != "" && port != ""
}

func (f *Filter) validate() error {
	actions := []struct {
		key    string
		action Action
	}{
		{"filter.spf", f.SPF},
		{"filter.dmarc", f.DMARC},
		{"filter.rbl.action", f.RBL.Action},
		{"filter.no_reverse_dns", f.NoReverseDNS},
		{"filter.malformed", f.Malformed},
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
		if !slices.Contains([]Action{Off, Tag, Reject}, a.action) {
			return fmt.Errorf("%s is %q, use %q, %q or %q", a.key, a.action, Off, Tag, Reject)
		}
	}
	return nil
}
