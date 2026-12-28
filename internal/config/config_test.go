package config

import (
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const noRoutes = `
hostname = "mx.example.com"
domains = ["Example.com"]
`

const minimal = noRoutes + `
routes = { "*@example.com" = { smtp = ["mail.example.com:25"] } }
`

func TestParseDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Listen, []string{":25"}) || c.Outgoing.LocalAddress.IsValid() || c.Limits.MaxMessageBytes != 52428800 {
		t.Errorf("wrong defaults: %+v", c)
	}
	if c.Filter.Rspamd.Action != "off" || c.Filter.DMARC != "reject" || c.Filter.SPF != "tag" || !c.Outgoing.RequireTLS {
		t.Errorf("wrong filter defaults: %+v", c.Filter)
	}
	if c.Domains[0] != "example.com" {
		t.Errorf("domain: got %q, want example.com", c.Domains[0])
	}
}

func TestParseReadsEachKindOfValue(t *testing.T) {
	c, err := Parse(strings.NewReader(minimal + `
[log]
level = "WARN"
[outgoing]
connect_timeout = "90s"
[rate_limit.connections]
per_minute = 2
[rate_limit.sender_domains.exceptions]
"Example.NET" = { per_minute = 600, burst = 500 }
[filter]
trusted_networks = ["192.0.2.0/24", "2001:db8::/32"]
[[filter.header_rules]]
header = "Subject"
pattern = '\bfree\b'
action = "reject"
[[filter.header_rules]]
header = "X-Mailer"
pattern = "^bulk"
action = "tag"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.RateLimit.SenderDomains.Exceptions["example.net"]; got.PerMinute != 600 || got.Burst != 500 {
		t.Errorf("wrong exception: %+v", got)
	}
	if c.Log.Level != slog.LevelWarn || c.RateLimit.Connections.PerMinute != 2 || c.Outgoing.ConnectTimeout.D() != 90*time.Second {
		t.Errorf("wrong values: %+v, %+v, %+v", c.Log, c.RateLimit, c.Outgoing)
	}
	// A key that a table does not name keeps its default.
	if !c.RateLimit.Connections.Enabled || c.RateLimit.Connections.Burst != 20 || c.RateLimit.SenderDomains.Enabled || c.Filter.DMARC != Reject {
		t.Errorf("a default is gone: %+v, %+v", c.RateLimit, c.Filter)
	}
	if n := c.Filter.TrustedNetworks; len(n) != 2 || n[0].String() != "192.0.2.0/24" || n[1].String() != "2001:db8::/32" {
		t.Errorf("filter.trusted_networks: got %v", n)
	}
	rules := c.Filter.HeaderRules
	if len(rules) != 2 || !rules[0].Pattern.MatchString("a free gift") || rules[0].Action != Reject || rules[1].Header != "X-Mailer" {
		t.Errorf("filter.header_rules: got %+v", rules)
	}
}

func TestParseMailboxes(t *testing.T) {
	c, err := Parse(strings.NewReader(minimal + "[mailboxes]\n'Example.com' = ['Alice', 'bob']"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Mailboxes["example.com"], " "); got != "alice bob" {
		t.Errorf("got %q, want the mailboxes in lower case", got)
	}
}

func TestParseRoutes(t *testing.T) {
	c, err := Parse(strings.NewReader(noRoutes + `
[destinations]
archive = { maildir = "/mail/archive/" }
mail = { smtp = ["Mail.example.com:25"], require_tls = false }
[routes]
"Alice@Example.com" = { maildir = "/mail/alice" }
"bob@example.com" = { forward = "Bob@example.org", sender = "relay@example.com", require_tls = false }
"grace@example.com" = { copy = [
  { to = "archive" },
  { maildir = "/mail/grace/" },
  { forward = "grace@bücher.example" },
] }
"erin@example.com" = { maildir = "/mail/erin/" }
"heidi@example.com" = { to = "mail" }
"*@example.com" = { maildir = "/mail/rest" }
"frank@example.com" = { forward = "Frank@Bücher.example" }
"bob+list@example.com" = { command = ["/usr/bin/list", "-v"] }
"carol@example.com" = { smtp = ["a.example:25", "b.example:25"] }
`))
	if err != nil {
		t.Fatal(err)
	}
	no := false
	for rcpt, want := range map[string]Route{
		"alice@example.com":     {Maildir: "/mail/alice"},
		"ALICE+x@example.com":   {Maildir: "/mail/alice"},
		"bob+x@example.com":     {Forward: "Bob@example.org", Sender: "relay@example.com", RequireTLS: &no},
		"bob+list@example.com":  {Command: []string{"/usr/bin/list", "-v"}},
		"carol@example.com":     {SMTP: []string{"a.example:25", "b.example:25"}},
		"dave@example.com":      {Maildir: "/mail/rest"},
		"grace@example.com":     {Copy: []Route{{To: "archive", Maildir: "/mail/archive"}, {Maildir: "/mail/grace"}, {Forward: "grace@xn--bcher-kva.example"}}},
		"heidi@example.com":     {To: "mail", SMTP: []string{"mail.example.com:25"}, RequireTLS: &no},
		"erin@example.com":      {Maildir: "/mail/erin"},
		"frank@example.com":     {Forward: "Frank@xn--bcher-kva.example"},
		"+alice@example.com":    {Maildir: "/mail/rest"},
		"alice@sub.example.com": {},
	} {
		got, ok := c.Route(rcpt)
		if !reflect.DeepEqual(got, want) || ok != !reflect.DeepEqual(want, Route{}) {
			t.Errorf("%s: got %+v, %t, want %+v", rcpt, got, ok, want)
		}
	}
}

func TestParseHTTPListen(t *testing.T) {
	c, err := Parse(strings.NewReader(minimal + "[http]\nlisten = ':9090'"))
	if err != nil || c.HTTP.Listen != ":9090" {
		t.Errorf("got %+v, %v, want the address :9090", c, err)
	}
}

// The metrics have a series for each server, so one server needs one spelling.
func TestParseServerNamesInLowerCase(t *testing.T) {
	c, err := Parse(strings.NewReader(`
		hostname = "mx.example.com"
		domains = ["example.com"]
		destinations.mail.smtp = ["Mail.Example.com:25"]
		[routes]
		"a@example.com" = { forward = "Alice@Example.ORG" }
		"b@example.com" = { copy = [{ smtp = ["MX.example.net:25"] }, { to = "mail" }] }
	`))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct{ got, want string }{
		{c.Routes["b@example.com"].Copy[1].SMTP[0], "mail.example.com:25"},
		{c.Routes["a@example.com"].Forward, "Alice@example.org"},
		{c.Routes["b@example.com"].Copy[0].SMTP[0], "mx.example.net:25"},
	} {
		if v.got != v.want {
			t.Errorf("got %q, want %q", v.got, v.want)
		}
	}
}

func TestRoutePatterns(t *testing.T) {
	c := Config{Routes: map[string]Route{}}
	for _, pattern := range []string{
		"*@example.net", "*@*.example.net", "alice@example.net", "ticket-*@example.net", "ticket-*-eu@example.net",
		"*-list@example.net", "alice+*@example.net", "alice+vip@example.net", "abuse@*",
		"x*@tie.example", "*x@tie.example", "a*a*a@stars.example",
		"a@short.example", "a*@short.example",
		"bounce-[0-9][0-9][0-9]-[0-9][0-9]@bounce.example", "bounce-[0-9]*@bounce.example", "bounce-*@bounce.example",
		"bounce-123-*@bounce.example", "bounce-123-01@bounce.example", "[^A-Z]@code.example", "u??@code.example",
	} {
		c.Routes[strings.ToLower(pattern)] = Route{Maildir: pattern}
	}
	for rcpt, want := range map[string]string{
		"bob@example.net":             "*@example.net",
		"Bob+tag@Example.NET":         "*@example.net",
		"bob@sub.example.net":         "*@*.example.net",
		"bob@badexample.net":          "",
		"bob@example.net.evil":        "",
		`"x@example.net"@example.org`: "",
		`"x@example.org"@example.net`: "*@example.net",
		"alice@example.net":           "alice@example.net",
		"alice+news@example.net":      "alice+*@example.net",
		"alice+vip@example.net":       "alice+vip@example.net",
		"malice@example.net":          "*@example.net",
		"ticket-1@example.net":        "ticket-*@example.net",
		"ticket-@example.net":         "ticket-*@example.net",
		"ticket-1-eu@example.net":     "ticket-*-eu@example.net",
		"ticket-eu@example.net":       "ticket-*@example.net",
		"dev-list+tag@example.net":    "*-list@example.net",
		"abuse@example.org":           "abuse@*",
		"abuse@example.net":           "abuse@*",
		"abuse+x@sub.example.net":     "abuse@*",
		"a@short.example":             "a@short.example",
		"xx@tie.example":              "x*@tie.example",
		"a/b@example.net":             "*@example.net",
		"aaa@stars.example":           "a*a*a@stars.example",
		"abaca@stars.example":         "a*a*a@stars.example",
		"aa@stars.example":            "",
		"carol@example.org":           "",
		"example.net":                 "",
		"":                            "",

		"bounce-543-21@bounce.example":   "bounce-[0-9][0-9][0-9]-[0-9][0-9]@bounce.example",
		"Bounce-543-21+x@bounce.example": "bounce-[0-9][0-9][0-9]-[0-9][0-9]@bounce.example",
		"bounce-543-210@bounce.example":  "bounce-[0-9]*@bounce.example",
		"bounce-x43-21@bounce.example":   "bounce-*@bounce.example",
		"xbounce-543-21@bounce.example":  "",
		"bounce-543-21@bouncexexample":   "",
		"bounce-123-02@bounce.example":   "bounce-123-*@bounce.example",
		"bounce-123-01@bounce.example":   "bounce-123-01@bounce.example",
		"7@code.example":                 "[^a-z]@code.example",
		"x@code.example":                 "",
		"u12@code.example":               "u??@code.example",
		"u123@code.example":              "",
	} {
		for range 20 { // The order of a map changes.
			if got, ok := c.Route(rcpt); strings.ToLower(got.Maildir) != want || ok != (want != "") {
				t.Errorf("%s: got %q, %t, want %q", rcpt, got.Maildir, ok, want)
				break
			}
		}
	}
}

// withKey leaves the table tls open.
const withKey = minimal + "[tls]\ncert_file = 'c'\nkey_file = 'k'\n"

func TestParseRequireTLS(t *testing.T) {
	c, err := Parse(strings.NewReader(withKey + "require_from = ['Bank.example', 'bob@example.net', 'Bücher.example', 'Eve@bücher.example']\nrequire_for = ['Alice@Example.com', 'example.com', 'com']"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(slices.Concat(c.TLS.RequireFrom, c.TLS.RequireFor), " "); got != "bank.example bob@example.net xn--bcher-kva.example eve@xn--bcher-kva.example alice@example.com example.com com" {
		t.Errorf("got %s", got)
	}
}

func TestParseRequireTLSForAnIDN(t *testing.T) {
	c, err := Parse(strings.NewReader(`
		hostname = "mx.example.com"
		domains = ["bücher.example"]
		routes = { "*@bücher.example" = { maildir = "/m" } }
		tls = { cert_file = "c", key_file = "k", require_for = ["bücher.example", "a@xn--bcher-kva.example"] }
	`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.TLS.RequireFor, " "); got != "xn--bcher-kva.example a@xn--bcher-kva.example" {
		t.Errorf("got %s", got)
	}
}

func TestParseBlockLists(t *testing.T) {
	for _, key := range []string{"blocked_senders", "blocked_recipients"} {
		c, err := Parse(strings.NewReader(minimal + "[filter]\n" + key + " = ['Spam.example', 'Bob@Example.net', 'zip', 'Bücher.example']"))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(slices.Concat(c.Filter.BlockedSenders, c.Filter.BlockedRecipients), " ")
		if got != "spam.example bob@example.net zip xn--bcher-kva.example" {
			t.Errorf("%s: got %s", key, got)
		}

		for _, entry := range []string{"", "@spam.example", ".spam.example", "spam.example.", "*.spam.example", "*@spam.example", "u?@spam.example", "alice@", "a@b@c.example", "a b"} {
			_, err := Parse(strings.NewReader(minimal + "[filter]\n" + key + " = ['" + entry + "']"))
			if err == nil || !strings.Contains(err.Error(), "filter."+key) {
				t.Errorf("%s with %q: got %v, want an error with the key", key, entry, err)
			}
		}
	}
}

func TestParseBlocklists(t *testing.T) {
	c, err := Parse(strings.NewReader(noRoutes + `
[filter.rbl.lists]
"Zen.example.org." = {}
"dul.example.org" = { action = "reject", stage = "data" }
"off.example.org" = { action = "off" }
"unused.example.org" = { action = "off" }
[filter.rbl.policies.lenient]
"DUL.example.org" = "tag"
"off.example.org" = "tag"
[destinations.mail]
smtp = ["mail.example.com:25"]
[routes]
"*@example.com" = { to = "mail" }
"abuse@example.com" = { to = "mail", rbl = "lenient" }
`))
	if err != nil {
		t.Fatal(err)
	}
	rbl := c.Filter.RBL
	if want := []string{"dul.example.org", "off.example.org", "zen.example.org"}; !slices.Equal(rbl.Zones(), want) {
		t.Errorf("zones: got %v, want %v", rbl.Zones(), want)
	}
	if got := rbl.Lists["zen.example.org"]; got.Action != "tag" || got.Stage != "rcpt" {
		t.Errorf("defaults: got %+v, want tag at rcpt", got)
	}
	for rcpt, want := range map[string]Action{"user@example.com": "reject", "abuse@example.com": "tag"} {
		route, _ := c.Route(rcpt)
		if got := rbl.Action(route.RBL, "dul.example.org"); got != want {
			t.Errorf("%s: got the action %q, want %q", rcpt, got, want)
		}
	}
}

func TestParseRefusesBlocklists(t *testing.T) {
	const list = "[filter.rbl.lists]\n'bl.example' = { action = 'reject' }\n"
	const early = "[filter.rbl.lists]\n'bl.example' = { action = 'reject', stage = 'helo' }\n"
	tests := map[string]struct{ in, want string }{
		"bad action":             {minimal + "[filter.rbl.lists]\n'bl.example' = { action = 'refuse' }", `the action of "bl.example" is "refuse"`},
		"bad stage":              {minimal + "[filter.rbl.lists]\n'bl.example' = { stage = 'connect' }", `the stage of "bl.example" is "connect"`},
		"bad zone":               {minimal + "[filter.rbl.lists]\n'zen' = {}", `"zen" is not a DNS zone`},
		"zone with a pattern":    {minimal + "[filter.rbl.lists]\n'*.bl.example' = {}", `"*.bl.example" is not a DNS zone`},
		"zone with an at sign":   {minimal + "[filter.rbl.lists]\n'a@bl.example' = {}", `"a@bl.example" is not a DNS zone`},
		"zone without quotes":    {minimal + "[filter.rbl.lists]\nbl.example = {}", "unknown key filter.rbl.lists.bl"},
		"zone two times":         {minimal + "[filter.rbl.lists]\n'bl.example' = {}\n'BL.example.' = {}", "two times"},
		"policy, bad action":     {minimal + list + "[filter.rbl.policies.x]\n'bl.example' = 'refuse'", `filter.rbl.policies.x: the action of "bl.example" is "refuse"`},
		"policy, unknown list":   {minimal + list + "[filter.rbl.policies.x]\n'other.example' = 'tag'", `"other.example" is not in filter.rbl.lists`},
		"policy, early stage":    {minimal + early + "[filter.rbl.policies.x]\n'bl.example' = 'tag'", `at the stage "helo" of "bl.example"`},
		"unknown policy":         {noRoutes + "[routes]\n'*@example.com' = { smtp = ['mail.example.com:25'], rbl = 'x' }", `rbl is "x"`},
		"policy in a copy":       {noRoutes + list + "[filter.rbl.policies.x]\n[routes]\n'*@example.com' = { copy = [{ maildir = '/a', rbl = 'x' }] }", "move rbl out of the copy"},
		"policy in destinations": {minimal + list + "[filter.rbl.policies.x]\n[destinations.a]\nmaildir = '/a'\nrbl = 'x'", "use rbl only in routes"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got the error %v, want one with %q", err, tt.want)
			}
		})
	}
}

func TestParseRecipient(t *testing.T) {
	c, err := Parse(strings.NewReader(noRoutes + `
		[destinations]
		mail = { smtp = ["mail.example.com:25"] }
		all = { smtp = ["mail.example.com:25"], recipient = "all@example.com" }
		[routes]
		"alice@example.com" = { to = "mail" }
		"abuse@example.com" = { to = "mail", recipient = "Alice@Example.COM" }
		"info@example.com" = { smtp = ["a.example:25"], recipient = "bob@bücher.example" }
		"news@example.com" = { to = "all" }
		"sales@example.com" = { to = "all", recipient = "carol@example.com" }
		"copy@example.com" = { copy = [{ maildir = "/m" }, { to = "mail", recipient = "dave@example.com" }] }
	`))
	if err != nil {
		t.Fatal(err)
	}
	for rcpt, want := range map[string]string{
		"alice@example.com": "",
		"abuse@example.com": "Alice@example.com",
		"info@example.com":  "bob@xn--bcher-kva.example",
		"news@example.com":  "all@example.com",
		"sales@example.com": "carol@example.com",
		"copy@example.com":  "dave@example.com",
	} {
		route, _ := c.Route(rcpt)
		targets := route.Targets()
		got := targets[len(targets)-1]
		if got.Recipient != want || len(got.SMTP) != 1 {
			t.Errorf("%s: got recipient %q at %v, want %q", rcpt, got.Recipient, got.SMTP, want)
		}
	}
}

func TestParseAddresses(t *testing.T) {
	c, err := Parse(strings.NewReader("listen = ['192.0.2.1:25', '[2001:db8::25]:25']\n" + minimal + "[outgoing]\nlocal_address = '2001:db8::25'"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Listen, []string{"192.0.2.1:25", "[2001:db8::25]:25"}) || c.Outgoing.LocalAddress.String() != "2001:db8::25" {
		t.Errorf("got %v and %s", c.Listen, c.Outgoing.LocalAddress)
	}
}

func TestParseRefuses(t *testing.T) {
	const exceptions = minimal + "[rate_limit.sender_domains.exceptions]\n"
	tests := map[string]struct{ in, want string }{
		"unknown table":        {minimal + "[filters]\nspf = 'tag'", "unknown key filters"},
		"unknown key":          {minimal + "[filter]\nsfp = 'reject'", "unknown key filter.sfp"},
		"unknown key in rule":  {minimal + "[[filter.header_rules]]\nheader = 'Subject'\npattern = 'x'\naction = 'tag'\n[[filter.header_rules]]\nheader = 'Subject'\npattern = 'x'\naction = 'tag'\nregex = 'y'", "unknown key filter.header_rules.regex"},
		"key under a table":    {"domains = ['example.com']\n[log]\nhostname = 'mx.example.com'", "unknown key log.hostname"},
		"key two times":        {minimal + "[filter]\nspf = 'reject'\nspf = 'off'", "spf"},
		"no domain":            {"hostname = 'mx.example.com'", "domains"},
		"short hostname":       {"hostname = 'mx'", "hostname"},
		"no key":               {minimal + "[tls]\ncert_file = 'c'", "tls.key_file"},
		"TLS required":         {minimal + "[tls]\nrequire = true", "tls.require"},
		"TLS from, no key":     {minimal + "[tls]\nrequire_from = ['bank.example']", "tls.require_from"},
		"TLS for, no key":      {minimal + "[tls]\nrequire_for = ['example.com']", "tls.require_for"},
		"TLS from a pattern":   {withKey + "require_from = ['*@bank.example']", "tls.require_from"},
		"TLS from an at sign":  {withKey + "require_from = ['@bank.example']", "tls.require_from"},
		"TLS, dot at start":    {withKey + "require_from = ['.bank.example']", "tls.require_from"},
		"TLS, dot at end":      {withKey + "require_from = ['bank.example.']", "tls.require_from"},
		"TLS, dot in address":  {withKey + "require_from = ['a@.bank.example']", "tls.require_from"},
		"TLS, no domain":       {withKey + "require_from = ['alice@']", "tls.require_from"},
		"TLS, two at signs":    {withKey + "require_from = ['a@b@c.example']", "tls.require_from"},
		"TLS, question mark":   {withKey + "require_from = ['u?@bank.example']", "tls.require_from"},
		"TLS, brackets":        {withKey + "require_from = ['u[0-9]@bank.example']", "tls.require_from"},
		"TLS, bad IDN":         {withKey + "require_from = ['xn--\u00fc.example']", "tls.require_from"},
		"TLS from nobody":      {withKey + "require_from = ['']", "tls.require_from"},
		"TLS for another":      {withKey + "require_for = ['alice@example.org']", "tls.require_for"},
		"TLS for a subdomain":  {withKey + "require_for = ['sub.example.com']", "tls.require_for"},
		"TLS version 1.1":      {minimal + "[tls]\nmin_version = '1.1'", "tls.min_version"},
		"outgoing TLS 1.1":     {minimal + "[outgoing]\nmin_tls_version = '1.1'", "outgoing.min_tls_version"},
		"TLS 1.1 in a route":   {noRoutes + "[routes]\n'a@example.com' = { smtp = ['a.example:25'], min_tls_version = '1.1' }", "min_tls_version"},
		"TLS version, maildir": {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', min_tls_version = '1.3' }", "min_tls_version"},
		"TLS version as float": {minimal + "[tls]\nmin_version = 1.2", "min_version"},
		"bad format":           {minimal + "[audit]\nformat = 'xml'", "audit.format"},
		"bad prefix":           {minimal + "[headers]\nprefix = 'Received'", "headers.prefix"},
		"zero limit":           {minimal + "[limits]\nmax_hops = 0", "limits.max_hops"},
		"http without a port":  {minimal + "[http]\nlisten = '127.0.0.1:'", "http.listen"},
		"http with a colon":    {minimal + "[http]\nlisten = ':'", "http.listen"},
		"http without a host":  {minimal + "[http]\nlisten = '9090'", "http.listen"},
		"rate of zero":         {minimal + "[rate_limit.connections]\nper_minute = 0", "rate_limit.connections"},
		"rate of nan":          {minimal + "[rate_limit.messages]\nper_minute = nan", "rate_limit.messages"},
		"rate of inf":          {minimal + "[rate_limit.messages]\nper_minute = inf", "rate_limit.messages"},
		"burst of zero":        {minimal + "[rate_limit.sender_domains]\nenabled = true\nburst = 0", "rate_limit.sender_domains"},
		"IPv4 prefix of 33":    {minimal + "[rate_limit]\nipv4_prefix = 33", "rate_limit.ipv4_prefix"},
		"IPv6 prefix of 0":     {minimal + "[rate_limit]\nipv6_prefix = 0", "rate_limit.ipv6_prefix"},
		"exception, no burst":  {exceptions + "'example.net' = { per_minute = 5 }", "needs per_minute and burst"},
		"exception, subdomain": {exceptions + "'news.example.net' = { per_minute = 5, burst = 5 }", `use that domain`},
		"exception, address":   {exceptions + "'a@example.net' = { per_minute = 5, burst = 5 }", "is not a domain"},
		"exception, two times": {exceptions + "'example.net' = { per_minute = 5, burst = 5 }\n'Example.net' = { per_minute = 5, burst = 5 }", "two times"},
		"bad duration":         {minimal + "[dns]\ntimeout = '5'", "missing unit"},
		"duration as number":   {minimal + "[dns]\ntimeout = 5", "missing unit"},
		"bad network":          {minimal + "[filter]\nblocked_networks = ['192.0.2.0']", "192.0.2.0"},
		"bad action":           {minimal + "[filter]\nspf = 'refuse'", "filter.spf"},
		"no routes":            {noRoutes, `domains: "example.com" has no route`},
		"domain, no route":     {"hostname = 'mx.example.com'\ndomains = ['example.com', 'example.net']\n[routes]\n'*@example.com' = { maildir = '/m' }", `domains: "example.net" has no route`},
		"mailbox, no route":    {noRoutes + "[routes]\n'bob@example.com' = { maildir = '/m' }\n[mailboxes]\n'example.com' = ['bob', 'alice']", `"alice" of example.com has no route`},
		"unknown destination":  {noRoutes + "[routes]\n'a@example.com' = { to = 'mail' }", `to is "mail"`},
		"unknown in a copy":    {noRoutes + "[routes]\n'a@example.com' = { copy = [{ to = 'mail' }] }", `copy[0]: to is "mail"`},
		"to and maildir":       {noRoutes + "[destinations.mail]\nmaildir = '/m'\n[routes]\n'a@example.com' = { to = 'mail', maildir = '/n' }", "exactly one"},
		"to with TLS":          {noRoutes + "[destinations.mail]\nsmtp = ['a.example:25']\n[routes]\n'a@example.com' = { to = 'mail', require_tls = false }", "require_tls"},
		"bad destination":      {minimal + "[destinations.mail]\nsmtp = ['mail.example.com']", "destinations.mail: smtp"},
		"destination, no name": {minimal + "[destinations]\n'' = { maildir = '/m' }", "destinations: a name is empty"},
		"empty destination":    {minimal + "[destinations.mail]", "destinations.mail: set exactly one"},
		"to in a destination":  {minimal + "[destinations.a]\nmaildir = '/m'\n[destinations.b]\nto = 'a'", "destinations.b"},
		"copy in destination":  {minimal + "[destinations.b]\ncopy = [{ maildir = '/m' }]", "destinations.b"},
		"bad pattern":          {minimal + "[[filter.header_rules]]\nheader = 'Subject'\npattern = '('\naction = 'tag'", "missing closing"},
		"no rule action":       {minimal + "[[filter.header_rules]]\nheader = 'Subject'\npattern = 'x'", "header_rules[0].action"},
		"bad rspamd action":    {minimal + "[filter.rspamd]\naction = 'on'", "filter.rspamd.action"},
		"rspamd without URL":   {minimal + "[filter.rspamd]\nurl = ''", "filter.rspamd.url"},
		"rspamd without http":  {minimal + "[filter.rspamd]\nurl = '127.0.0.1:11333'", "filter.rspamd.url"},
		"rspamd without time":  {minimal + "[filter.rspamd]\ntimeout = '0s'", "filter.rspamd.timeout"},
		"mailbox of no domain": {minimal + "[mailboxes]\n'example.org' = ['alice']", "example.org"},
		"mailbox as address":   {minimal + "[mailboxes]\n'example.com' = ['alice@example.com']", "alice@example.com"},
		"empty mailbox":        {minimal + "[mailboxes]\n'example.com' = ['']", "mailboxes"},
		"no mailbox":           {minimal + "[mailboxes]\n'example.com' = []", "no mailbox"},
		"domain two times":     {minimal + "[mailboxes]\n'example.com' = ['alice']\n'Example.com' = ['bob']", "two times"},
		"domain not in quotes": {minimal + "[mailboxes]\nexample.com = ['alice']", "mailboxes"},
		"route of no domain":   {noRoutes + "[routes]\n'a@example.org' = { maildir = '/m' }", "a@example.org"},
		"route of a name":      {noRoutes + "[routes]\n'alice' = { maildir = '/m' }", "whole address"},
		"route two times":      {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m' }\n'A@example.com' = { maildir = '/n' }", "two times"},
		"pattern, no domain":   {noRoutes + "[routes]\n'*' = { maildir = '/m' }", "whole address"},
		"pattern of others":    {noRoutes + "[routes]\n'*@*.example.com' = { maildir = '/m' }", "*@*.example.com"},
		"open bracket":         {noRoutes + "[routes]\n'u[0-9@example.com' = { maildir = '/m' }", "bracket"},
		"empty brackets":       {noRoutes + "[routes]\n'u[]@example.com' = { maildir = '/m' }", "bracket"},
		"bad range":            {noRoutes + "[routes]\n'u[0-]@example.com' = { maildir = '/m' }", "bracket"},
		"at sign in brackets":  {noRoutes + "[routes]\n'u[x@e]example.com' = { maildir = '/m' }", "bracket"},
		"empty route":          {noRoutes + "[routes]\n'a@example.com' = {}", "exactly one"},
		"two destinations":     {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', forward = 'a@example.org' }", "exactly one"},
		"empty copy":           {noRoutes + "[routes]\n'a@example.com' = { copy = [] }", "exactly one"},
		"copy and maildir":     {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', copy = [{ maildir = '/a' }] }", "exactly one"},
		"bad route in a copy":  {noRoutes + "[routes]\n'a@example.com' = { copy = [{ maildir = '/a' }, { maildir = 'm' }] }", "copy[1]: maildir"},
		"copy in a copy":       {noRoutes + "[routes]\n'a@example.com' = { copy = [{ copy = [{ maildir = '/a' }] }] }", "copy[0]"},
		"unknown key in copy":  {noRoutes + "[routes]\n'a@example.com' = { copy = [{ mailbox = '/m' }] }", "mailbox"},
		"unknown route key":    {noRoutes + "[routes]\n'a@example.com' = { mailbox = '/m' }", "mailbox"},
		"relative maildir":     {noRoutes + "[routes]\n'a@example.com' = { maildir = 'm' }", "slash"},
		"command by name":      {noRoutes + "[routes]\n'a@example.com' = { command = ['cat'] }", "slash"},
		"bad forward":          {noRoutes + "[routes]\n'a@example.com' = { forward = 'example.org' }", "forward"},
		"forward to itself":    {noRoutes + "[routes]\n'a@example.com' = { forward = 'b@Example.com' }", "comes back"},
		"forward to its IDN":   {"hostname = 'mx.example.com'\ndomains = ['xn--bcher-kva.example']\n[routes]\n'a@xn--bcher-kva.example' = { forward = 'b@bücher.example' }", "comes back"},
		"bad IDN":              {noRoutes + "[routes]\n'a@example.com' = { forward = 'a@xn--\u00fc.example' }", "forward"},
		"recipient, maildir":   {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', recipient = 'b@example.com' }", "recipient"},
		"recipient, forward":   {noRoutes + "[routes]\n'a@example.com' = { forward = 'a@example.org', recipient = 'b@example.com' }", "recipient"},
		"recipient, copy":      {noRoutes + "[routes]\n'a@example.com' = { copy = [{ smtp = ['a.example:25'] }], recipient = 'b@example.com' }", "recipient"},
		"recipient, to a dir":  {noRoutes + "[destinations.d]\nmaildir = '/m'\n[routes]\n'a@example.com' = { to = 'd', recipient = 'b@example.com' }", "recipient"},
		"bad recipient":        {noRoutes + "[routes]\n'a@example.com' = { smtp = ['a.example:25'], recipient = 'b' }", "recipient"},
		"listen is a string":   {"listen = ':25'\n" + minimal, "listen"},
		"listen on nothing":    {"listen = []\n" + minimal, "listen"},
		"listen, no port":      {"listen = ['192.0.2.1']\n" + minimal, "listen"},
		"listen, no brackets":  {"listen = ['2001:db8::25:25']\n" + minimal, "listen"},
		"bad local address":    {minimal + "[outgoing]\nlocal_address = '192.0.2.1:25'", "outgoing.local_address"},
		"bad sender":           {noRoutes + "[routes]\n'a@example.com' = { forward = 'a@example.org', sender = 'relay' }", "sender"},
		"sender of maildir":    {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', sender = 'a@example.com' }", "sender"},
		"TLS of maildir":       {noRoutes + "[routes]\n'a@example.com' = { maildir = '/m', require_tls = true }", "require_tls"},
		"smtp without a port":  {noRoutes + "[routes]\n'a@example.com' = { smtp = ['a.example'] }", "host:port"},
		"JSON":                 {`{"hostname": "mx.example.com"}`, "line 1"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %v, want one with %q", err, tt.want)
			}
		})
	}
}

func TestExampleIsValid(t *testing.T) {
	f, err := os.Open("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := Parse(f); err != nil {
		t.Fatal(err)
	}
}
