package config

import (
	"os"
	"strings"
	"testing"
)

const minimal = `"hostname": "mx.example.com", "domains": ["Example.com"]`

func TestParseDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader("{" + minimal + "}"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":25" || c.Upstream.Addresses[0] != "smtp.google.com:25" || c.Limits.MaxMessageBytes != 52428800 {
		t.Errorf("wrong defaults: %+v", c)
	}
	if c.Filter.DMARC != "reject" || c.Filter.SPF != "tag" || !c.Upstream.RequireTLS {
		t.Errorf("wrong filter defaults: %+v", c.Filter)
	}
	if c.Domains[0] != "example.com" {
		t.Errorf("domain: got %q, want example.com", c.Domains[0])
	}
}

func TestParseRefuses(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"unknown key":    {`{` + minimal + `, "filters": {}}`, "unknown field"},
		"no domain":      {`{"hostname": "mx.example.com"}`, "domains"},
		"short hostname": {`{"hostname": "mx"}`, "hostname"},
		"no key":         {`{` + minimal + `, "tls": {"cert_file": "c"}}`, "tls.key_file"},
		"TLS required":   {`{` + minimal + `, "tls": {"require": true}}`, "tls.require"},
		"bad format":     {`{` + minimal + `, "audit": {"format": "xml"}}`, "audit.format"},
		"bad prefix":     {`{` + minimal + `, "headers": {"prefix": "Received"}}`, "headers.prefix"},
		"zero limit":     {`{` + minimal + `, "limits": {"max_hops": 0}}`, "limits.max_hops"},
		"bad duration":   {`{` + minimal + `, "dns": {"timeout": "5"}}`, "missing unit"},
		"bad action":     {`{` + minimal + `, "filter": {"spf": "refuse"}}`, "filter.spf"},
		"bad upstream":   {`{` + minimal + `, "upstream": {"addresses": ["smtp.google.com"]}}`, "host:port"},
		"bad pattern":    {`{` + minimal + `, "filter": {"header_rules": [{"header": "Subject", "pattern": "(", "action": "tag"}]}}`, "missing closing"},
		"no rule action": {`{` + minimal + `, "filter": {"header_rules": [{"header": "Subject", "pattern": "x"}]}}`, "header_rules[0].action"},
		"trailing text":  {`{` + minimal + `} {}`, "one JSON object"},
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
	f, err := os.Open("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := Parse(f); err != nil {
		t.Fatal(err)
	}
}
