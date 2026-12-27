package route

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/dnstest"
	"github.com/chrj/mxgate/internal/upstream"
)

func router(routes map[string]config.Route) Router {
	cfg := &config.Config{Hostname: "mx.example.com", Routes: routes, DNS: config.DNS{Timeout: config.Duration(5 * time.Second)}}
	return Router{
		Config: cfg,
		Dialer: upstream.Dialer{Config: config.Outgoing{RequireTLS: true, MinTLSVersion: "1.2"}},
		Resolver: dnstest.Resolver{
			// net.Resolver sorts the records by their preference, and it puts
			// the ones with the same preference in a random order.
			MX: map[string][]net.MX{
				"example.org":     {{Host: "mx1.example.org.", Pref: 1}, {Host: "mx2.example.org.", Pref: 2}},
				"backup.example":  {{Host: "mx.backup.example.", Pref: 1}, {Host: "MX.example.com.", Pref: 2}, {Host: "last.backup.example.", Pref: 3}},
				"first.example":   {{Host: "best.example.", Pref: 1}, {Host: "mx.example.com.", Pref: 2}, {Host: "same.example.", Pref: 2}},
				"second.example":  {{Host: "best.example.", Pref: 1}, {Host: "same.example.", Pref: 2}, {Host: "mx.example.com.", Pref: 2}},
				"equal.example":   {{Host: "same.example.", Pref: 2}, {Host: "mx.example.com.", Pref: 2}},
				"here.example":    {{Host: "mx.example.com."}},
				"alias.example":   {},
				"nomail.example":  {{Host: "."}},
				"crowded.example": {{Host: "1.example."}, {Host: "2.example."}, {Host: "3.example."}, {Host: "4.example."}, {Host: "5.example."}, {Host: "6.example."}},
			},
			Broken: map[string]bool{"broken.example": true},
		},
	}
}

func TestServersOfARoute(t *testing.T) {
	no := false
	tests := map[string]struct {
		route   config.Route
		want    []string
		tls     bool
		wantErr string
	}{
		"smtp":                {config.Route{SMTP: []string{"a.example:24", "b.example:25"}}, []string{"a.example:24", "b.example:25"}, true, ""},
		"smtp without TLS":    {config.Route{SMTP: []string{"a.example:24"}, RequireTLS: &no}, []string{"a.example:24"}, false, ""},
		"forward":             {config.Route{Forward: "x@example.org"}, []string{"mx1.example.org:25", "mx2.example.org:25"}, true, ""},
		"no MX record":        {config.Route{Forward: "x@plain.example"}, []string{"plain.example:25"}, true, ""},
		"this relay as an MX": {config.Route{Forward: "x@backup.example"}, []string{"mx.backup.example:25"}, true, ""},
		"same preference 1":   {config.Route{Forward: "x@first.example"}, []string{"best.example:25"}, true, ""},
		"same preference 2":   {config.Route{Forward: "x@second.example"}, []string{"best.example:25"}, true, ""},
		"only equal records":  {config.Route{Forward: "x@equal.example"}, nil, true, "is this relay"},
		"only a CNAME":        {config.Route{Forward: "x@alias.example"}, []string{"alias.example:25"}, true, ""},
		"many MX records":     {config.Route{Forward: "x@crowded.example"}, []string{"1.example:25", "2.example:25", "3.example:25", "4.example:25", "5.example:25"}, true, ""},
		"only this relay":     {config.Route{Forward: "x@here.example"}, nil, true, "is this relay"},
		"null MX record":      {config.Route{Forward: "x@nomail.example"}, nil, true, "556 5.1.10"},
		"DNS fault":           {config.Route{Forward: "x@broken.example"}, nil, true, "misbehaving"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			d, err := router(nil).dialer(context.Background(), tt.route)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("got %v, want an error with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(d.Addresses, tt.want) || d.Config.RequireTLS != tt.tls {
				t.Errorf("got %v with TLS %t, %v, want %v with TLS %t", d.Addresses, d.Config.RequireTLS, err, tt.want, tt.tls)
			}
		})
	}
}

func TestSharedTransactions(t *testing.T) {
	mail := config.Route{SMTP: []string{"up.example:25"}}
	r := router(map[string]config.Route{
		"m1@example.com": {Maildir: "/mail/1"},
		"m2@example.com": {Maildir: "/mail/2"},
		"f1@example.com": {Forward: "one@example.org"},
		"f2@example.com": {Forward: "two@Example.org"},
		"f3@example.com": {Forward: "two@example.org", Sender: "relay@example.com"},
		"c1@example.com": {Command: []string{"/bin/true"}},
		"s1@example.com": {SMTP: []string{"a.example:25"}},
		"s3@example.com": {SMTP: []string{"a.example:25"}, MinTLSVersion: "1.3"},
		"s4@example.com": {SMTP: []string{"a.example:25"}, MinTLSVersion: "1.2"},
		"s2@example.com": {SMTP: []string{"a.example:25"}},
		"n1@example.com": {To: "mail", SMTP: []string{"a.example:25"}},
		"*@example.com":  mail,
		"b*@example.com": {Copy: []config.Route{mail, {Maildir: "/mail/all"}}},
		"d*@example.com": {Copy: []config.Route{mail, {Forward: "x@example.org"}}},
	})
	tests := map[string]struct {
		a, b string
		want bool
	}{
		"same pattern":              {"x@example.com", "y@example.com", true},
		"two routes":                {"m1@example.com", "y@example.com", false},
		"two Maildirs":              {"m1@example.com", "m2@example.com", false},
		"a tag":                     {"m1@example.com", "m1+tag@example.com", true},
		"same domain":               {"f1@example.com", "f2@example.com", true},
		"another sender":            {"f2@example.com", "f3@example.com", false},
		"same servers":              {"s1@example.com", "s2@example.com", true},
		"another TLS version":       {"s1@example.com", "s3@example.com", false},
		"default TLS version":       {"s1@example.com", "s4@example.com", true},
		"server with a name":        {"n1@example.com", "s1@example.com", true},
		"copy with one server":      {"b1@example.com", "b2@example.com", true},
		"copy and no copy":          {"b1@example.com", "y@example.com", false},
		"copy with two servers":     {"d1@example.com", "d2@example.com", false},
		"case of a program":         {"c1@example.com", "C1@example.com", true},
		"two recipients, a program": {"c1@example.com", "c1+tag@example.com", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			a, okA := r.Find(tt.a)
			b, okB := r.Find(tt.b)
			if !okA || !okB || (a.Key == b.Key) != tt.want {
				t.Errorf("got the keys %q and %q, want equal keys: %t", a.Key, b.Key, tt.want)
			}
		})
	}
}

func TestProbeNamesTheRoute(t *testing.T) {
	r := router(map[string]config.Route{
		"good@example.com":    {Maildir: t.TempDir()},
		"program@example.com": {Command: []string{"/missing/program"}},
		"forward@example.com": {Forward: "x@nomail.example"},
		"copy@example.com":    {Copy: []config.Route{{Maildir: t.TempDir()}, {Command: []string{"/missing/other"}}}},
		"named@example.com":   {To: "tickets", Command: []string{"/missing/tickets"}},
	})
	r.Config.Destinations = map[string]config.Route{"tickets": {Command: []string{"/missing/tickets"}}}
	err := r.Probe(context.Background())
	if err == nil {
		t.Fatal("got no error")
	}
	for _, want := range []string{`"program@example.com": find the program`, `"forward@example.com": 556`, `"copy@example.com": find the program /missing/other`, "destinations.tickets: find the program"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want a part %s", err, want)
		}
	}
	for _, not := range []string{"good@example.com", "named@example.com"} {
		if strings.Contains(err.Error(), not) {
			t.Errorf("got %v, want no fault for %s", err, not)
		}
	}
}
