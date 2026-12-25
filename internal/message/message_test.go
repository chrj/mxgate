package message

import (
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/chrj/google-workspace-relay/internal/config"
)

var headers = config.Headers{Prefix: "X-Workspace-Relay-", AuthenticationResults: true, ReceivedSPF: true, Verdict: true}

func read(t *testing.T, in string) (Header, io.Reader) {
	t.Helper()
	h, r, err := ReadHeader(strings.NewReader(in), 512<<10)
	if err != nil {
		t.Fatal(err)
	}
	return h, r
}

func TestPrependKeepsTheMessage(t *testing.T) {
	tests := map[string]string{
		"folded field": "Subject: one\r\n two\r\nFrom:  a@example.net \r\n\r\nbody\r\n",
		"no body":      "Subject: one\r\n",
		"no header":    "\r\nbody\r\n",
		"malformed":    "Subject: one\r\nnot a field\r\nTo: x\r\n\r\nbody\r\n",
		"empty":        "",
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			h, r := read(t, in)
			body, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			got := string(Trace{Headers: headers, Hostname: "mx.example.com"}.Prepend(h)) + string(body)
			if !strings.HasSuffix(got, in) {
				t.Errorf("the message changed:\n%q", got)
			}
		})
	}
}

func TestReadHeaderMalformed(t *testing.T) {
	if h, _ := read(t, "From: a@example.net\r\nnot a field\r\nFrom: b@example.org\r\n\r\n"); !h.Malformed {
		t.Error("a line that is not a field did not make the header malformed")
	}
	if h, _ := read(t, "From: a@example.net\r\n\r\nbody"); h.Malformed {
		t.Error("a good header is malformed")
	}
}

func TestReadHeaderTooLarge(t *testing.T) {
	for name, in := range map[string]string{
		"one line":   "Subject: " + strings.Repeat("x", 600<<10),
		"many lines": strings.Repeat("Subject: x\r\n", 60<<10),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ReadHeader(strings.NewReader(in), 512<<10); err != ErrHeaderTooLarge { //nolint:errorlint // the exact value is the contract
				t.Errorf("got %v, want ErrHeaderTooLarge", err)
			}
		})
	}
}

func TestPrependRemovesForgedFields(t *testing.T) {
	h, _ := read(t, "x-workspace-relay-verdict: clean-forged\r\n"+
		"Authentication-Results: (c) MX.example.com; spf=forged\r\n"+
		"Authentication-Results: other.example.org; spf=kept\r\n\r\n")
	got := string(Trace{Headers: headers, Hostname: "mx.example.com", Verdict: "spam", Reasons: []string{"spf=fail"}}.Prepend(h))

	if strings.Contains(got, "forged") {
		t.Errorf("a forged field is still there:\n%s", got)
	}
	if !strings.Contains(got, "spf=kept") {
		t.Errorf("the field of another server is gone:\n%s", got)
	}
	if !strings.Contains(got, "X-Workspace-Relay-Verdict: spam (spf=fail)\r\n") {
		t.Errorf("the verdict is missing:\n%s", got)
	}
}

func TestReceived(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		trace Trace
		want  string
	}{
		"IPv4": {
			Trace{Hostname: "mx.example.com", ID: "ID1", Time: at, Helo: "mail.example.net", ClientName: "out.example.net", ClientIP: netip.MustParseAddr("192.0.2.7"), Protocol: "ESMTP", Recipients: []string{"a@example.com"}},
			"Received: from mail.example.net (out.example.net [192.0.2.7])\r\n\tby mx.example.com with ESMTP id ID1\r\n\tfor <a@example.com>;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		"IPv6 with two recipients": {
			Trace{Hostname: "mx.example.com", ID: "ID1", Time: at, Helo: "h", ClientIP: netip.MustParseAddr("2001:db8::1"), Protocol: "SMTP", Recipients: []string{"a@example.com", "b@example.com"}},
			"Received: from h (unknown [IPv6:2001:db8::1])\r\n\tby mx.example.com with SMTP id ID1;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		"HELO name with an address of its own": {
			Trace{Hostname: "mx.example.com", ID: "ID1", Time: at, Helo: "x(y[8.8.8.8])\r\nX: y", ClientIP: netip.MustParseAddr("192.0.2.7"), Protocol: "SMTP"},
			"Received: from x?y?8.8.8.8??????X:?y (unknown [192.0.2.7])\r\n\tby mx.example.com with SMTP id ID1;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := tt.trace.received()
			// The count of the replacement characters is not the point here.
			squeeze := func(s string) string {
				for strings.Contains(s, "??") {
					s = strings.ReplaceAll(s, "??", "?")
				}
				return s
			}
			if squeeze(got) != squeeze(tt.want) {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestFromDomain(t *testing.T) {
	tests := map[string]struct {
		in, want string
		wantErr  bool
	}{
		"plain":           {in: "From: a@Example.net\r\n\r\n", want: "example.net"},
		"display name":    {in: "From: \"boss@example.com\" <a@example.net>\r\n\r\n", want: "example.net"},
		"unknown charset": {in: "From: =?x-odd?Q?A?= <a@example.net>\r\n\r\n", want: "example.net"},
		"same domain":     {in: "From: a@example.net,\r\n b@example.net\r\n\r\n", want: "example.net"},
		"name not quoted": {in: "From: Example, Inc. <a@example.net>\r\n\r\n", want: "example.net"},
		"two in brackets": {in: "From: Example, Inc. <a@example.net> <b@example.org>\r\n\r\n", wantErr: true},
		"two domains":     {in: "From: a@example.net, b@example.org\r\n\r\n", wantErr: true},
		"two fields":      {in: "From: a@example.net\r\nFrom: b@example.net\r\n\r\n", wantErr: true},
		"no field":        {in: "To: a@example.net\r\n\r\n", wantErr: true},
		"no address":      {in: "From: nobody\r\n\r\n", wantErr: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h, _ := read(t, tt.in)
			got, err := h.FromDomain()
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("got %q, %v; want %q, error %t", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestValueDecodes(t *testing.T) {
	h, _ := read(t, "Subject: =?UTF-8?Q?Gratis_penge?=\r\n =?UTF-8?Q?_nu?=\r\n\r\n")
	if got := h.Get("subject"); got != "Gratis penge nu" {
		t.Errorf("got %q", got)
	}
}
