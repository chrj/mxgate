package message

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"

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

func client(ip, helo string) smtpd.Peer {
	return smtpd.Peer{
		Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}, HeloName: helo,
		ServerName: "mx.example.com", Protocol: smtpd.ESMTP,
	}
}

func TestReceived(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		trace Trace
		want  string
	}{
		"one recipient": {
			Trace{ID: "ID1", Time: at, ClientName: "out.example.net", Peer: client("192.0.2.7", "mail.example.net"), Recipients: []string{"a@example.com"}},
			"Received: from mail.example.net (out.example.net [192.0.2.7])\r\n\tby mx.example.com with ESMTP id ID1\r\n\tfor <a@example.com>;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		"two recipients": {
			Trace{ID: "ID1", Time: at, Peer: client("2001:db8::1", "h"), Recipients: []string{"a@example.com", "b@example.com"}},
			"Received: from h (unknown [IPv6:2001:db8::1])\r\n\tby mx.example.com with ESMTP id ID1;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := tt.trace.received(); got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestReceivedSPFTakesNoTextOfTheClient(t *testing.T) {
	tests := map[string]struct {
		helo, sender string
		smtputf8     bool
		want         string
	}{
		"specials":              {"x\"; y", "a@example.net", false, "envelope-from=\"a@example.net\";\r\n\thelo=\"x???y\";"},
		"line break":            {"x\r\nX:", "a@example.net", false, "envelope-from=\"a@example.net\";\r\n\thelo=\"x??X:\";"},
		"C1 control":            {"x\u0085y", "a@example.net", true, "envelope-from=\"a@example.net\";\r\n\thelo=\"x?y\";"},
		"invalid UTF-8":         {"x\xffy", "a@example.net", true, "envelope-from=\"a@example.net\";\r\n\thelo=\"x?y\";"},
		"Unicode":               {"mål.example", "å@example.net", false, "envelope-from=\"?@example.net\";\r\n\thelo=\"m?l.example\";"},
		"Unicode with SMTPUTF8": {"mål.example", "å@example.net", true, "envelope-from=\"å@example.net\";\r\n\thelo=\"mål.example\";"},
		"long name":             {strings.Repeat("x", 2000), "a@example.net", false, "\thelo=\"" + strings.Repeat("x", 320) + "\";"},
		// Each "å" has two octets, so the limit of 320 octets falls inside one.
		"long Unicode name": {"a" + strings.Repeat("å", 200), "a@example.net", true, "\thelo=\"a" + strings.Repeat("å", 159) + "\";"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := Trace{Peer: client("192.0.2.7", tt.helo), Sender: tt.sender, SMTPUTF8: tt.smtputf8}.receivedSPF()
			if !strings.Contains(got, tt.want) {
				t.Errorf("got\n%q\nwant it to hold\n%q", got, tt.want)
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
