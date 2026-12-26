package message

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/google-workspace-relay/internal/config"
)

// Trace holds what the relay writes at the top of a message.
type Trace struct {
	Headers    config.Headers
	Hostname   string
	ID         string
	Time       time.Time
	ClientIP   netip.Addr
	ClientName string // the validated reverse name, or empty
	Peer       smtpd.Peer
	SMTPUTF8   bool
	Sender     string
	Recipients []string
	SPF        string
	SPFDomain  string
	DKIM       []Result
	DMARC      Result
	Verdict    string
	Reasons    []string
}

// Result is the result of a check for a domain.
type Result struct {
	Result string
	Domain string
}

// Prepend returns the header to send: the fields of the trace and then the
// fields of h. It leaves out the fields of h that only the relay can write.
func (t Trace) Prepend(h Header) []byte {
	var b bytes.Buffer
	if t.Headers.AuthenticationResults {
		b.WriteString(t.authenticationResults())
	}
	if t.Headers.ReceivedSPF {
		b.WriteString(t.receivedSPF())
	}
	if t.Headers.Verdict {
		b.WriteString(t.verdict())
	}
	b.WriteString(t.received())
	for _, f := range h.Fields {
		if !t.forged(f) {
			b.Write(f.Raw)
		}
	}
	b.Write(h.Rest)
	return b.Bytes()
}

// forged reports whether f claims to come from the relay. RFC 8601 section 5
// asks a border server to remove the Authentication-Results of its own name.
func (t Trace) forged(f Field) bool {
	if strings.HasPrefix(strings.ToLower(f.Name), strings.ToLower(t.Headers.Prefix)) {
		return true
	}
	if !f.Is("Authentication-Results") {
		return false
	}
	id, _, _ := strings.Cut(f.Value(), ";")
	return strings.Contains(strings.ToLower(id), strings.ToLower(t.Hostname))
}

// received writes the Received field. Gmail reads the address of the sender
// from it, and does the SPF check on that address.
func (t Trace) received() string {
	r := smtpd.Received{Peer: t.Peer, ClientName: t.ClientName, ID: t.ID, SMTPUTF8: t.SMTPUTF8, Time: t.Time}
	// With more than one recipient, "for" would show a Bcc to the others.
	if len(t.Recipients) == 1 {
		r.Recipient = t.Recipients[0]
	}
	return r.String()
}

func (t Trace) authenticationResults() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Authentication-Results: %s", t.Hostname)

	iprev := "fail"
	if t.ClientName != "" {
		iprev = "pass"
	}
	fmt.Fprintf(&b, ";\r\n\tiprev=%s policy.iprev=\"%s\"", iprev, t.ClientIP)

	property := "smtp.mailfrom"
	if t.Sender == "" {
		property = "smtp.helo"
	}
	fmt.Fprintf(&b, ";\r\n\tspf=%s %s=%s", t.SPF, property, t.token(t.SPFDomain))

	if len(t.DKIM) == 0 {
		b.WriteString(";\r\n\tdkim=none")
	}
	for _, d := range t.DKIM {
		fmt.Fprintf(&b, ";\r\n\tdkim=%s", d.Result)
		if d.Domain != "" {
			fmt.Fprintf(&b, " header.d=%s", t.token(d.Domain))
		}
	}

	fmt.Fprintf(&b, ";\r\n\tdmarc=%s", t.DMARC.Result)
	if t.DMARC.Domain != "" {
		fmt.Fprintf(&b, " header.from=%s", t.token(t.DMARC.Domain))
	}
	b.WriteString("\r\n")
	return b.String()
}

func (t Trace) receivedSPF() string {
	return fmt.Sprintf("Received-SPF: %s client-ip=%s;\r\n\tenvelope-from=\"%s\";\r\n\thelo=\"%s\"; receiver=%s;\r\n",
		t.SPF, t.ClientIP, t.token(t.Sender), t.token(t.Peer.HeloName), t.Hostname)
}

// verdict writes the field that the message tagging of the Gmail inbound
// gateway can match.
func (t Trace) verdict() string {
	name := t.Headers.Prefix + "Verdict"
	if len(t.Reasons) == 0 {
		return fmt.Sprintf("%s: %s\r\n", name, t.Verdict)
	}
	return fmt.Sprintf("%s: %s (%s)\r\n", name, t.Verdict, strings.Join(t.Reasons, ", "))
}

// maxToken is the length of the longest address, from RFC 5321 section 4.5.3.1.
// It keeps a line shorter than the 998 octets of RFC 5322.
const maxToken = 320

// token replaces each character that has a meaning in a header field or that
// is not printable, and it cuts a long value. The client chooses the HELO name
// and the addresses. It must not be able to end a comment, and so write a
// result of its own. Unicode stays only in a message with SMTPUTF8.
func (t Trace) token(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == utf8.RuneError || !unicode.IsPrint(r):
			return '?'
		case r > unicode.MaxASCII && !t.SMTPUTF8:
			return '?'
		case strings.ContainsRune(`()<>[]"\;,`, r):
			return '?'
		}
		return r
	}, s)
	return strings.ToValidUTF8(s[:min(len(s), maxToken)], "")
}
