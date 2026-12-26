// Package local delivers a message on the host of the relay: to a Maildir or to
// the standard input of a program.
//
// Both get the message with the line ending of Unix, LF, and with a Return-Path
// field at the top. Each error wraps an smtpd.Error, which is the reply for the
// client.
package local

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/chrj/smtpd/v2"
)

// A client tries again after errTemporary, and not after errPermanent.
var (
	errTemporary = smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "The mailbox cannot take the message now, the message is not delivered"}
	errPermanent = smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 3, 0}, Message: "The mailbox refuses the message"}
)

// withReturnPath puts the Return-Path field of RFC 5321 section 4.4 in front of
// msg.
func withReturnPath(sender string, msg io.Reader) io.Reader {
	sender = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, sender)
	return unixReader{bufio.NewReader(io.MultiReader(strings.NewReader("Return-Path: <"+sender+">\r\n"), msg))}
}

// unixReader gives each CRLF as LF.
type unixReader struct{ r *bufio.Reader }

func (u unixReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		b, err := u.r.ReadByte()
		if err != nil {
			if n > 0 && errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
		if b == '\r' {
			if next, _ := u.r.Peek(1); len(next) == 1 && next[0] == '\n' {
				continue
			}
		}
		p[n] = b
		n++
	}
	return n, nil
}

func temporary(format string, args ...any) error {
	return fmt.Errorf("%w: %w", errTemporary, fmt.Errorf(format, args...))
}
