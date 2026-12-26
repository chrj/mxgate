// Package message reads the header of a message and writes the header fields
// that the relay adds to it.
package message

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"strings"
)

// ErrHeaderTooLarge means that the header is larger than the limit.
var ErrHeaderTooLarge = errors.New("the message header is too large")

// Field is one header field.
type Field struct {
	Name string
	// Raw is the whole field as it came, with its folds and line breaks. A
	// DKIM signature covers these bytes, so the relay does not rewrite them.
	Raw []byte
}

// Is reports whether the field has the given name.
func (f Field) Is(name string) bool { return strings.EqualFold(f.Name, name) }

// unfold returns the value on one line, as it came.
func (f Field) unfold() string {
	_, raw, _ := bytes.Cut(f.Raw, []byte(":"))
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(string(raw)))
}

// Value returns the value on one line, with its encoded words decoded.
func (f Field) Value() string {
	v := f.unfold()

	// A charset that Go does not know leaves the value as it came.
	decoded, err := new(mime.WordDecoder).DecodeHeader(v)
	if err != nil {
		return v
	}
	return decoded
}

// Header is the header of a message.
type Header struct {
	Fields []Field
	// Malformed is true if a line that is not a header field ends the header.
	// Mail programs do not agree on what such a message says.
	Malformed bool
	// Rest holds the bytes that ReadHeader read after the last field.
	Rest []byte
}

// Len returns the number of bytes that ReadHeader read into h.
func (h Header) Len() int64 {
	n := len(h.Rest)
	for _, f := range h.Fields {
		n += len(f.Raw)
	}
	return int64(n)
}

// ReadHeader reads the header of a message, of maxBytes at most. The caller must write Rest before
// the bytes that are left in the returned reader.
func ReadHeader(r io.Reader, maxBytes int) (Header, io.Reader, error) {
	var h Header
	br := bufio.NewReaderSize(r, maxBytes)
	size := 0

	for {
		line, err := br.ReadSlice('\n')
		size += len(line)
		if errors.Is(err, bufio.ErrBufferFull) || size > maxBytes {
			return Header{}, nil, ErrHeaderTooLarge
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return Header{}, nil, fmt.Errorf("read the header: %w", err)
		}

		switch name, isField := fieldName(line); {
		case len(h.Fields) > 0 && len(line) > 0 && (line[0] == ' ' || line[0] == '\t'):
			last := &h.Fields[len(h.Fields)-1]
			last.Raw = append(last.Raw, line...)
		case isField:
			h.Fields = append(h.Fields, Field{Name: name, Raw: bytes.Clone(line)})
		default:
			h.Rest = bytes.Clone(line)
			h.Malformed = len(bytes.TrimRight(line, "\r\n")) > 0
			return h, br, nil
		}

		if err != nil {
			return h, br, nil
		}
	}
}

// fieldName returns the name of the field that starts on line. RFC 5322 gives
// a name as printable US-ASCII without a colon, and its obsolete syntax permits
// white space before the colon.
func fieldName(line []byte) (string, bool) {
	name, _, found := bytes.Cut(line, []byte(":"))
	name = bytes.TrimRight(name, " \t")
	if !found || len(name) == 0 {
		return "", false
	}
	for _, c := range name {
		if c <= ' ' || c >= 0x7f {
			return "", false
		}
	}
	return string(name), true
}

// Get returns the value of the first field with the given name.
func (h Header) Get(name string) string {
	for _, f := range h.Fields {
		if f.Is(name) {
			return f.Value()
		}
	}
	return ""
}

// Count returns the number of fields with the given name.
func (h Header) Count(name string) int {
	n := 0
	for _, f := range h.Fields {
		if f.Is(name) {
			n++
		}
	}
	return n
}

// onlyAngleAddr matches a field with one address in angle brackets at the end.
// Many programs send a display name that is not valid, such as Example, Inc.
// without quotes, and mail programs show such a field with this address.
var onlyAngleAddr = regexp.MustCompile(`^[^<>]*<[^<>@\s]+@([^<>@\s]+)>$`)

// FromDomain returns the domain of the author, which DMARC protects. It
// returns an error if the message does not name exactly one such domain.
func (h Header) FromDomain() (string, error) {
	if n := h.Count("From"); n != 1 {
		return "", fmt.Errorf("the message has %d From fields, not 1", n)
	}

	var from string
	for _, f := range h.Fields {
		if f.Is("From") {
			from = f.unfold()
		}
	}
	// Any charset is good here, because only the address counts.
	parser := mail.AddressParser{WordDecoder: &mime.WordDecoder{
		CharsetReader: func(_ string, r io.Reader) (io.Reader, error) { return r, nil },
	}}
	addrs, err := parser.ParseList(from)
	if m := onlyAngleAddr.FindStringSubmatch(from); err != nil && m != nil {
		return strings.ToLower(m[1]), nil
	}
	if err != nil {
		return "", fmt.Errorf("read the From field: %w", err)
	}

	domain := ""
	for _, a := range addrs {
		d := strings.ToLower(Domain(a.Address))
		if d == "" || (domain != "" && d != domain) {
			return "", errors.New("the From field does not name exactly one domain")
		}
		domain = d
	}
	return domain, nil
}

// Domain returns the part of an address after the last at sign.
func Domain(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return ""
	}
	return addr[at+1:]
}
