// Package upstream sends a message to a mail server with net/smtp.
package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"time"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/metrics"
)

// Dialer opens transactions with the first of Addresses that takes one.
type Dialer struct {
	Config    config.Outgoing
	Addresses []string // each has the form "host:port"
	// Hello is the name that the relay gives in EHLO.
	Hello string
	// TLSConfig is the base for the TLS configuration of each connection. If
	// it has no ServerName, the relay expects the host of the address.
	TLSConfig *tls.Config
	// DialContext opens each connection. If it is nil, the relay uses
	// net.Dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	Metrics     *metrics.Set
}

// Transaction is one mail transaction on a connection of its own.
type Transaction struct {
	// Addr is the server that took the transaction.
	Addr    string
	cfg     config.Outgoing
	conn    net.Conn
	client  *smtp.Client
	metrics *metrics.Set
}

// Begin connects and sends MAIL FROM. It tries the next address after each
// error but a permanent refusal of the sender. The error can wrap the reply
// of a server as a *textproto.Error.
func (d Dialer) Begin(ctx context.Context, sender string) (*Transaction, error) {
	var errs []error
	for _, addr := range d.Addresses {
		start := time.Now()
		t, err := d.connect(ctx, addr)
		d.Metrics.Upstream(addr, metrics.Connect, start, err)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		d.Metrics.UpstreamTLS(addr, t.tls())
		start = time.Now()
		err = t.command(func() error { return t.client.Mail(sender) })
		d.Metrics.Upstream(addr, metrics.Mail, start, err)
		if err == nil {
			return t, nil
		}
		t.Close()

		err = fmt.Errorf("send MAIL FROM to %s: %w", addr, err)
		if IsPermanent(err) {
			return nil, err
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// Probe connects to each address and ends the session. It returns the error of
// each address that did not give a secure session.
func (d Dialer) Probe(ctx context.Context) error {
	var errs []error
	for _, addr := range d.Addresses {
		t, err := d.connect(ctx, addr)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		t.Quit()
	}
	return errors.Join(errs...)
}

// connect opens a session. A 5xx in the greeting or in the handshake is a
// fault of the session and not an answer for the sender, so the error does not
// wrap it.
func (d Dialer) connect(ctx context.Context, addr string) (*Transaction, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("read the address %q: %w", addr, err)
	}

	dial := d.DialContext
	if dial == nil {
		dialer := &net.Dialer{Timeout: d.Config.ConnectTimeout.D()}
		if local := d.Config.LocalAddress; local.IsValid() {
			dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
		}
		dial = dialer.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", addr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(d.Config.CommandTimeout.D())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set the deadline for %s: %w", addr, err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read the greeting of %s: %v", addr, err) //nolint:errorlint // see the comment on connect
	}
	t := &Transaction{Addr: addr, cfg: d.Config, conn: conn, client: client, metrics: d.Metrics}
	if err := d.handshake(client, host); err != nil {
		t.Close()
		return nil, fmt.Errorf("open a session with %s: %v", addr, err) //nolint:errorlint // see the comment on connect
	}
	return t, nil
}

func (d Dialer) handshake(client *smtp.Client, host string) error {
	if err := client.Hello(d.Hello); err != nil {
		return fmt.Errorf("send EHLO: %w", err)
	}
	if ok, _ := client.Extension("STARTTLS"); !ok {
		if d.Config.RequireTLS {
			return errors.New("the server does not offer STARTTLS, and require_tls is true")
		}
		return nil
	}

	cfg := &tls.Config{MinVersion: d.Config.Version()}
	if d.TLSConfig != nil {
		cfg = d.TLSConfig.Clone()
		cfg.MinVersion = d.Config.Version()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if err := client.StartTLS(cfg); err != nil {
		return fmt.Errorf("send STARTTLS: %w", err)
	}
	return nil
}

// tls returns nil if the session has no encryption.
func (t *Transaction) tls() *tls.ConnectionState {
	state, ok := t.client.TLSConnectionState()
	if !ok {
		return nil
	}
	return &state
}

func (t *Transaction) command(fn func() error) error {
	if err := t.conn.SetDeadline(time.Now().Add(t.cfg.CommandTimeout.D())); err != nil {
		return fmt.Errorf("set the deadline: %w", err)
	}
	return fn()
}

// Rcpt sends RCPT TO. The error wraps a *textproto.Error if the server refused
// the recipient. The transaction is good for more recipients after that.
func (t *Transaction) Rcpt(addr string) error {
	start := time.Now()
	err := t.command(func() error { return t.client.Rcpt(addr) })
	t.metrics.Upstream(t.Addr, metrics.Rcpt, start, err)
	if err != nil {
		return fmt.Errorf("send RCPT TO to %s: %w", t.Addr, err)
	}
	return nil
}

// Send sends the message and returns the reply of the server. If the read of
// msg fails, the caller must close the transaction, and the server drops the
// part that it got.
//
// Client.Data of net/smtp does not return the reply, which can hold the
// queue ID of the server. Send therefore writes DATA on the connection of the
// client.
func (t *Transaction) Send(msg io.Reader) (string, error) {
	text := t.client.Text
	err := t.command(func() error {
		id, err := text.Cmd("DATA")
		if err != nil {
			return err
		}
		// Without these two calls, the next command of the client waits for
		// this response forever.
		text.StartResponse(id)
		defer text.EndResponse(id)
		_, _, err = text.ReadResponse(354)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("send DATA to %s: %w", t.Addr, err)
	}

	if err := t.conn.SetDeadline(time.Now().Add(t.cfg.DataTimeout.D())); err != nil {
		return "", fmt.Errorf("set the deadline: %w", err)
	}
	w := text.DotWriter()
	if _, err := io.Copy(w, msg); err != nil {
		return "", fmt.Errorf("send the message to %s: %w", t.Addr, err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("end the message to %s: %w", t.Addr, err)
	}

	if err := t.conn.SetDeadline(time.Now().Add(t.cfg.DataTimeout.D())); err != nil {
		return "", fmt.Errorf("set the deadline: %w", err)
	}
	code, reply, err := text.ReadResponse(250)
	if err != nil {
		return "", fmt.Errorf("read the reply to the message from %s: %w", t.Addr, err)
	}
	return fmt.Sprintf("%d %s", code, reply), nil
}

// quitTimeout is short, because the client waits for its own reply. A client
// that waits too long sends the message again.
const quitTimeout = 5 * time.Second

// Quit ends the session. The server already has the message at that point, so
// an error has no effect on it.
func (t *Transaction) Quit() {
	if err := t.conn.SetDeadline(time.Now().Add(quitTimeout)); err == nil {
		_ = t.client.Quit()
	}
	t.Close()
}

// Close closes the connection. The server drops an open transaction.
func (t *Transaction) Close() { _ = t.conn.Close() }

// IsPermanent reports whether err wraps a 5xx reply.
func IsPermanent(err error) bool {
	var reply *textproto.Error
	return errors.As(err, &reply) && reply.Code >= 500
}
