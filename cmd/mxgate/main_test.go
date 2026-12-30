package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/config"
)

const minimal = "hostname = 'mx.example.com'\ndomains = ['example.com']\nroutes = { '*@example.com' = { smtp = ['mail.example.com:25'] } }\n"

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunRefusesABadConfiguration(t *testing.T) {
	for name, tt := range map[string]struct{ body, want string }{
		"no domains":     {`hostname = "mx.example.com"`, "domains"},
		"no certificate": {minimal + "[tls]\ncert_file = 'missing'\nkey_file = 'missing'", "tls.cert_file"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(context.Background(), []string{"-config", writeConfig(t, tt.body)}, &out, &out)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want an error with %q", err, tt.want)
			}
		})
	}
}

// freeAddr returns a local address that nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// refusesSoon waits until addr takes no new session. The readiness check fails a
// moment before the listeners close.
func refusesSoon(addr string) bool {
	for range 100 {
		c, err := smtp.Dial(addr)
		if err != nil {
			return true
		}
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestRunServesAndStops(t *testing.T) {
	addr, second, httpAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	// The relay asks this closed port for DNS, so the test needs no network.
	path := writeConfig(t, "listen = ['"+second+"', '"+addr+"']\n"+minimal+"[dns]\nserver = '127.0.0.1:1'\ntimeout = '100ms'\n[http]\nlisten = '"+httpAddr+"'")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", path}, &stdout, &stderr) }()

	var c *smtp.Client
	var err error
	for range 100 {
		if c, err = smtp.Dial(addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("the relay does not answer: %v, %v", err, <-done)
	}
	if err := c.Hello("client.example.net"); err != nil {
		t.Error(err)
	}
	other, err := smtp.Dial(second)
	if err != nil {
		t.Fatalf("the relay does not answer on its second address: %v", err)
	}
	if err := other.Quit(); err != nil {
		t.Error(err)
	}
	if code, body := get(t, "http://"+httpAddr+"/readyz"); code != 200 {
		t.Errorf("/readyz: got %d %q, want 200", code, body)
	}
	if code, body := get(t, "http://"+httpAddr+"/metrics"); code != 200 || !strings.Contains(body, "mxgate_connections_open 1\n") {
		t.Errorf("/metrics: got %d without the open connection:\n%s", code, body)
	} else if want := "mxgate_build_info{version=\"dev\"} 1\n"; !strings.Contains(body, want) {
		t.Errorf("/metrics: %q is missing in:\n%s", want, body)
	}

	// The relay waits for the client with a transaction, and it takes no new
	// sessions. A client between two messages gets an answer at once.
	if err := c.Mail("alice@example.net"); err != nil {
		t.Error(err)
	}
	idle, err := smtp.Dial(second)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, _, err := idle.Text.ReadResponse(421); err != nil {
		t.Errorf("the idle client got %v, want a 421", err)
	}
	code, body := 0, ""
	for range 100 {
		if code, body = get(t, "http://"+httpAddr+"/readyz"); code != 200 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code != 503 || body != "not ready: the relay stops\n" {
		t.Errorf("/readyz during the stop: got %d %q, want 503", code, body)
	}
	if code, _ := get(t, "http://"+httpAddr+"/livez"); code != 200 {
		t.Errorf("/livez during the stop: got %d, want 200", code)
	}

	for _, a := range []string{addr, second} {
		if !refusesSoon(a) {
			t.Errorf("the relay still takes new sessions on %s during the stop", a)
		}
	}

	if err := c.Quit(); err != nil {
		t.Error(err)
	}
	if err := <-done; err != nil {
		t.Errorf("the relay stopped with %v", err)
	}
	if want := `msg="the relay started" version=dev `; !strings.Contains(stderr.String(), want) {
		t.Errorf("%q is missing in the log:\n%s", want, &stderr)
	}
}

func TestOpenListeners(t *testing.T) {
	first, second := freeAddr(t), freeAddr(t)
	listeners, bound, err := openListeners(context.Background(), []string{first, second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeListeners(listeners); err != nil {
			t.Error(err)
		}
	}()
	if want := []string{first, second}; !slices.Equal(bound, want) {
		t.Errorf("got the addresses %v, want %v", bound, want)
	}

	// An address that is taken closes the ones before it.
	free := freeAddr(t)
	if _, _, err := openListeners(context.Background(), []string{free, first}); err == nil || !strings.Contains(err.Error(), first) {
		t.Errorf("got %v, want an error with %s", err, first)
	}
	if c, err := new(net.Dialer).DialContext(context.Background(), "tcp", free); err == nil {
		_ = c.Close()
		t.Errorf("%s is still open after the error", free)
	}
}

// A listener that fails stops the whole relay, and the error names it.
func TestServeListenersStopsAfterAnError(t *testing.T) {
	listeners, bound, err := openListeners(context.Background(), []string{"127.0.0.1:0", "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := listeners[1].Close(); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.DiscardHandler)
	stopped := false
	err = serveListeners(context.Background(), &smtpd.Server{Logger: logger}, listeners, 5*time.Second, func() { stopped = true }, logger)
	if !errors.Is(err, net.ErrClosed) || !strings.Contains(err.Error(), bound[1]) {
		t.Errorf("got %v, want an error of %s", err, bound[1])
	}
	if !stopped {
		t.Error("the relay did not report the stop")
	}
	if c, err := new(net.Dialer).DialContext(context.Background(), "tcp", bound[0]); err == nil {
		_ = c.Close()
		t.Errorf("%s is still open after the stop", bound[0])
	}
}

// writeCertificate writes a certificate for mx.example.com and its key. It
// returns the paths, and a pool that trusts the certificate.
func writeCertificate(t *testing.T) (config.TLS, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"mx.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	c := config.TLS{CertFile: filepath.Join(dir, "cert"), KeyFile: filepath.Join(dir, "key"), MinVersion: "1.2"}
	for path, block := range map[string]*pem.Block{
		c.CertFile: {Type: "CERTIFICATE", Bytes: der},
		c.KeyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return c, pool
}

// ticketCount counts the session tickets that a client gets.
type ticketCount struct{ n int }

func (c *ticketCount) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (c *ticketCount) Put(string, *tls.ClientSessionState)        { c.n++ }

func TestServerTLSSendsNoSessionTickets(t *testing.T) {
	files, pool := writeCertificate(t)
	conf, err := serverTLS(files)
	if err != nil {
		t.Fatal(err)
	}

	for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			served := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					served <- err
					return
				}
				_, err = io.WriteString(conn, "220")
				served <- errors.Join(err, conn.Close())
			}()

			tickets := new(ticketCount)
			dialer := &tls.Dialer{Config: &tls.Config{
				RootCAs: pool, ServerName: "mx.example.com", ClientSessionCache: tickets,
				MinVersion: version, MaxVersion: version,
			}}
			conn, err := dialer.DialContext(context.Background(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			// In TLS 1.3, the client reads a ticket together with the data.
			if got, err := io.ReadAll(conn); err != nil || string(got) != "220" {
				t.Errorf("got %q and %v, want 220", got, err)
			}
			if err := <-served; err != nil {
				t.Error(err)
			}
			if tickets.n != 0 {
				t.Errorf("the server sent %d session tickets, want none", tickets.n)
			}
		})
	}
}

func TestVersionOf(t *testing.T) {
	built := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: version}}
	}
	for name, tt := range map[string]struct {
		set  string
		info *debug.BuildInfo
		want string
	}{
		"go install":     {"", built("v1.2.3"), "v1.2.3"},
		"ldflags win":    {"v1.2.4", built("v1.2.3"), "v1.2.4"},
		"local build":    {"", built("(devel)"), "dev"},
		"no version":     {"", built(""), "dev"},
		"no information": {"", nil, "dev"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := versionOf(tt.set, tt.info); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
