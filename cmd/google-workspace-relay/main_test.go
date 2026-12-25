package main

import (
	"bytes"
	"context"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunRefusesABadConfiguration(t *testing.T) {
	for name, tt := range map[string]struct{ body, want string }{
		"no domains":     {`{"hostname": "mx.example.com"}`, "domains"},
		"no certificate": {`{"hostname": "mx.example.com", "domains": ["example.com"], "tls": {"cert_file": "missing", "key_file": "missing"}}`, "tls.cert_file"},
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

func TestRunServesAndStops(t *testing.T) {
	ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	// The relay asks this closed port for DNS, so the test needs no network.
	path := writeConfig(t, `{"listen": "`+addr+`", "hostname": "mx.example.com", "domains": ["example.com"], "dns": {"server": "127.0.0.1:1", "timeout": "100ms"}}`)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var stdout, stderr bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", path}, &stdout, &stderr) }()

	var c *smtp.Client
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
	if err := c.Quit(); err != nil {
		t.Error(err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("the relay stopped with %v", err)
	}
}
