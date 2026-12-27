package listen

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func dial(t *testing.T, addr string) (net.Conn, error) {
	t.Helper()
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
}

func TestOpen(t *testing.T) {
	for name, addrs := range map[string][]string{
		"one address":     {"127.0.0.1:0"},
		"three addresses": {"127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"},
	} {
		t.Run(name, func(t *testing.T) {
			ln, bound, err := Open(context.Background(), addrs)
			if err != nil {
				t.Fatal(err)
			}
			if len(bound) != len(addrs) {
				t.Fatalf("got the addresses %v, want %d", bound, len(addrs))
			}

			for _, addr := range bound {
				client, err := dial(t, addr)
				if err != nil {
					t.Fatal(err)
				}
				server, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				if got := server.LocalAddr().String(); got != addr {
					t.Errorf("got a connection to %s, want one to %s", got, addr)
				}
				_ = client.Close()
				_ = server.Close()
			}

			if err := ln.Close(); err != nil {
				t.Error(err)
			}
			if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Accept after Close: got %v, want net.ErrClosed", err)
			}
			for _, addr := range bound {
				if c, err := dial(t, addr); err == nil {
					_ = c.Close()
					t.Errorf("%s is still open after Close", addr)
				}
			}
		})
	}
}

func TestCloseEndsAccept(t *testing.T) {
	ln, _, err := Open(context.Background(), []string{"127.0.0.1:0", "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		done <- err
	}()
	if err := ln.Close(); err != nil {
		t.Error(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("got %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return")
	}
}

// A client that waits for Accept must not stay open after Close.
func TestCloseEndsAWaitingClient(t *testing.T) {
	ln, bound, err := Open(context.Background(), []string{"127.0.0.1:0", "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(t, bound[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := ln.Close(); err != nil {
		t.Error(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Errorf("got %v, want a closed connection", err)
	}
}

func TestOpenClosesAllAfterAnError(t *testing.T) {
	taken, bound, err := Open(context.Background(), []string{"127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	free, freeAddr, err := Open(context.Background(), []string{"127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := free.Close(); err != nil {
		t.Fatal(err)
	}

	_, _, err = Open(context.Background(), []string{freeAddr[0], bound[0]})
	if err == nil || !strings.Contains(err.Error(), bound[0]) {
		t.Errorf("got %v, want an error with %s", err, bound[0])
	}
	if c, err := dial(t, freeAddr[0]); err == nil {
		_ = c.Close()
		t.Errorf("%s is still open after the error", freeAddr[0])
	}
}
