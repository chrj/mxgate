package upstream

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/chrj/mxgate/internal/config"
)

func TestLocalAddress(t *testing.T) {
	for name, tt := range map[string]struct {
		local string
		want  string // the address that the server sees, or empty for no connection
	}{
		"no address":      {"", "127.0.0.1"},
		"another address": {"127.0.0.2", "127.0.0.2"},
		"other family":    {"::1", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.local == "127.0.0.2" && runtime.GOOS != "linux" {
				t.Skip("only Linux has all addresses of 127.0.0.0/8 by default")
			}
			ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			seen := make(chan string, 1)
			go func() {
				defer close(seen)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				seen <- host
				_ = conn.Close()
			}()

			d := Dialer{Addresses: []string{ln.Addr().String()}, Config: config.Outgoing{
				ConnectTimeout: config.Duration(5 * time.Second),
				CommandTimeout: config.Duration(5 * time.Second),
			}}
			if tt.local != "" {
				d.Config.LocalAddress = netip.MustParseAddr(tt.local)
			}
			if err := d.Probe(context.Background()); err == nil {
				t.Error("got no error from a server without a greeting")
			}
			_ = ln.Close()
			if got := <-seen; got != tt.want {
				t.Errorf("the server got a connection from %q, want %q", got, tt.want)
			}
		})
	}
}
