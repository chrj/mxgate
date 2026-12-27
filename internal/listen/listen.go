// Package listen joins the listeners of more than one address.
package listen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// Open listens on each address. It returns one listener for all of them, and
// the addresses that it bound.
//
// One smtpd.Server closes only one listener at its shutdown, so it needs a
// listener that holds all addresses.
func Open(ctx context.Context, addrs []string) (net.Listener, []string, error) {
	g := &group{accepted: make(chan result), done: make(chan struct{})}
	var bound []string
	for _, addr := range addrs {
		ln, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("listen on %s: %w", addr, err), g.Close())
		}
		g.listeners = append(g.listeners, ln)
		bound = append(bound, ln.Addr().String())
	}
	if len(g.listeners) == 0 {
		return nil, nil, errors.New("listen has no address, add one such as :25")
	}
	for _, ln := range g.listeners {
		g.wg.Go(func() { g.accept(ln) })
	}
	return g, bound, nil
}

type result struct {
	conn net.Conn
	err  error
}

type group struct {
	listeners []net.Listener
	accepted  chan result
	done      chan struct{} // Close closes it
	once      sync.Once
	wg        sync.WaitGroup
}

// accept gives each connection of ln to Accept. It ends after Close.
func (g *group) accept(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		select {
		case g.accepted <- result{conn, err}:
		case <-g.done:
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
	}
}

func (g *group) Accept() (net.Conn, error) {
	select {
	case <-g.done:
		return nil, net.ErrClosed
	case r := <-g.accepted:
		return r.conn, r.err
	}
}

// Addr returns the first address.
func (g *group) Addr() net.Addr { return g.listeners[0].Addr() }

func (g *group) Close() error {
	var errs []error
	g.once.Do(func() {
		close(g.done)
		for _, ln := range g.listeners {
			errs = append(errs, ln.Close())
		}
		g.wg.Wait()
	})
	return errors.Join(errs...)
}
