// Command mxgate is an MX server that stands in front of a mail server. It
// filters the incoming mail, writes an audit log and relays the rest.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/audit"
	"github.com/chrj/mxgate/internal/check"
	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/metrics"
	"github.com/chrj/mxgate/internal/monitor"
	"github.com/chrj/mxgate/internal/relay"
	"github.com/chrj/mxgate/internal/route"
	"github.com/chrj/mxgate/internal/rspamd"
	"github.com/chrj/mxgate/internal/upstream"
)

// version is the release version. The build can set it with -ldflags. It is empty
// in other builds, so read it with buildVersion.
var version string

// buildVersion returns the version of this binary.
func buildVersion() string {
	info, _ := debug.ReadBuildInfo()
	return versionOf(version, info)
}

// versionOf returns set, or else the version that Go wrote in the binary, such as
// the tag that go install used.
func versionOf(set string, info *debug.BuildInfo) string {
	if set != "" {
		return set
	}
	if info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return info.Main.Version
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "mxgate:", err)
		stop()
		os.Exit(1) //nolint:gocritic // stop ran on the line before
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mxgate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/mxgate/config.toml", "path of the configuration file")
	checkOnly := fs.Bool("check", false, "check the configuration, each destination with its TLS session, and rspamd if it is on, then stop")
	showVersion := fs.Bool("version", false, "print the version, then stop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, buildVersion())
		return err
	}

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	tlsConfig, err := serverTLS(cfg.TLS)
	if err != nil {
		return err
	}
	dns := resolver(cfg.DNS)
	router := route.Router{Config: cfg, Dialer: upstream.Dialer{Config: cfg.Outgoing, Hello: cfg.Hostname}, Resolver: dns}
	scanner := rspamd.Client{URL: cfg.Filter.Rspamd.URL, Timeout: cfg.Filter.Rspamd.Timeout.D()}

	if *checkOnly {
		if err := router.Probe(ctx); err != nil {
			return fmt.Errorf("the configuration is valid, but a destination is not ready. Make sure that the network of this host permits outgoing connections to each server: %w", err)
		}
		if cfg.Filter.Rspamd.Action != config.Off {
			if err := scanner.Ping(ctx); err != nil {
				return fmt.Errorf("the configuration is valid, but rspamd does not answer. Make sure that its normal worker listens at filter.rspamd.url: %w", err)
			}
		}
		_, err := fmt.Fprintln(stdout, "The configuration is valid, and each destination is ready.")
		return err
	}

	logger := slog.New(newHandler(cfg.Log.Format, stderr, cfg.Log.Level))
	if tlsConfig == nil {
		logger.Warn("tls.cert_file is not set, so the relay takes mail without encryption")
	}
	return serve(ctx, cfg, tlsConfig, dns, router, scanner, logger)
}

func serve(ctx context.Context, cfg *config.Config, tlsConfig *tls.Config, dns *net.Resolver, router route.Router, scanner rspamd.Client, logger *slog.Logger) error {
	auditOut := os.Stdout
	if cfg.Audit.File != "-" {
		f, err := os.OpenFile(filepath.Clean(cfg.Audit.File), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("open the audit log of audit.file: %w", err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				logger.Error("the audit log did not close", "file", cfg.Audit.File, "error", err)
			}
		}()
		auditOut = f
	}

	set := metrics.New(buildVersion())
	router.Dialer.Metrics = set
	r := &relay.Relay{
		Config: cfg,
		Checker: check.Checker{
			Resolver:          dns,
			Timeout:           cfg.DNS.Timeout.D(),
			MaxDKIMSignatures: cfg.Limits.MaxDKIMSignatures,
		},
		Rspamd:  scanner,
		Router:  router,
		Audit:   audit.New(newHandler(cfg.Audit.Format, auditOut, slog.LevelInfo)),
		Logger:  logger,
		Metrics: set,
	}
	srv := &smtpd.Server{TLSConfig: tlsConfig}
	r.Install(srv)

	listeners, addrs, err := openListeners(ctx, cfg.Listen)
	if err != nil {
		return err
	}
	logger.Info("the relay started", "version", buildVersion(), "listen", addrs,
		"hostname", cfg.Hostname, "domains", cfg.Domains, "routes", len(cfg.Routes))

	var stopping atomic.Bool
	if cfg.HTTP.Listen != "" {
		ready := func() error {
			if stopping.Load() {
				return errors.New("the relay stops")
			}
			return r.Ready()
		}
		stop, err := serveHTTP(ctx, cfg.HTTP.Listen, monitor.NewServer(ready, set, logger), logger)
		if err != nil {
			return errors.Join(err, closeListeners(listeners))
		}
		defer stop()
	}

	return serveListeners(ctx, srv, listeners, cfg.ShutdownTimeout.D(), func() { stopping.Store(true) }, logger)
}

// serveListeners serves srv on each listener until ctx ends or a listener
// fails. It then calls stopping, and gives the messages in progress the time of
// timeout to finish. The error names each listener that failed.
func serveListeners(ctx context.Context, srv *smtpd.Server, listeners []net.Listener, timeout time.Duration, stopping func(), logger *slog.Logger) error {
	served := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func() {
			err := srv.Serve(ln)
			if errors.Is(err, smtpd.ErrServerClosed) {
				err = nil
			} else {
				err = fmt.Errorf("serve on %s: %w", ln.Addr(), err)
			}
			served <- err
		}()
	}

	var errs []error
	select {
	case err := <-served:
		errs = append(errs, err)
	case <-ctx.Done():
	}

	stopping()
	logger.Info("the relay stops and waits for the messages in progress", "timeout", timeout)
	// ctx ended with the signal, so the wait needs a context of its own.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("the relay closed sessions that were still open, those clients send their mail again", "error", err)
	}
	for len(errs) < len(listeners) {
		errs = append(errs, <-served)
	}
	return errors.Join(errs...)
}

// openListeners listens on each address. It also returns the addresses that it
// bound. If one address fails, it closes the others.
func openListeners(ctx context.Context, addrs []string) ([]net.Listener, []string, error) {
	var listeners []net.Listener
	var bound []string
	for _, addr := range addrs {
		ln, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("listen on %s: %w", addr, err), closeListeners(listeners))
		}
		listeners = append(listeners, ln)
		bound = append(bound, ln.Addr().String())
	}
	return listeners, bound, nil
}

func closeListeners(listeners []net.Listener) error {
	var errs []error
	for _, ln := range listeners {
		errs = append(errs, ln.Close())
	}
	return errors.Join(errs...)
}

// serveHTTP starts srv and returns a function that stops it. A later fault of srv
// does not stop the mail, so it goes to the log only.
func serveHTTP(ctx context.Context, addr string, srv *http.Server, logger *slog.Logger) (func(), error) {
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on http.listen %s: %w", addr, err)
	}
	logger.Info("the health checks and the metrics are ready", "listen", ln.Addr().String())

	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			logger.Error("the server for the health checks and the metrics stopped, restart the relay", "listen", addr, "error", err)
		}
	}()
	return func() {
		if err := srv.Close(); err != nil {
			logger.Warn("the server for the health checks and the metrics did not close", "error", err)
		}
		<-done
	}, nil
}

// serverTLS returns nil if the configuration holds no certificate.
func serverTLS(c config.TLS) (*tls.Config, error) {
	if c.CertFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load the certificate of tls.cert_file and tls.key_file: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   c.Version(),
		// In TLS 1.3, Go sends the ticket before the client finished the
		// handshake. The mail servers of Microsoft then close the connection
		// and send the mail without encryption. See https://go.dev/issue/70232.
		SessionTicketsDisabled: true,
	}, nil
}

func newHandler(format string, w io.Writer, level slog.Level) slog.Handler {
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

func resolver(c config.DNS) *net.Resolver {
	if c.Server == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, c.Server)
		},
	}
}
