// Command google-workspace-relay is an MX server that stands in front of
// Google Workspace. It filters the incoming mail, writes an audit log and
// relays the rest to Google.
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
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/google-workspace-relay/internal/audit"
	"github.com/chrj/google-workspace-relay/internal/check"
	"github.com/chrj/google-workspace-relay/internal/config"
	"github.com/chrj/google-workspace-relay/internal/relay"
	"github.com/chrj/google-workspace-relay/internal/rspamd"
	"github.com/chrj/google-workspace-relay/internal/upstream"
)

// version is the release version. The build sets it with -ldflags.
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "google-workspace-relay:", err)
		stop()
		os.Exit(1) //nolint:gocritic // stop ran on the line before
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("google-workspace-relay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/google-workspace-relay/config.toml", "path of the configuration file")
	checkOnly := fs.Bool("check", false, "check the configuration, the TLS session with each upstream, and rspamd if it is on, then stop")
	showVersion := fs.Bool("version", false, "print the version, then stop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, err := fmt.Fprintln(stdout, version)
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
	dialer := upstream.Dialer{Config: cfg.Upstream, Hello: cfg.Hostname}
	scanner := rspamd.Client{URL: cfg.Filter.Rspamd.URL, Timeout: cfg.Filter.Rspamd.Timeout.D()}

	if *checkOnly {
		if err := dialer.Probe(ctx); err != nil {
			return fmt.Errorf("the configuration is valid, but an upstream is not reachable. Make sure that the network of this host permits outgoing connections to port 25: %w", err)
		}
		if cfg.Filter.Rspamd.Action != config.Off {
			if err := scanner.Ping(ctx); err != nil {
				return fmt.Errorf("the configuration is valid, but rspamd does not answer. Make sure that its normal worker listens at filter.rspamd.url: %w", err)
			}
		}
		_, err := fmt.Fprintln(stdout, "The configuration is valid, and each server answers.")
		return err
	}

	logger := slog.New(newHandler(cfg.Log.Format, stderr, cfg.Log.Level))
	if tlsConfig == nil {
		logger.Warn("tls.cert_file is not set, so the relay takes mail without encryption")
	}
	return serve(ctx, cfg, tlsConfig, dialer, scanner, logger)
}

func serve(ctx context.Context, cfg *config.Config, tlsConfig *tls.Config, dialer upstream.Dialer, scanner rspamd.Client, logger *slog.Logger) error {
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

	r := &relay.Relay{
		Config: cfg,
		Checker: check.Checker{
			Resolver:          resolver(cfg.DNS),
			Timeout:           cfg.DNS.Timeout.D(),
			MaxDKIMSignatures: cfg.Limits.MaxDKIMSignatures,
		},
		Rspamd:   scanner,
		Upstream: dialer,
		Audit:    audit.New(newHandler(cfg.Audit.Format, auditOut, slog.LevelInfo)),
		Logger:   logger,
	}
	srv := &smtpd.Server{TLSConfig: tlsConfig}
	r.Install(srv)

	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Listen, err)
	}
	logger.Info("the relay started", "version", version, "listen", ln.Addr().String(),
		"hostname", cfg.Hostname, "domains", cfg.Domains, "upstreams", cfg.Upstream.Addresses)

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	select {
	case err := <-served:
		return fmt.Errorf("serve on %s: %w", cfg.Listen, err)
	case <-ctx.Done():
	}

	logger.Info("the relay stops and waits for the open sessions", "timeout", cfg.ShutdownTimeout.D())
	// ctx ended with the signal, so the wait needs a context of its own.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout.D())
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("the relay closed sessions that were still open, those clients send their mail again", "error", err)
	}
	if err := <-served; !errors.Is(err, smtpd.ErrServerClosed) {
		return fmt.Errorf("serve on %s: %w", cfg.Listen, err)
	}
	return nil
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
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: c.Version()}, nil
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
