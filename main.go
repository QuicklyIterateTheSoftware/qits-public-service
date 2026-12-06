// Command qits-public is the platform's one public host, public.qits.<domain>.
// It serves only paths that a service on qits-private has claimed: the
// service opens a socket to it, and each public request goes down that
// socket. Every other path answers 404.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/config"
	"qits.wohlben.eu/qits-public-service/internal/server"
)

func main() {
	if err := run(); err != nil {
		slog.Error("qits-public stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	tokens, err := auth.FromEnv()
	if err != nil {
		return err
	}
	shutdown, err := telemetry.Setup(ctx, telemetry.Options{Tokens: tokens})
	switch {
	case errors.Is(err, telemetry.ErrNoEndpoint):
		shutdown = func(context.Context) error { return nil }
	case err != nil:
		return err
	}
	defer shutdown(context.Background())
	log := telemetry.Logger(Publisher)
	slog.SetDefault(log)

	certs := certsource.NewFileSource(cfg.CertFile, cfg.KeyFile)
	certs.Interval, certs.Log = cfg.CertInterval, log
	if _, err := certs.Load(); err != nil {
		// Not fatal: the files may appear later. Readiness says so.
		log.Warn("no public certificate yet", "error", err)
	}
	go certs.Run(ctx.Done())

	var probes health.Registry
	probes.AddReadiness("public certificate", func(context.Context) error { return certs.Ready() })

	plain := &http.Server{Addr: cfg.Addr, Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	public := server.Public(cfg.PublicAddr, server.NotFound(), certs)
	publicLn, err := net.Listen("tcp", cfg.PublicAddr)
	if err != nil {
		return err
	}

	errs := make(chan error, 2)
	go func() { errs <- plain.ListenAndServe() }()
	go func() { errs <- public.ServeTLS(publicLn, "", "") }()
	log.Info("qits-public listening", "plain", cfg.Addr, "public", cfg.PublicAddr)
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}

	// Stop taking public requests and let the running ones finish.
	drain, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
	defer cancel()
	err = public.Shutdown(drain)
	_ = plain.Shutdown(context.Background())
	return err
}

// Publisher names this service in its logs and telemetry.
const Publisher = "qits-public"
