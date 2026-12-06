// Command qits-public is the platform's one public host, public.qits.<domain>.
// It serves only paths that a service on qits-private has claimed: the
// service opens a socket to it, and each public request goes down that
// socket. Every other path answers 404.
package main

import (
	"context"
	"crypto/x509"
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
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/trust"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/config"
	"qits.wohlben.eu/qits-public-service/internal/proxy"
	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/routing"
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

	// qits-public's own workload certificate (the registration listener's
	// server certificate) and the platform's trust anchors (which client
	// certificates it accepts).
	workload := &trust.Workload{URL: trust.WorkloadURL(), Tokens: tokens}
	go workload.Run(ctx)
	anchors := trust.NewAnchors("", tokens)
	go anchors.Run(ctx, 0, 0)

	registry := routing.NewRegistry()
	reg := &register.Server{
		Registry:    registry,
		Certificate: workload.Current,
		ClientCAs:   func() *x509.CertPool { return anchorPool(anchors.PEM()) },
		Networks:    cfg.RegisterNetworks,
		TaskID:      cfg.TaskID,
		Log:         log,
	}
	keeper := &claims.Keeper{
		Client:   &claims.Client{URL: cfg.ClaimsURL, HTTP: httpx.NewClient(tokens)},
		Interval: cfg.ClaimsInterval,
		Log:      log,
		OnChange: func(seq uint64, _, t *claims.Table) { reg.Apply(seq, t) },
	}
	reg.Claims = keeper
	go keeper.Run(ctx)

	var probes health.Registry
	probes.AddReadiness("public certificate", func(context.Context) error { return certs.Ready() })
	probes.AddReadiness("workload certificate", func(context.Context) error {
		if workload.Current() == nil {
			return errors.New("no workload certificate yet")
		}
		return nil
	})
	probes.AddReadiness("trust anchors", func(context.Context) error {
		if anchors.PEM() == nil {
			return errors.New("no trust anchors yet")
		}
		return nil
	})
	probes.AddReadiness("public claim table", func(context.Context) error { return keeper.Ready() })

	handler := &proxy.Handler{
		Registry:   registry,
		Table:      keeper.Table,
		PublicHost: cfg.PublicHost,
		Started:    time.Now(),
		HoldWindow: cfg.HoldWindow,
		HoldMax:    cfg.HoldMax,
		Log:        log,
	}
	plain := &http.Server{Addr: cfg.Addr, Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	public := server.Public(cfg.PublicAddr, handler, certs)
	publicLn, err := net.Listen("tcp", cfg.PublicAddr)
	if err != nil {
		return err
	}
	registerLn, err := net.Listen("tcp", cfg.RegisterAddr)
	if err != nil {
		return err
	}

	errs := make(chan error, 3)
	go func() { errs <- plain.ListenAndServe() }()
	go func() { errs <- public.ServeTLS(publicLn, "", "") }()
	go func() { errs <- reg.Serve(registerLn) }()
	log.Info("qits-public listening", "plain", cfg.Addr, "public", cfg.PublicAddr, "register", cfg.RegisterAddr, "task", cfg.TaskID)
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}

	// Stop taking public requests and let the running ones finish, down the
	// sessions still open; then end the sessions.
	drain, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
	defer cancel()
	err = public.Shutdown(drain)
	reg.Close()
	_ = plain.Shutdown(context.Background())
	return err
}

// anchorPool holds only the platform's anchors (and QITS_TRUST_ANCHORS), never
// the system roots: a client certificate must come from the platform CA.
func anchorPool(fetched []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(fetched)
	if env := os.Getenv("QITS_TRUST_ANCHORS"); env != "" {
		pool.AppendCertsFromPEM([]byte(env))
	}
	return pool
}

// Publisher names this service in its logs and telemetry.
const Publisher = "qits-public"
