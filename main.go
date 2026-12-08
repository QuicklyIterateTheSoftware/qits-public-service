// Command qits-public is the platform's one public host, public.qits.<domain>.
// It serves only paths that a service has claimed: the service dials the
// public name through the internet, like any outside client, registers on the
// public port with ALPN qits-public/1 and its workload certificate, and each
// public request goes down the session it opened. Every other path answers
// 404.
//
// qits-public is on no network a private service is on, and it opens no
// connection of its own (qits-3523): the certificate, the claim table and the
// trust anchors come from the deployer at deploy time, and its logs go to
// standard output.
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

	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/config"
	"qits.wohlben.eu/qits-public-service/internal/memlimit"
	"qits.wohlben.eu/qits-public-service/internal/proxy"
	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/stats"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", Publisher)
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("qits-public stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// The Go heap's soft limit follows the container's memory, and the
	// limits' worst case must fit under it.
	switch limit, err := memlimit.Read(memlimit.Files); {
	case errors.Is(err, memlimit.ErrNone):
		log.Warn("no container memory limit found; the Go heap has no soft limit")
	case err != nil:
		return err
	default:
		if err := cfg.Fits(limit); err != nil {
			return err
		}
		soft := memlimit.Apply(limit, config.MemoryLimitShare)
		log.Info("the Go heap's soft limit follows the container", "containerBytes", limit, "softLimitBytes", soft,
			"worstCaseBytes", cfg.Budget())
	}

	certs := certsource.NewFileSource(cfg.CertFile, cfg.KeyFile)
	certs.Interval, certs.Log = cfg.CertInterval, log
	if _, err := certs.Load(); err != nil {
		// Not fatal: the files may appear later. Readiness says so.
		log.Warn("no public certificate yet", "error", err)
	}
	go certs.Run(ctx.Done())

	registry := routing.NewRegistry()
	registry.SetTable(1, cfg.Claims.Granted)
	reg := &register.Server{Registry: registry, Table: cfg.Claims, TaskID: cfg.TaskID, Log: log,
		FirstClaimTimeout: cfg.FirstClaimTimeout, MaxSessions: cfg.MaxSessions,
		MaxSessionsPerPrincipal: cfg.MaxSessionsPerPrincipal}
	log.Info("the claim table handed over at deploy", "version", cfg.Claims.Version, "claims", len(cfg.Claims.Claims))

	counts := &stats.Stats{}
	go counts.Run(ctx, log, cfg.SummaryInterval)

	var probes health.Registry
	probes.AddReadiness("public certificate", func(context.Context) error { return certs.Ready() })

	handler := &proxy.Handler{
		Registry:   registry,
		Table:      func() *claims.Table { return cfg.Claims },
		PublicHost: cfg.PublicHost,
		Started:    time.Now(),
		HoldWindow: cfg.HoldWindow,
		HoldMax:    cfg.HoldMax,
		Log:        log,
		Stats:      counts,

		Limits: proxy.Limits{
			MaxStreams:           cfg.MaxRequests,
			MaxStreamsPerSession: cfg.MaxRequestsPerSession,
			MaxStreamsPerSource:  cfg.MaxRequestsPerSource,
			MaxDuration:          cfg.MaxRequestDuration,
			BodyTimeout:          cfg.BodyTimeout,
			MinRate:              cfg.MinTransferRate,
		},
	}
	plain := &http.Server{Addr: cfg.Addr, Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	public := server.Public(cfg.PublicAddr, handler, certs)
	front := &server.Front{
		Certs: certs, Anchors: cfg.Anchors, RegisterALPN: register.ALPN, Register: reg.ServeConn,
		MaxClientValidity: cfg.MaxClientValidity,
		LogLimiter:        &server.Limiter{Burst: cfg.FailureBurst, Refill: cfg.FailureRefill},
		MaxRegistering:    cfg.MaxRegistering,
		SlotWait:          cfg.SlotWait,
		CertTimeout:       cfg.CertTimeout,
		MaxPending:        cfg.MaxPending,
		HandshakeTimeout:  cfg.HandshakeTimeout,
		MaxHandshakes:     cfg.MaxHandshakes,
		MaxConns:          cfg.MaxConnections,
		MaxConnsPerSource: cfg.MaxConnectionsPerSource,
		Stats:             counts, Log: log,
	}
	publicLn, err := net.Listen("tcp", cfg.PublicAddr)
	if err != nil {
		return err
	}

	errs := make(chan error, 2)
	go func() { errs <- plain.ListenAndServe() }()
	go func() { errs <- front.Serve(publicLn, public) }()
	log.Info("qits-public listening", "plain", cfg.Addr, "public", cfg.PublicAddr, "task", cfg.TaskID)
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}

	// Tell the claiming services to dial again (they reach the task that
	// replaces this one), stop taking connections, let the running public
	// requests finish down the sessions still open, then end the sessions.
	reg.Drain()
	front.Close()
	drain, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
	defer cancel()
	err = public.Shutdown(drain)
	reg.Close()
	_ = plain.Shutdown(context.Background())
	counts.Log(log, cfg.SummaryInterval)
	return err
}

// Publisher names this service in its logs and telemetry.
const Publisher = "qits-public"
