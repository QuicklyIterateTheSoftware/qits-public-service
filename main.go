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
	"fmt"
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
	"qits.wohlben.eu/qits-public-service/internal/egress"
	"qits.wohlben.eu/qits-public-service/internal/keys"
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
	if st, err := egress.Self(); err != nil || os.Geteuid() == 0 || st.HasNetAdmin() {
		// The first stage: lock the egress, give up every capability, start
		// again. It returns only on failure.
		if err == nil {
			err = lockEgress(log)
		}
		log.Error("qits-public refuses to start: it could not lock its outbound connections", "error", err)
		os.Exit(1)
	}
	if err := run(log); err != nil {
		log.Error("qits-public stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The second stage: no privilege left, and the lock holds, or no start.
	if err := egress.SelfUnprivileged(); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	egressWatch := &egress.Watch{Probe: egress.ProbeNet, Interval: time.Minute, Log: log,
		Targets: func() []egress.Target { return egress.Targets(egress.DefaultGateway()) }}
	if err := egressWatch.Once(ctx); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	log.Info("outbound connections are blocked and the process holds no privilege", "event", "egress-locked")
	go egressWatch.Run(ctx)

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
	// The issuers' public keys and ended key ids, sent over their sessions
	// and read by the proxy's key check (qits-5197).
	issued := &keys.Store{}
	reg := &register.Server{Registry: registry, Table: cfg.Claims, TaskID: cfg.TaskID, Log: log, Keys: issued,
		FirstClaimTimeout: cfg.FirstClaimTimeout, MaxSessions: cfg.MaxSessions,
		MaxSessionsPerPrincipal: cfg.MaxSessionsPerPrincipal,
		MaxStreams:              2 * cfg.MaxRequests, MaxStreamsPerSession: 2 * cfg.MaxRequestsPerSession,
		MaxStreamsPerPrincipal: 2 * cfg.MaxRequestsPerPrincipal}
	log.Info("the claim table handed over at deploy", "version", cfg.Claims.Version, "claims", len(cfg.Claims.Claims))

	counts := &stats.Stats{}
	go counts.Run(ctx, log, cfg.SummaryInterval)

	var probes health.Registry
	probes.AddReadiness("public certificate", func(context.Context) error { return certs.Ready() })
	probes.AddReadiness("egress lock", egressWatch.Ready)

	handler := &proxy.Handler{
		CookieKeys: proxy.KeysFromCertificate(certs),
		Registry:   registry,
		Keys:       issued,
		Table:      func() *claims.Table { return cfg.Claims },
		PublicHost: cfg.PublicHost,
		Started:    time.Now(),
		HoldWindow: cfg.HoldWindow,
		HoldMax:    cfg.HoldMax,
		MaxHeld:    cfg.MaxRequests,
		Log:        log,
		Stats:      counts,

		Limits: proxy.Limits{
			MaxStreams:             cfg.MaxRequests,
			MaxStreamsPerSession:   cfg.MaxRequestsPerSession,
			MaxStreamsPerPrincipal: cfg.MaxRequestsPerPrincipal,
			MaxStreamsPerSource:    cfg.MaxRequestsPerSource,
			MaxDuration:            cfg.MaxRequestDuration,
			BodyTimeout:            cfg.BodyTimeout,
			MinRate:                cfg.MinTransferRate,
		},
	}
	plain := &http.Server{Addr: cfg.Addr, Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	// Served on the published port 443 only: the Host names no other.
	public := server.Public(cfg.PublicAddr, server.OnlyHost(cfg.PublicHost, []string{"443"}, counts, handler), certs)
	front := &server.Front{
		PublicHost: cfg.PublicHost, Certs: certs, Anchors: cfg.Anchors, RegisterALPN: register.ALPN, Register: reg.ServeConn,
		MaxClientValidity:      cfg.MaxClientValidity,
		LogLimiter:             &server.Limiter{Burst: cfg.FailureBurst, Refill: cfg.FailureRefill},
		MaxRegistering:         cfg.MaxRegistering,
		SlotWait:               cfg.SlotWait,
		CertTimeout:            cfg.CertTimeout,
		MaxPending:             cfg.MaxPending,
		HandshakeTimeout:       cfg.HandshakeTimeout,
		MaxHandshakes:          cfg.MaxHandshakes,
		MaxConns:               cfg.MaxConnections,
		MaxConnsPerSource:      cfg.MaxConnectionsPerSource,
		MaxHandshakesPerSource: cfg.MaxHandshakesPerSource,
		MaxPendingPerSource:    cfg.MaxPendingPerSource,
		Stats:                  counts, Log: log,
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

// lockEgress is the first stage, as root with CAP_NET_ADMIN: install the
// rules that drop every new outbound connection, check that they block,
// then give up root and every capability for good and execute this program
// again (package egress). Only in a container's own namespaces, as its
// first process or as the child of its init (swarm's Init: true runs
// docker-init first): anywhere else the rules would land in the host's
// network namespace (egress.InContainer).
func lockEgress(log *slog.Logger) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("started as root; the image runs as %d:%d and gains NET_ADMIN from the binary's file capability", egress.UID, egress.GID)
	}
	if err := egress.InContainer(); err != nil {
		return fmt.Errorf("started with NET_ADMIN outside a container's own namespaces; the egress lock is only installed in a container: %w", err)
	}
	if err := egress.Install(); err != nil {
		if errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("%w: %w", egress.ErrNotPermitted, err)
		}
		return err
	}
	if err := egress.Check(context.Background(), egress.ProbeNet, egress.Targets(egress.DefaultGateway())); err != nil {
		return err
	}
	log.Info("installed the egress rules; giving up every capability", "event", "egress-rules",
		"table", "inet "+egress.Table)
	return egress.DropAndExec()
}

// Publisher names this service in its logs and telemetry.
const Publisher = "qits-public"
