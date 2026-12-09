// Package config reads the service's settings from the environment.
//
// qits-public makes no call of its own (qits-3523): everything it needs to
// decide comes in its environment at deploy time. A missing or broken value
// stops the start.
package config

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/claims"
)

// Config is every setting the service reads. Load fills it from the
// environment; tests build it directly.
type Config struct {
	// Addr is the plain HTTP listener for the container's health check
	// (QITS_HTTP_ADDR, default :8080). It is not published.
	Addr string
	// PublicAddr is the public TLS listener (QITS_PUBLIC_ADDR, default
	// :8443), published as 443. It serves the public requests and, with ALPN
	// qits-public/1, the registration of the claiming services.
	PublicAddr string
	// CertFile and KeyFile are the public certificate chain and its key, PEM
	// (QITS_TLS_CERT_FILE and QITS_TLS_KEY_FILE, set by the deployer for
	// `tls: wildcard`).
	CertFile string
	KeyFile  string
	// CertInterval is how often the two files are checked for a change
	// (QITS_TLS_RELOAD_INTERVAL, default 1m).
	CertInterval time.Duration
	// DrainTimeout is how long a SIGTERM lets running public requests finish
	// (QITS_PUBLIC_DRAIN_TIMEOUT, default 10s: inside the 15s
	// stop_grace_period; the release is stop-first, so the drain is dark).
	DrainTimeout time.Duration
	// PublicHost is the public name, sent as X-Forwarded-Host
	// (QITS_PUBLIC_HOST, default public.qits.<QITS_DOMAIN>).
	PublicHost string
	// Claims is the claim table (QITS_PUBLIC_CLAIM_TABLE, JSON of contract
	// C2), handed over by the deployer. Required.
	Claims *claims.Table
	// Anchors are the platform's trust anchors (QITS_TRUST_ANCHORS, PEM CA
	// certificates, injected by the deployer), and only those: a claiming
	// service's workload certificate must chain to one. Required.
	Anchors *x509.CertPool
	// HoldWindow and HoldMax: for HoldWindow after start (default 30s), a
	// request for a granted prefix with no session yet waits up to HoldMax
	// (default 10s) for one (QITS_PUBLIC_HOLD_WINDOW, QITS_PUBLIC_HOLD_MAX).
	HoldWindow time.Duration
	HoldMax    time.Duration
	// MaxClientValidity is the longest validity window a registering client
	// certificate may have (QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY, default
	// 24h10m: a workload certificate lives P1D, back-dated 5 min, so its
	// window is 24 h 5 min; 5 min more is the margin).
	MaxClientValidity time.Duration
	// FailureBurst and FailureRefill limit the log lines of failed
	// registration handshakes per source address, never the connections
	// (QITS_PUBLIC_HANDSHAKE_FAILURE_BURST, default 20;
	// QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL, default 3s: one more every 3 s).
	FailureBurst  int
	FailureRefill time.Duration
	// MaxRegistering caps the registration certificate checks that run at
	// once (QITS_PUBLIC_MAX_REGISTERING, default 64); more wait for a slot.
	MaxRegistering int
	// SlotWait is how long a registration whose certificate arrived waits
	// for a check slot (QITS_PUBLIC_SLOT_WAIT, default 5s).
	SlotWait time.Duration
	// CertTimeout is how long a registration may take to send its
	// certificate after its ClientHello (QITS_PUBLIC_CERT_TIMEOUT, default 3s).
	CertTimeout time.Duration
	// MaxPending caps the registrations waiting for their certificate; past
	// it the oldest is closed (QITS_PUBLIC_MAX_PENDING, default 512).
	MaxPending int
	// HandshakeTimeout bounds a public TLS handshake
	// (QITS_PUBLIC_HANDSHAKE_TIMEOUT, default 10s).
	HandshakeTimeout time.Duration
	// MaxHandshakes caps the TLS handshakes at once; past it the oldest is
	// closed (QITS_PUBLIC_MAX_HANDSHAKES, default 256). MaxConnections caps
	// the public connections after their handshake; past it the one idle the longest is
	// closed, or the new one when none is idle (QITS_PUBLIC_MAX_CONNECTIONS,
	// default 256).
	MaxHandshakes  int
	MaxConnections int
	// MaxConnectionsPerSource caps the public connections of one client
	// address (QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE, default 32).
	MaxConnectionsPerSource int
	// MaxHandshakesPerSource and MaxPendingPerSource cap the running TLS
	// handshakes and the registrations waiting for their certificate of one
	// source (an IPv4 address or IPv6 /64; twice per /56, four times per
	// /48); past them that source's own oldest is closed
	// (QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE, default 16;
	// QITS_PUBLIC_MAX_PENDING_PER_SOURCE, default 64).
	MaxHandshakesPerSource int
	MaxPendingPerSource    int
	// MaxRequests caps the public requests forwarded at once, and
	// MaxRequestsPerSession those on one claiming session; past a cap a
	// request answers 503 (QITS_PUBLIC_MAX_REQUESTS, default 64;
	// QITS_PUBLIC_MAX_REQUESTS_PER_SESSION, default 16).
	MaxRequests           int
	MaxRequestsPerSession int
	// MaxRequestsPerPrincipal caps the forwarded requests of one
	// application (QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL, default 32). It
	// must be below MaxRequests and at least MaxRequestsPerSession, so no
	// application can hold every place.
	MaxRequestsPerPrincipal int
	// MaxRequestsPerSource caps the forwarded requests of one client
	// address (QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE, default 8), with the
	// same caveat as MaxConnectionsPerSource.
	MaxRequestsPerSource int
	// MaxRequestDuration ends every forwarded request this long after it
	// started (QITS_PUBLIC_MAX_REQUEST_DURATION, default 5m, at most 1h).
	MaxRequestDuration time.Duration
	// MinTransferRate is the slowest, in bytes per second, a client may send
	// a body or read a response while the transfer waits for it
	// (QITS_PUBLIC_MIN_TRANSFER_RATE, default 1024, from 64 to 1048576).
	MinTransferRate int64
	// BodyTimeout is how long one read of a request body or one write of a
	// response may make no progress (QITS_PUBLIC_BODY_TIMEOUT, default 30s).
	BodyTimeout time.Duration
	// FirstClaimTimeout is how long a registered session may stay without a
	// granted claim (QITS_PUBLIC_FIRST_CLAIM_TIMEOUT, default 10s, at most
	// 1m).
	FirstClaimTimeout time.Duration
	// MaxSessions and MaxSessionsPerPrincipal cap the claiming sessions, of
	// all principals and of one (QITS_PUBLIC_MAX_SESSIONS, default 128, at
	// most 1024; QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL, default 16, at most
	// 64 and half of MaxSessions). Each task of a service holds one session,
	// and a start-first deploy runs the old and the new tasks at once, so
	// 16 holds a service of up to 8 replicas during a deploy.
	MaxSessions             int
	MaxSessionsPerPrincipal int
	// SummaryInterval is how often the traffic summary line is logged
	// (QITS_PUBLIC_SUMMARY_INTERVAL, default 5m).
	SummaryInterval time.Duration
	// TaskID names this task in `claimed` (QITS_PUBLIC_TASK_ID, default the
	// host name, which swarm sets to the container id).
	TaskID string
}

// The defaults of the certificate files, as `tls: wildcard` names them.
const (
	DefaultCertFile = "/run/secrets/qits-tls.crt"
	DefaultKeyFile  = "/run/secrets/qits-tls.key"
)

// DefaultMaxClientValidity is a workload certificate's window (P1D, with
// notBefore set back 5 min: qits-certificates' workload.validity and
// AnchorCrypto.BACKDATE) plus a 5 min margin.
const DefaultMaxClientValidity = 24*time.Hour + 10*time.Minute

// Load reads the configuration from the environment.
func Load() (Config, error) {
	c := Config{
		Addr:       get("QITS_HTTP_ADDR", ":8080"),
		PublicAddr: get("QITS_PUBLIC_ADDR", ":8443"),
		CertFile:   get("QITS_TLS_CERT_FILE", DefaultCertFile),
		KeyFile:    get("QITS_TLS_KEY_FILE", DefaultKeyFile),
	}
	var err error
	if c.CertInterval, err = duration("QITS_TLS_RELOAD_INTERVAL", time.Minute); err != nil {
		return c, err
	}
	if c.DrainTimeout, err = duration("QITS_PUBLIC_DRAIN_TIMEOUT", 10*time.Second); err != nil {
		return c, err
	}
	c.PublicHost = get("QITS_PUBLIC_HOST", "")
	if domain := strings.TrimSpace(os.Getenv("QITS_DOMAIN")); c.PublicHost == "" && domain != "" {
		c.PublicHost = "public.qits." + domain
	}
	if c.PublicHost == "" {
		return c, errors.New("QITS_DOMAIN is empty: set it, or QITS_PUBLIC_HOST")
	}
	// A bare DNS name, lower case: the proxy compares a Location's host to
	// it as a browser would, so it must be in that form already.
	c.PublicHost = strings.ToLower(c.PublicHost)
	if !dnsName.MatchString(c.PublicHost) || len(c.PublicHost) > 253 {
		return c, fmt.Errorf("QITS_PUBLIC_HOST %q is no bare DNS name (no scheme, user, port or trailing dot)", c.PublicHost)
	}
	if c.Claims, err = claims.Parse(os.Getenv("QITS_PUBLIC_CLAIM_TABLE")); err != nil {
		return c, err
	}
	if c.Anchors, err = Anchors(os.Getenv("QITS_TRUST_ANCHORS")); err != nil {
		return c, err
	}
	if c.HoldWindow, err = duration("QITS_PUBLIC_HOLD_WINDOW", 30*time.Second); err != nil {
		return c, err
	}
	if c.HoldMax, err = duration("QITS_PUBLIC_HOLD_MAX", 10*time.Second); err != nil {
		return c, err
	}
	// At most the default: a workload certificate never lives longer, so a
	// larger value would only let a longer-lived certificate register.
	if c.MaxClientValidity, err = durationAtMost("QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", DefaultMaxClientValidity, DefaultMaxClientValidity); err != nil {
		return c, err
	}
	if c.FailureRefill, err = duration("QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL", 3*time.Second); err != nil {
		return c, err
	}
	if c.SummaryInterval, err = duration("QITS_PUBLIC_SUMMARY_INTERVAL", 5*time.Minute); err != nil {
		return c, err
	}
	if c.HandshakeTimeout, err = durationAtMost("QITS_PUBLIC_HANDSHAKE_TIMEOUT", 10*time.Second, time.Minute); err != nil {
		return c, err
	}
	if c.FailureBurst, err = positive("QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", 20); err != nil {
		return c, err
	}
	if c.MaxRegistering, err = positiveAtMost("QITS_PUBLIC_MAX_REGISTERING", 64, 256); err != nil {
		return c, err
	}
	if c.SlotWait, err = durationAtMost("QITS_PUBLIC_SLOT_WAIT", 5*time.Second, 30*time.Second); err != nil {
		return c, err
	}
	if c.CertTimeout, err = durationAtMost("QITS_PUBLIC_CERT_TIMEOUT", 3*time.Second, 30*time.Second); err != nil {
		return c, err
	}
	if c.MaxPending, err = positiveAtMost("QITS_PUBLIC_MAX_PENDING", 512, 4096); err != nil {
		return c, err
	}
	if c.FirstClaimTimeout, err = durationAtMost("QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", 10*time.Second, time.Minute); err != nil {
		return c, err
	}
	if c.MaxSessions, err = positiveAtMost("QITS_PUBLIC_MAX_SESSIONS", 128, 1024); err != nil {
		return c, err
	}
	if c.MaxSessionsPerPrincipal, err = positiveAtMost("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", 16, 64); err != nil {
		return c, err
	}
	if c.MaxSessionsPerPrincipal > c.MaxSessions/2 {
		return c, fmt.Errorf("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL: %d is above half of QITS_PUBLIC_MAX_SESSIONS (%d): two applications could hold every session",
			c.MaxSessionsPerPrincipal, c.MaxSessions)
	}
	if c.MaxHandshakes, err = positiveAtMost("QITS_PUBLIC_MAX_HANDSHAKES", 256, 4096); err != nil {
		return c, err
	}
	if c.MaxConnections, err = positiveAtMost("QITS_PUBLIC_MAX_CONNECTIONS", 256, 4096); err != nil {
		return c, err
	}
	// A /48 holds four times the per-source cap: so it holds at most a
	// quarter of all handshakes and half of all waiting registrations.
	if c.MaxHandshakesPerSource, err = positiveAtMost("QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE", 16, max(c.MaxHandshakes/16, 1)); err != nil {
		return c, err
	}
	if c.MaxPendingPerSource, err = positiveAtMost("QITS_PUBLIC_MAX_PENDING_PER_SOURCE", 64, max(c.MaxPending/8, 1)); err != nil {
		return c, err
	}
	if c.MaxRequests, err = positiveAtMost("QITS_PUBLIC_MAX_REQUESTS", 64, 1024); err != nil {
		return c, err
	}
	// At most ClientMaxRequestsPerSession: a session holds up to twice its
	// requests in yamux streams (the ones a service left open), each with a
	// 256 KiB window, and the Go client library holds at most 8 MiB of
	// unread data per session, 32 full windows. More would let honest load
	// trip the client's bound and end its session.
	if c.MaxRequestsPerSession, err = positiveAtMost("QITS_PUBLIC_MAX_REQUESTS_PER_SESSION", 16, ClientMaxRequestsPerSession); err != nil {
		return c, err
	}
	if c.MaxRequestsPerPrincipal, err = positiveAtMost("QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL", 32, 1024); err != nil {
		return c, err
	}
	if c.MaxRequestsPerPrincipal >= c.MaxRequests {
		return c, fmt.Errorf("QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL: %d is not below QITS_PUBLIC_MAX_REQUESTS (%d): one application could hold every place",
			c.MaxRequestsPerPrincipal, c.MaxRequests)
	}
	if c.MaxRequestsPerSession > c.MaxRequestsPerPrincipal {
		return c, fmt.Errorf("QITS_PUBLIC_MAX_REQUESTS_PER_SESSION: %d is above QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL (%d)",
			c.MaxRequestsPerSession, c.MaxRequestsPerPrincipal)
	}
	if c.MaxConnectionsPerSource, err = positiveAtMost("QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE", 32, 4096); err != nil {
		return c, err
	}
	// The per-address caps and rates need each client's own address, so
	// qits-public publishes in host mode only; the setting that once turned
	// them off for swarm's ingress mode is gone, and a deployment that
	// still sets it stops here rather than run with caps it did not mean.
	if _, set := os.LookupEnv("QITS_PUBLIC_CLIENT_ADDRESSES"); set {
		return c, errors.New("QITS_PUBLIC_CLIENT_ADDRESSES is removed: qits-public needs every client's own address " +
			"and publishes in host mode only (publish_mode: host); unset it")
	}
	if c.MaxRequestsPerSource, err = positiveAtMost("QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE", 8, 1024); err != nil {
		return c, err
	}
	if c.MaxRequestDuration, err = durationAtMost("QITS_PUBLIC_MAX_REQUEST_DURATION", 5*time.Minute, time.Hour); err != nil {
		return c, err
	}
	rate, err := positiveAtMost("QITS_PUBLIC_MIN_TRANSFER_RATE", 1024, 1<<20)
	if err != nil {
		return c, err
	}
	if rate < 64 {
		return c, fmt.Errorf("QITS_PUBLIC_MIN_TRANSFER_RATE: %d is less than the least allowed, 64", rate)
	}
	c.MinTransferRate = int64(rate)
	if c.BodyTimeout, err = durationAtMost("QITS_PUBLIC_BODY_TIMEOUT", 30*time.Second, 5*time.Minute); err != nil {
		return c, err
	}
	c.TaskID = get("QITS_PUBLIC_TASK_ID", "")
	if c.TaskID == "" {
		c.TaskID, _ = os.Hostname()
	}
	return c, nil
}

// Anchors reads a PEM bundle of CA certificates into a pool that holds them
// alone, never the system roots. An empty bundle, or one with a certificate
// that is no CA, is an error.
func Anchors(bundle string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := []byte(bundle)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("QITS_TRUST_ANCHORS: a certificate does not parse: %w", err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("QITS_TRUST_ANCHORS: %q is no CA", cert.Subject.CommonName)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("QITS_TRUST_ANCHORS holds no certificate; the deployer injects the platform's anchors")
	}
	return pool, nil
}

func positive(name string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return def, fmt.Errorf("%s: %q is not a positive number", name, v)
	}
	return n, nil
}

func get(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func duration(name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	// Quarkus spells durations 15S or PT15S.
	d, err := time.ParseDuration(strings.TrimPrefix(strings.ToLower(v), "pt"))
	if err != nil || d <= 0 {
		return def, fmt.Errorf("%s: %q is not a positive duration such as 90s or 6h", name, v)
	}
	return d, nil
}

// durationAtMost is duration with an upper bound: a larger value stops the
// start, so no setting can lift a limit.
func durationAtMost(name string, def, max time.Duration) (time.Duration, error) {
	d, err := duration(name, def)
	if err != nil {
		return d, err
	}
	if d > max {
		return def, fmt.Errorf("%s: %s is more than the most allowed, %s", name, d, max)
	}
	return d, nil
}

// positiveAtMost is positive with an upper bound: a larger value stops the
// start.
func positiveAtMost(name string, def, max int) (int, error) {
	n, err := positive(name, def)
	if err != nil {
		return n, err
	}
	if n > max {
		return def, fmt.Errorf("%s: %d is more than the most allowed, %d", name, n, max)
	}
	return n, nil
}

// The worst case one unit of each limit can hold, in bytes. Measured with
// the story harness (client and server in one process, so each figure
// holds both sides and is high), then rounded up, plus the buffers a unit
// can fill beyond its idle size:
//   - a handshake: an accepted connection mid-handshake, 80 KiB. A client
//     sends at most 16 KiB of ClientHello and 16 KiB more (server.Front);
//   - a registration waiting for its certificate: the same, 80 KiB. 512
//     hostile registrations sending 250 KiB certificate messages measured
//     39 KiB each on the server alone (235 MiB before the 16 KiB bound);
//   - a certificate check: a handshake and a chain check, 100 KiB;
//   - a public connection: 80 KiB idle plus 64 KiB of unread HTTP/2
//     request body (server.Public), 150 KiB;
//   - a claiming session: 100 KiB idle, a 64 KiB control line and the
//     control stream's yamux receive window, 256 KiB, which a service can
//     fill while a reply to it waits; pings are bounded by the frame guard
//     (8 at once), 430 KiB;
//   - a forwarded request: the yamux receive window, 256 KiB (yamux's
//     smallest), the stream's 32 KiB of HTTP/2 body, two 32 KiB copy
//     buffers, 64 KiB of response headers and its goroutines, 470 KiB;
//   - a stream a service left open after its request (register caps them
//     at twice the requests, so as many again as MaxRequests): its receive
//     window, 256 KiB;
//   - a request held after a start, waiting for a session (as many as
//     MaxRequests): its headers (16 KiB at most) on both sides of the
//     HTTP/2 framer and its goroutine; 27 KiB each measured with the
//     client side included, 64 KiB;
//   - the process itself: runtime, code, claim table, certificates, 24 MiB.
//
// ClientMaxRequestsPerSession is the most forwarded requests per session
// the client libraries take: 32 streams of 256 KiB fill their 8 MiB bound.
const ClientMaxRequestsPerSession = 16

const (
	costHandshake    = 80 << 10
	costPending      = 80 << 10
	costCheck        = 100 << 10
	costConnection   = 150 << 10
	costSession      = 430 << 10
	costRequest      = 470 << 10
	costLeftOpen     = 256 << 10
	costHeld         = 64 << 10
	costBase         = 24 << 20
	costRates        = 6 << 20 // the per-address request rates: 30 000 buckets of about 200 bytes (proxy)
	MemoryLimitShare = 85      // percent of the container's memory for the Go heap's soft limit
)

// Budget is the worst case the limits allow, in bytes. With the defaults:
//
//	256 handshakes  × 80 KiB    20 MiB
//	512 pending     × 80 KiB    40 MiB
//	256 certified   × 80 KiB    20 MiB  (MaxPending/2: certificate sent,
//	                                     handshake not ended)
//	 64 checks      × 100 KiB    6.3 MiB
//	256 connections × 150 KiB   37.5 MiB
//	128 sessions    × 430 KiB   53.8 MiB
//	 64 requests    × 470 KiB   29.4 MiB
//	 64 left open   × 256 KiB   16 MiB
//	 64 held        ×  64 KiB    4 MiB
//	base                        24 MiB
//	request rates                6 MiB
//	total                      ~257 MiB
//
// The soft limit is 85 % of the container's memory: 272 MiB of the 320 MiB
// the deployment declares, so the worst case leaves 15 MiB for the
// collector inside the limit and 48 MiB outside it.
// dnsName is a bare DNS name in lower case: labels of letters, digits and
// inner "-", at least two of them.
var dnsName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (c Config) Budget() int64 {
	return int64(c.MaxHandshakes)*costHandshake + int64(c.MaxPending)*costPending + int64(max(c.MaxPending/2, 1))*costPending +
		int64(c.MaxRegistering)*costCheck + int64(c.MaxConnections)*costConnection +
		int64(c.MaxSessions)*costSession + int64(c.MaxRequests)*(costRequest+costLeftOpen+costHeld) + costBase + costRates
}

// Fits refuses limits whose worst case does not fit the soft memory limit
// derived from the container's memory (memoryMax bytes).
func (c Config) Fits(memoryMax int64) error {
	soft := memoryMax / 100 * MemoryLimitShare
	if b := c.Budget(); b > soft {
		return fmt.Errorf("the limits allow %d MiB in the worst case, more than %d %% of the container's %d MiB; lower a QITS_PUBLIC_MAX_* setting or raise the memory",
			b>>20, MemoryLimitShare, memoryMax>>20)
	}
	return nil
}
