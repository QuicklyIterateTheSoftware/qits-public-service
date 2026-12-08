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
	// (QITS_PUBLIC_DRAIN_TIMEOUT, default 110s: inside the 2m
	// stop_grace_period).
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
	// it the oldest is closed (QITS_PUBLIC_MAX_PENDING, default 4096).
	MaxPending int
	// HandshakeTimeout bounds a public TLS handshake
	// (QITS_PUBLIC_HANDSHAKE_TIMEOUT, default 10s).
	HandshakeTimeout time.Duration
	// FirstClaimTimeout is how long a registered session may stay without a
	// granted claim (QITS_PUBLIC_FIRST_CLAIM_TIMEOUT, default 10s, at most
	// 1m).
	FirstClaimTimeout time.Duration
	// MaxSessions and MaxSessionsPerPrincipal cap the claiming sessions, of
	// all principals and of one (QITS_PUBLIC_MAX_SESSIONS, default 128, at
	// most 1024; QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL, default 8, at most
	// 64).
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
	if c.DrainTimeout, err = duration("QITS_PUBLIC_DRAIN_TIMEOUT", 110*time.Second); err != nil {
		return c, err
	}
	c.PublicHost = get("QITS_PUBLIC_HOST", "")
	if domain := strings.TrimSpace(os.Getenv("QITS_DOMAIN")); c.PublicHost == "" && domain != "" {
		c.PublicHost = "public.qits." + domain
	}
	if c.PublicHost == "" {
		return c, errors.New("QITS_DOMAIN is empty: set it, or QITS_PUBLIC_HOST")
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
	if c.HandshakeTimeout, err = duration("QITS_PUBLIC_HANDSHAKE_TIMEOUT", 10*time.Second); err != nil {
		return c, err
	}
	if c.FailureBurst, err = positive("QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", 20); err != nil {
		return c, err
	}
	if c.MaxRegistering, err = positive("QITS_PUBLIC_MAX_REGISTERING", 64); err != nil {
		return c, err
	}
	if c.SlotWait, err = duration("QITS_PUBLIC_SLOT_WAIT", 5*time.Second); err != nil {
		return c, err
	}
	if c.CertTimeout, err = duration("QITS_PUBLIC_CERT_TIMEOUT", 3*time.Second); err != nil {
		return c, err
	}
	if c.MaxPending, err = positive("QITS_PUBLIC_MAX_PENDING", 4096); err != nil {
		return c, err
	}
	if c.FirstClaimTimeout, err = durationAtMost("QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", 10*time.Second, time.Minute); err != nil {
		return c, err
	}
	if c.MaxSessions, err = positiveAtMost("QITS_PUBLIC_MAX_SESSIONS", 128, 1024); err != nil {
		return c, err
	}
	if c.MaxSessionsPerPrincipal, err = positiveAtMost("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", 8, 64); err != nil {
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
