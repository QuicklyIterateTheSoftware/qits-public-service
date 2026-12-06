// Package config reads the service's settings from the environment.
package config

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Config is every setting the service reads. Load fills it from the
// environment; tests build it directly.
type Config struct {
	// Addr is the plain HTTP listener for health (QITS_HTTP_ADDR, default
	// :8080). It is not published.
	Addr string
	// PublicAddr is the public TLS listener (QITS_PUBLIC_ADDR, default :8443).
	// It is the only published port.
	PublicAddr string
	// CertFile and KeyFile are the public certificate chain and its key, PEM
	// (QITS_TLS_CERT_FILE and QITS_TLS_KEY_FILE, default the read-only shared
	// volume qits-edge-letsencrypt at /run/qits/tls:
	// current/lets-encrypt.{crt,key}).
	CertFile string
	KeyFile  string
	// CertInterval is how often the two files are checked for a change
	// (QITS_TLS_RELOAD_INTERVAL, default 1m).
	CertInterval time.Duration
	// DrainTimeout is how long a SIGTERM lets running public requests finish
	// (QITS_PUBLIC_DRAIN_TIMEOUT, default 110s: inside the 2m
	// stop_grace_period).
	DrainTimeout time.Duration

	// RegisterAddr is the registration listener, mTLS and yamux
	// (QITS_PUBLIC_REGISTER_ADDR, default :9443). It is not published.
	RegisterAddr string
	// RegisterNetworks are the local addresses a registration connection may
	// arrive on (QITS_PUBLIC_REGISTER_NETWORKS, comma-separated CIDRs,
	// default qits-private's subnet 10.231.0.0/20).
	RegisterNetworks []*net.IPNet
	// PublicHost is the public name, sent as X-Forwarded-Host
	// (QITS_PUBLIC_HOST, default public.qits.<QITS_DOMAIN>).
	PublicHost string
	// ClaimsURL is the claim table (QITS_PUBLIC_CLAIMS_URL, default
	// https://deployments.qits.<QITS_DOMAIN>/deployments/api/public-claims).
	ClaimsURL string
	// ClaimsInterval is how often the claim table is fetched
	// (QITS_PUBLIC_CLAIMS_INTERVAL, default 15s).
	ClaimsInterval time.Duration
	// HoldWindow and HoldMax: for HoldWindow after start (default 30s), a
	// request for a granted prefix with no session yet waits up to HoldMax
	// (default 10s) for one (QITS_PUBLIC_HOLD_WINDOW, QITS_PUBLIC_HOLD_MAX).
	HoldWindow time.Duration
	HoldMax    time.Duration
	// TaskID names this task in `claimed` (QITS_PUBLIC_TASK_ID, default the
	// host name, which swarm sets to the container id).
	TaskID string
}

// The defaults of the certificate files: the volume qits-edge-letsencrypt,
// mounted read-only at /run/qits/tls, as `tls: wildcard` mounts it.
const (
	DefaultCertFile = "/run/qits/tls/current/lets-encrypt.crt"
	DefaultKeyFile  = "/run/qits/tls/current/lets-encrypt.key"
)

// Load reads the configuration from the environment.
func Load() (Config, error) {
	c := Config{
		Addr:         get("QITS_HTTP_ADDR", ":8080"),
		PublicAddr:   get("QITS_PUBLIC_ADDR", ":8443"),
		RegisterAddr: get("QITS_PUBLIC_REGISTER_ADDR", ":9443"),
		CertFile:     get("QITS_TLS_CERT_FILE", DefaultCertFile),
		KeyFile:      get("QITS_TLS_KEY_FILE", DefaultKeyFile),
	}
	var err error
	if c.CertInterval, err = duration("QITS_TLS_RELOAD_INTERVAL", time.Minute); err != nil {
		return c, err
	}
	if c.DrainTimeout, err = duration("QITS_PUBLIC_DRAIN_TIMEOUT", 110*time.Second); err != nil {
		return c, err
	}
	if c.RegisterNetworks, err = networks("QITS_PUBLIC_REGISTER_NETWORKS", "10.231.0.0/20"); err != nil {
		return c, err
	}
	domain := strings.TrimSpace(os.Getenv("QITS_DOMAIN"))
	c.PublicHost = get("QITS_PUBLIC_HOST", "")
	c.ClaimsURL = get("QITS_PUBLIC_CLAIMS_URL", "")
	if domain != "" {
		if c.PublicHost == "" {
			c.PublicHost = "public.qits." + domain
		}
		if c.ClaimsURL == "" {
			c.ClaimsURL = "https://deployments.qits." + domain + "/deployments/api/public-claims"
		}
	}
	if c.PublicHost == "" || c.ClaimsURL == "" {
		return c, fmt.Errorf("QITS_DOMAIN is empty: set it, or QITS_PUBLIC_HOST and QITS_PUBLIC_CLAIMS_URL")
	}
	if c.ClaimsInterval, err = duration("QITS_PUBLIC_CLAIMS_INTERVAL", 15*time.Second); err != nil {
		return c, err
	}
	if c.HoldWindow, err = duration("QITS_PUBLIC_HOLD_WINDOW", 30*time.Second); err != nil {
		return c, err
	}
	if c.HoldMax, err = duration("QITS_PUBLIC_HOLD_MAX", 10*time.Second); err != nil {
		return c, err
	}
	c.TaskID = get("QITS_PUBLIC_TASK_ID", "")
	if c.TaskID == "" {
		c.TaskID, _ = os.Hostname()
	}
	return c, nil
}

func networks(name, def string) ([]*net.IPNet, error) {
	v := get(name, def)
	var out []*net.IPNet
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a CIDR such as 10.231.0.0/20", name, part)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s names no network", name)
	}
	return out, nil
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
