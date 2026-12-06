// Package config reads the service's settings from the environment.
package config

import (
	"fmt"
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
	return c, nil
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
