package config

import (
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	for _, name := range []string{"QITS_HTTP_ADDR", "QITS_PUBLIC_ADDR", "QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_TLS_RELOAD_INTERVAL", "QITS_PUBLIC_DRAIN_TIMEOUT"} {
		t.Setenv(name, "")
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.PublicAddr != ":8443" || c.CertFile != DefaultCertFile || c.KeyFile != DefaultKeyFile ||
		c.CertInterval != time.Minute || c.DrainTimeout != 110*time.Second {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestADurationMustBePositive(t *testing.T) {
	t.Setenv("QITS_TLS_RELOAD_INTERVAL", "-1s")
	if _, err := Load(); err == nil {
		t.Fatal("a negative interval was accepted")
	}
}
