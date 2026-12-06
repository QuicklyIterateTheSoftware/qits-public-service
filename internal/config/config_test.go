package config

import (
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	for _, name := range []string{"QITS_HTTP_ADDR", "QITS_PUBLIC_ADDR", "QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_TLS_RELOAD_INTERVAL", "QITS_PUBLIC_DRAIN_TIMEOUT",
		"QITS_PUBLIC_REGISTER_ADDR", "QITS_PUBLIC_REGISTER_NETWORKS", "QITS_PUBLIC_HOST", "QITS_PUBLIC_CLAIMS_URL",
		"QITS_PUBLIC_CLAIMS_INTERVAL", "QITS_PUBLIC_HOLD_WINDOW", "QITS_PUBLIC_HOLD_MAX", "QITS_PUBLIC_TASK_ID"} {
		t.Setenv(name, "")
	}
	t.Setenv("QITS_DOMAIN", "example.test")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.PublicAddr != ":8443" || c.CertFile != DefaultCertFile || c.KeyFile != DefaultKeyFile ||
		c.CertInterval != time.Minute || c.DrainTimeout != 110*time.Second {
		t.Fatalf("defaults: %+v", c)
	}
	if c.RegisterAddr != ":9443" || len(c.RegisterNetworks) != 1 || c.RegisterNetworks[0].String() != "10.231.0.0/20" ||
		c.PublicHost != "public.qits.example.test" ||
		c.ClaimsURL != "https://deployments.qits.example.test/deployments/api/public-claims" ||
		c.ClaimsInterval != 15*time.Second || c.HoldWindow != 30*time.Second || c.HoldMax != 10*time.Second || c.TaskID == "" {
		t.Fatalf("registration defaults: %+v", c)
	}
}

func TestNoDomainNoStart(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "")
	t.Setenv("QITS_PUBLIC_HOST", "")
	t.Setenv("QITS_PUBLIC_CLAIMS_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("started with no domain")
	}
}

func TestABadNetworkIsRefused(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_PUBLIC_REGISTER_NETWORKS", "10.231.0.0/20, nonsense")
	if _, err := Load(); err == nil {
		t.Fatal("a bad CIDR was accepted")
	}
}

func TestADurationMustBePositive(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_TLS_RELOAD_INTERVAL", "-1s")
	if _, err := Load(); err == nil {
		t.Fatal("a negative interval was accepted")
	}
}
