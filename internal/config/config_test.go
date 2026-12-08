package config

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

const table = `{"version":3,"claims":[{"principal":"application:qits-onboarding-service","prefix":"/onboarding/api/redeem"}]}`

func setAll(t *testing.T, anchors string) {
	for _, name := range []string{"QITS_HTTP_ADDR", "QITS_PUBLIC_ADDR", "QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_TLS_RELOAD_INTERVAL", "QITS_PUBLIC_DRAIN_TIMEOUT",
		"QITS_PUBLIC_HOST", "QITS_PUBLIC_HOLD_WINDOW", "QITS_PUBLIC_HOLD_MAX", "QITS_PUBLIC_TASK_ID",
		"QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", "QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL", "QITS_PUBLIC_SUMMARY_INTERVAL",
		"QITS_PUBLIC_MAX_REGISTERING", "QITS_PUBLIC_HANDSHAKE_TIMEOUT", "QITS_PUBLIC_SLOT_WAIT", "QITS_PUBLIC_CERT_TIMEOUT", "QITS_PUBLIC_MAX_PENDING",
		"QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", "QITS_PUBLIC_MAX_SESSIONS", "QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL"} {
		t.Setenv(name, "")
	}
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_PUBLIC_CLAIM_TABLE", table)
	t.Setenv("QITS_TRUST_ANCHORS", anchors)
}

func TestDefaults(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.PublicAddr != ":8443" || c.CertFile != DefaultCertFile || c.KeyFile != DefaultKeyFile ||
		c.CertInterval != time.Minute || c.DrainTimeout != 110*time.Second || c.PublicHost != "public.qits.example.test" ||
		c.HoldWindow != 30*time.Second || c.HoldMax != 10*time.Second || c.TaskID == "" ||
		c.MaxClientValidity != 24*time.Hour+10*time.Minute || c.FailureBurst != 20 || c.FailureRefill != 3*time.Second ||
		c.SummaryInterval != 5*time.Minute || c.MaxRegistering != 64 || c.HandshakeTimeout != 10*time.Second ||
		c.SlotWait != 5*time.Second || c.CertTimeout != 3*time.Second || c.MaxPending != 4096 ||
		c.FirstClaimTimeout != 10*time.Second || c.MaxSessions != 128 || c.MaxSessionsPerPrincipal != 8 {
		t.Fatalf("defaults: %+v", c)
	}
	if c.Claims.Holder("/onboarding/api/redeem") != "application:qits-onboarding-service" || c.Anchors == nil {
		t.Fatalf("the handed-over table and anchors: %+v", c)
	}
}

// Missing configuration stops the start: no domain, no claim table, no
// anchors, an anchor that is no CA. qits-public needs no idp client: none of
// QITS_RESOURCE_IDP_* is read.
func TestMissingConfigurationStopsTheStart(t *testing.T) {
	ca := testpki.NewCA(t, "anchors")
	leaf := ca.Application(t, "dev", "x")
	leafPEM := "-----BEGIN CERTIFICATE-----\n" + b64(leaf.Certificate[0]) + "-----END CERTIFICATE-----\n"
	for name, set := range map[string]func(){
		"no domain":          func() { t.Setenv("QITS_DOMAIN", "") },
		"no claim table":     func() { t.Setenv("QITS_PUBLIC_CLAIM_TABLE", "") },
		"broken claim table": func() { t.Setenv("QITS_PUBLIC_CLAIM_TABLE", "{") },
		"no anchors":         func() { t.Setenv("QITS_TRUST_ANCHORS", "") },
		"a leaf as anchor":   func() { t.Setenv("QITS_TRUST_ANCHORS", leafPEM) },
		"a zero burst":       func() { t.Setenv("QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", "0") },
		"a client certificate window over a workload certificate's": func() {
			t.Setenv("QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "24h11m")
		},
		"a seven-day client certificate window": func() { t.Setenv("QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "168h") },
		"a first claim wait over a minute":      func() { t.Setenv("QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", "61s") },
		"no session cap":                        func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS", "0") },
		"a huge session cap":                    func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS", "1000000") },
		"a negative cap per principal":          func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", "-1") },
		"a huge cap per principal":              func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", "65") },
	} {
		setAll(t, string(ca.PEM))
		set()
		if _, err := Load(); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

func TestADurationMustBePositive(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	t.Setenv("QITS_TLS_RELOAD_INTERVAL", "-1s")
	if _, err := Load(); err == nil {
		t.Fatal("a negative interval was accepted")
	}
}

// The registration settings of the old overlay listener are gone
// (qits-3523, criterion 5).
func TestNoInternalRegistrationSettingRemains(t *testing.T) {
	raw, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"QITS_PUBLIC_REGISTER_ADDR", "QITS_PUBLIC_REGISTER_NETWORKS", "QITS_PUBLIC_CLAIMS_URL", "10.231.", "9443", "tasks."} {
		if strings.Contains(string(raw), gone) {
			t.Errorf("config.go still reads %q", gone)
		}
	}
}

func b64(der []byte) string {
	s := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	b.WriteString(s + "\n")
	return b.String()
}
