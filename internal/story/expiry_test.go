package story_test

import (
	"bytes"
	"crypto/x509"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/testclient"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

func onboardingCert(e *env, t *testing.T, notBefore time.Time, validity time.Duration) testclient.Options {
	cert := e.anchors.Issue(t, testpki.Spec{
		DNS:       []string{"dev-qits-onboarding-service"},
		URIs:      []string{"urn:qits:principal:application:qits-onboarding-service"},
		EKU:       []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Validity:  validity,
		NotBefore: notBefore,
	})
	return testclient.Options{Addr: e.addr, Cert: cert, Roots: e.publicCA.Pool(), ServerName: publicHost}
}

// Eighth review, finding 2: a session outlived the workload certificate
// that opened it, so a stolen key served on until the host restarted. The
// session ends at the certificate's NotAfter.
func TestASessionEndsWithItsCertificate(t *testing.T) {
	logs := &lockedBuffer{}
	e := start(t, options{log: slog.New(slog.NewTextHandler(logs, nil))})
	// NotBefore 5 min back, NotAfter 3 s from now (the review's): inside the
	// last 1/12 of its life, so its claim is refused, readably, and the
	// session ends.
	late, err := testclient.Dial(t, onboardingCert(e, t, time.Time{}, 5*time.Minute+3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if m, err := late.Claim("/onboarding/api/redeem"); err != nil || m.Op != "refused" || m.Reason != "certificate-expired" || m.Prefix != "/onboarding/api/redeem" {
		t.Errorf("a claim 3 s before NotAfter: %+v %v, want refused certificate-expired", m, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !late.Session.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !late.Session.IsClosed() {
		t.Error("the session of the refused claim stays open")
	}
	if l := logs.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "refused a claim: the certificate is within its last 1/12") ||
		!strings.Contains(l, "reason=certificate-expired") || !strings.Contains(l, "notAfter=") {
		t.Errorf("log: %s", l)
	}
	// NotAfter 3 s from now, 1/12 of its life before: the claim holds,
	// and the session ends at NotAfter.
	c, err := testclient.Dial(t, onboardingCert(e, t, time.Now(), 3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	c.Serve(echo("holder of an expired certificate"))
	mustClaim(t, c, "/onboarding/api/redeem")
	if res, _ := e.get(t, "/onboarding/api/redeem/x", http.Header{}); res.StatusCode != http.StatusOK {
		t.Fatalf("before NotAfter: %d", res.StatusCode)
	}
	time.Sleep(4 * time.Second)
	if res, body := e.get(t, "/onboarding/api/redeem/x", http.Header{}); res.StatusCode == http.StatusOK {
		t.Errorf("after NotAfter: %d %.60s", res.StatusCode, body)
	}
	if !c.Session.IsClosed() {
		t.Error("the session outlived its certificate")
	}
}

// Before NotAfter the host says goaway (at 5/6 of the certificate's life),
// the client dials again with its renewed certificate, the old session
// gets no new request from drainLead before NotAfter, and a request
// running on it finishes.
func TestASessionHandsOverBeforeItsCertificateEnds(t *testing.T) {
	e := start(t, options{})
	// Life 12 s: goaway at 10 s, no new request at 11 s, the end at 12 s.
	old, err := testclient.Dial(t, onboardingCert(e, t, time.Now(), 12*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	old.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/slow") {
			time.Sleep(1500 * time.Millisecond)
		}
		w.Write([]byte("old"))
	}))
	mustClaim(t, old, "/onboarding/api/redeem")
	deadline := time.Now().Add(11 * time.Second)
	for len(old.Revoked()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := old.Revoked(); len(got) != 1 || got[0].Op != "goaway" {
		t.Fatalf("before the certificate's end: %+v, want one goaway", got)
	}
	// A request that runs past the drain point, on the old session.
	slow := make(chan string, 1)
	go func() {
		res, body := e.get(t, "/onboarding/api/redeem/slow", http.Header{})
		slow <- res.Status + " " + body
	}()
	time.Sleep(100 * time.Millisecond)
	renewed, err := testclient.Dial(t, onboardingCert(e, t, time.Time{}, 0))
	if err != nil {
		t.Fatal(err)
	}
	renewed.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("renewed")) }))
	mustClaim(t, renewed, "/onboarding/api/redeem")
	for time.Now().Before(deadline.Add(200 * time.Millisecond)) {
		time.Sleep(50 * time.Millisecond)
	}
	// Past the drain point: every new request reaches the renewed session.
	for i := range 10 {
		if res, body := e.get(t, "/onboarding/api/redeem/x", http.Header{}); res.StatusCode != http.StatusOK || body != "renewed" {
			t.Errorf("request %d after the drain point: %d %q", i, res.StatusCode, body)
		}
	}
	if got := <-slow; got != "200 OK old" {
		t.Errorf("the request running on the old session: %q", got)
	}
	time.Sleep(time.Second)
	if !old.Session.IsClosed() {
		t.Error("the old session outlived its certificate")
	}
	if res, body := e.get(t, "/onboarding/api/redeem/x", http.Header{}); res.StatusCode != http.StatusOK || body != "renewed" {
		t.Errorf("after the old certificate's end: %d %q", res.StatusCode, body)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
