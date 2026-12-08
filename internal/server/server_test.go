package server_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/stats"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

// Every path of the public listener answers 404 over TLS with the wildcard
// certificate from the files, and may not be framed.
func TestThePublicListenerAnswers404WithTheFileCertificate(t *testing.T) {
	ca := testpki.NewCA(t, "test")
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), ca.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	ln := front(t, certs, ca, nil)

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: ca.Pool(), ServerName: "public.qits.example.test"},
		ForceAttemptHTTP2: true,
	}}
	for _, path := range []string{"/", "/anything/at/all", "/q/health/ready"} {
		res, err := client.Get("https://" + ln.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d", path, res.StatusCode)
		}
		if got := res.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
			t.Errorf("%s: Content-Security-Policy %q", path, got)
		}
		if res.TLS.PeerCertificates[0].DNSNames[0] != "*.qits.example.test" {
			t.Errorf("%s served another certificate", path)
		}
	}
}

// Readiness waits for its checks; health answers under /q only: no edge
// routes to this service any more.
func TestThePlainListenerAnswersHealth(t *testing.T) {
	var probes health.Registry
	var ready atomic.Bool
	probes.AddReadiness("public certificate", func(context.Context) error {
		if !ready.Load() {
			return errors.New("no certificate")
		}
		return nil
	})
	srv := httptest.NewServer(server.Plain(&probes))
	defer srv.Close()
	get := func(path string) int {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := get("/q/health/ready"); got != http.StatusServiceUnavailable {
		t.Fatalf("ready without a certificate: %d", got)
	}
	ready.Store(true)
	for _, path := range []string{"/q/health/ready", "/q/health/live", "/q/health"} {
		if got := get(path); got != http.StatusOK {
			t.Errorf("%s answered %d", path, got)
		}
	}
	if got := get("/public/q/health/ready"); got != http.StatusNotFound {
		t.Errorf("/public/q answered %d", got)
	}
}

// front serves a Front on a loopback port with the 404 handler; register
// receives the registration connections.
func front(t *testing.T, certs certsource.CertSource, anchors *testpki.CA, register func(*tls.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if register == nil {
		register = func(c *tls.Conn) { _, _ = c.Write([]byte("registered\n")) }
	}
	f := &server.Front{Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1", Register: register,
		MaxClientValidity: 24*time.Hour + 10*time.Minute}
	srv := server.Public("", server.NotFound(), certs)
	go f.Serve(ln, srv)
	t.Cleanup(func() { f.Close(); srv.Close() })
	return ln
}

// One port, two kinds of client: the public is never asked for a client
// certificate; a client offering qits-public/1 must show one that chains to
// the anchors, and only then reaches the registration.
func TestThePublicPortTakesTheRegistrationByALPN(t *testing.T) {
	public := testpki.NewCA(t, "public")
	anchors := testpki.NewCA(t, "anchors")
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), public.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	ln := front(t, certs, anchors, nil)
	dial := func(protos []string, cert *tls.Certificate) (string, bool, error) {
		var asked atomic.Bool
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: protos,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				asked.Store(true)
				if cert == nil {
					return &tls.Certificate{}, nil
				}
				return cert, nil
			},
		})
		if err != nil {
			return "", asked.Load(), err
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		return c.ConnectionState().NegotiatedProtocol + " " + line, asked.Load(), err
	}

	// The public: h2, no certificate asked.
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"h2", "http/1.1"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			t.Error("a public client was asked for a certificate")
			return &tls.Certificate{}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Errorf("the public negotiated %q", p)
	}
	c.Close()

	app := anchors.Application(t, "dev", "qits-onboarding-service")
	if got, asked, err := dial([]string{"qits-public/1"}, &app); err != nil || !asked || got != "qits-public/1 registered\n" {
		t.Errorf("a workload certificate: %q asked %v %v", got, asked, err)
	}
	stranger := public.Application(t, "dev", "qits-onboarding-service")
	expired := anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:application:qits-onboarding-service"},
		EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Expired: true})
	serverOnly := anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:application:qits-onboarding-service"},
		EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	for name, cert := range map[string]*tls.Certificate{"none": nil, "another CA": &stranger, "expired": &expired, "no clientAuth": &serverOnly} {
		// TLS 1.3 reports a refused client certificate on the first read.
		if got, _, err := dial([]string{"qits-public/1"}, cert); err == nil {
			t.Errorf("%s: reached the registration: %q", name, got)
		}
	}
}

// registers dials the front as a claiming service and reports whether it
// reached the registration.
func registers(t *testing.T, addr string, public *testpki.CA, cert tls.Certificate) bool {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"qits-public/1"},
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "registered\n"
}

func loaded(t *testing.T, public *testpki.CA) certsource.CertSource {
	t.Helper()
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), public.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	return certs
}

// Only a certificate shaped like a workload certificate registers: valid for
// no longer than one lives (24 h 5 min, plus the margin), and signed by an
// anchor itself. A 7-day leaf under the same anchor, a hand-made 30-day one
// and one under an intermediate are refused.
func TestOnlyAWorkloadShapedCertificateRegisters(t *testing.T) {
	public, anchors := testpki.NewCA(t, "public"), testpki.NewCA(t, "anchors")
	ln := front(t, loaded(t, public), anchors, nil)
	app := "urn:qits:principal:application:qits-onboarding-service"
	spec := func(v time.Duration) testpki.Spec {
		return testpki.Spec{URIs: []string{app}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Validity: v}
	}
	if !registers(t, ln.Addr().String(), public, anchors.Issue(t, spec(0))) {
		t.Fatal("a workload certificate did not register")
	}
	if !registers(t, ln.Addr().String(), public, anchors.Issue(t, spec(24*time.Hour+10*time.Minute))) {
		t.Fatal("a certificate at the limit did not register")
	}
	for name, v := range map[string]time.Duration{"7-day leaf": 7*24*time.Hour + 5*time.Minute, "just over": 24*time.Hour + 11*time.Minute, "30 days": 30 * 24 * time.Hour} {
		if registers(t, ln.Addr().String(), public, anchors.Issue(t, spec(v))) {
			t.Errorf("%s registered", name)
		}
	}
	mid := anchors.Intermediate(t, "an intermediate")
	viaMid := mid.Issue(t, spec(0))
	viaMid.Certificate = append(viaMid.Certificate, mid.Cert.Raw)
	if registers(t, ln.Addr().String(), public, viaMid) {
		t.Error("a certificate under an intermediate registered")
	}
}

// registersFrom is registers from a chosen local address.
func registersFrom(t *testing.T, from, addr string, public *testpki.CA, cert tls.Certificate) bool {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"qits-public/1"},
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "registered\n"
}

type limitedEnv struct {
	addr   string
	public *testpki.CA
	good   tls.Certificate
	bad    tls.Certificate
	counts *stats.Stats
	logged *lockedLog
	front  *server.Front
}

type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) count(text string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), text)
}

func startLimited(t *testing.T, maxRegistering int) *limitedEnv {
	t.Helper()
	public, anchors := testpki.NewCA(t, "public"), testpki.NewCA(t, "anchors")
	certs := loaded(t, public)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &limitedEnv{addr: ln.Addr().String(), public: public, counts: &stats.Stats{}, logged: &lockedLog{},
		good: anchors.Application(t, "dev", "qits-onboarding-service"),
		bad:  public.Application(t, "dev", "qits-onboarding-service")}
	e.front = &server.Front{Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1",
		Register:          func(c *tls.Conn) { _, _ = c.Write([]byte("registered\n")) },
		MaxClientValidity: 24*time.Hour + 10*time.Minute,
		LogLimiter:        &server.Limiter{Burst: 3, Refill: time.Hour},
		MaxRegistering:    maxRegistering, HandshakeTimeout: 5 * time.Second,
		Stats: e.counts, Log: slog.New(slog.NewJSONHandler(e.logged, nil))}
	srv := server.Public("", server.NotFound(), certs)
	go e.front.Serve(ln, srv)
	t.Cleanup(func() { e.front.Close(); srv.Close() })
	return e
}

// A flood of bad registrations from one address stops no valid registration,
// neither from another address nor from the same one, which is what every
// client looks like behind swarm's ingress mesh. The log lines of the
// failures are limited per address; every failure is still counted.
func TestBadRegistrationsCannotLockOutValidOnes(t *testing.T) {
	e := startLimited(t, 0)
	for range 30 {
		if registersFrom(t, "127.0.0.1", e.addr, e.public, e.bad) {
			t.Fatal("a stranger registered")
		}
	}
	if !registersFrom(t, "127.0.0.2", e.addr, e.public, e.good) {
		t.Fatal("a valid registration from another address was stopped by the flood")
	}
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a valid registration from the flooding (mesh) address was stopped")
	}
	if n := e.logged.count(`"event":"refused"`); n != 3 {
		t.Errorf("%d failure lines, want the limiter's burst of 3", n)
	}
	// Another address has its own budget of log lines.
	if registersFrom(t, "127.0.0.2", e.addr, e.public, e.bad) {
		t.Fatal("a stranger registered")
	}
	if n := e.logged.count(`"remote":"127.0.0.2"`); n != 1 {
		t.Errorf("another address logged %d lines, want 1", n)
	}
	sum := e.counts.Take()
	if sum.HandshakesFailed != 31 || sum.HandshakeLogsSuppressed != 27 || sum.HandshakesBusy != 0 {
		t.Fatalf("counted %+v", sum)
	}
}

// With every registration slot held by a client that stalls before showing
// its certificate, a valid registration waits for the slot and then passes:
// the cap delays, it does not lock out. The stalled client's timeout is no
// failure counted against anyone.
func TestTheRegistrationCapDelaysButDoesNotRefuse(t *testing.T) {
	e := startLimited(t, 1)
	stalled := make(chan struct{})
	go func() {
		defer close(stalled)
		c, err := tls.Dial("tcp", e.addr, &tls.Config{
			RootCAs: e.public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"qits-public/1"},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				time.Sleep(time.Second) // holds the one slot
				return &e.good, nil
			},
		})
		if err == nil {
			c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	began := time.Now()
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a valid registration was refused while the slot was held")
	}
	if time.Since(began) < 500*time.Millisecond {
		t.Error("the registration did not wait for the slot")
	}
	<-stalled
	if sum := e.counts.Take(); sum.HandshakesBusy != 0 {
		t.Fatalf("counted %+v", sum)
	}
}

func TestTheLimiterRefillsAndForgets(t *testing.T) {
	l := &server.Limiter{Burst: 2, Refill: 50 * time.Millisecond, MaxAddresses: 2}
	if !l.Allow("a") || !l.Allow("a") || l.Allow("a") {
		t.Fatal("a burst of two allows two")
	}
	if !l.Allow("b") {
		t.Fatal("another address has its own bucket")
	}
	time.Sleep(60 * time.Millisecond)
	if !l.Allow("a") {
		t.Fatal("no refill")
	}
	for i := range 5 { // past MaxAddresses: the map is pruned, not grown
		l.Allow(string(rune('c' + i)))
	}
	var nilLimiter *server.Limiter
	if !nilLimiter.Allow("a") {
		t.Fatal("a nil limiter holds back")
	}
}
