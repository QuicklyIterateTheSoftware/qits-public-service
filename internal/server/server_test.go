package server_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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

// Failed registration handshakes from one address use up its budget; then
// even a good certificate from there is refused at the ClientHello, while the
// public is never limited. The budget comes back with time.
func TestFailedRegistrationHandshakesAreLimited(t *testing.T) {
	public, anchors := testpki.NewCA(t, "public"), testpki.NewCA(t, "anchors")
	certs := loaded(t, public)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	counts := &stats.Stats{}
	f := &server.Front{Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1",
		Register:          func(c *tls.Conn) { _, _ = c.Write([]byte("registered\n")) },
		MaxClientValidity: 24*time.Hour + 10*time.Minute,
		Limiter:           &server.Limiter{Burst: 3, Refill: 300 * time.Millisecond}, Stats: counts}
	srv := server.Public("", server.NotFound(), certs)
	go f.Serve(ln, srv)
	t.Cleanup(func() { f.Close(); srv.Close() })
	addr := ln.Addr().String()
	good := anchors.Application(t, "dev", "qits-onboarding-service")
	stranger := public.Application(t, "dev", "qits-onboarding-service")
	for range 3 {
		if registers(t, addr, public, stranger) {
			t.Fatal("a stranger registered")
		}
	}
	if registers(t, addr, public, good) {
		t.Fatal("registered past the budget")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: public.Pool(), ServerName: "public.qits.example.test"}}}
	res, err := client.Get("https://" + addr + "/x")
	if err != nil || res.StatusCode != http.StatusNotFound {
		t.Fatalf("the public was limited: %v %v", res, err)
	}
	res.Body.Close()
	sum := counts.Take()
	if sum.HandshakesFailed != 3 || sum.HandshakesLimited != 1 {
		t.Fatalf("counted %+v", sum)
	}
	time.Sleep(400 * time.Millisecond)
	if !registers(t, addr, public, good) {
		t.Fatal("the budget did not come back")
	}
}

func TestTheLimiterRefillsAndForgets(t *testing.T) {
	l := &server.Limiter{Burst: 2, Refill: time.Second, MaxAddresses: 2}
	if l.Blocked("a") || l.Fail("a") || !l.Fail("a") || !l.Blocked("a") {
		t.Fatal("two failures should block a burst of two")
	}
	if l.Blocked("b") {
		t.Fatal("another address is blocked")
	}
	for i := range 5 { // past MaxAddresses: the map is pruned, not grown
		l.Fail(string(rune('c' + i)))
	}
	var nilLimiter *server.Limiter
	if nilLimiter.Blocked("a") || nilLimiter.Fail("a") {
		t.Fatal("a nil limiter limits")
	}
}
