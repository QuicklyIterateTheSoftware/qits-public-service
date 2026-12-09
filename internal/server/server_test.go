package server_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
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
		if got := res.Header.Get("Content-Security-Policy"); got != server.HostPolicy {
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
	f := &server.Front{PublicHost: "public.qits.example.test", Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1", Register: register,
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
	// user is signed by the anchors for a user principal.
	user   tls.Certificate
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

func startLimited(t *testing.T, maxRegistering int, tune ...func(*server.Front)) *limitedEnv {
	t.Helper()
	public, anchors := testpki.NewCA(t, "public"), testpki.NewCA(t, "anchors")
	certs := loaded(t, public)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &limitedEnv{addr: ln.Addr().String(), public: public, counts: &stats.Stats{}, logged: &lockedLog{},
		good: anchors.Application(t, "dev", "qits-onboarding-service"),
		bad:  public.Application(t, "dev", "qits-onboarding-service"),
		user: anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:user:alice"}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})}
	e.front = &server.Front{PublicHost: "public.qits.example.test", Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1",
		Register:          func(c *tls.Conn) { _, _ = c.Write([]byte("registered\n")) },
		MaxClientValidity: 24*time.Hour + 10*time.Minute,
		LogLimiter:        &server.Limiter{Burst: 3, Refill: time.Hour},
		MaxRegistering:    maxRegistering, HandshakeTimeout: 5 * time.Second,
		// Every test client dials from 127.0.0.1: the per-source caps
		// would act first. flood_test sets them to the defaults.
		MaxHandshakesPerSource: 4096, MaxPendingPerSource: 4096,
		Stats: e.counts, Log: slog.New(slog.NewJSONHandler(e.logged, nil))}
	for _, f := range tune {
		f(e.front)
	}
	// /block holds its request until the test ends; every other path is 404.
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hold": // runs, but forwards nothing: evictable
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/block": // holds a forwarding place: busy
			defer server.Forwarding(r.Context())()
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		server.NotFound().ServeHTTP(w, r)
	})
	srv := server.Public("", handler, certs)
	go e.front.Serve(ln, srv)
	t.Cleanup(func() { close(release); e.front.Close(); srv.Close() })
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
	// The server logs and counts a failure after its client has seen it.
	for end := time.Now().Add(2 * time.Second); e.logged.count(`"remote":"127.0.0.2"`) == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := e.logged.count(`"remote":"127.0.0.2"`); n != 1 {
		t.Errorf("another address logged %d lines, want 1", n)
	}
	sum := e.counts.Take()
	if sum.HandshakesFailed != 31 || sum.HandshakeLogsSuppressed != 27 || sum.HandshakesBusy != 0 {
		t.Fatalf("counted %+v", sum)
	}
}

// stall opens n registrations that send their ClientHello and then never
// their certificate, until the test ends.
func stall(t *testing.T, e *limitedEnv, n int) {
	t.Helper()
	never := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() { close(never); wg.Wait() })
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := tls.Dial("tcp", e.addr, &tls.Config{
				RootCAs: e.public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"qits-public/1"},
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					<-never
					return nil, errors.New("stalled")
				},
			})
			if err == nil {
				c.Close()
			}
		}()
	}
}

// totals sums the counters until want holds or 5 s pass.
func totals(e *limitedEnv, want func(stats.Summary) bool) stats.Summary {
	var sum stats.Summary
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		s := e.counts.Take()
		sum.HandshakesStalled += s.HandshakesStalled
		sum.HandshakesShed += s.HandshakesShed
		sum.HandshakesBusy += s.HandshakesBusy
		sum.HandshakesFailed += s.HandshakesFailed
		sum.HandshakesTooLarge += s.HandshakesTooLarge
		if want(sum) {
			break
		}
	}
	return sum
}

// More stalled hellos than there are verification slots hold none: a valid
// registration passes at once, well inside the certificate deadline, and the
// stalled ones are closed when their deadline ends, counted as stalled.
func TestStalledHellosHoldNoVerificationSlot(t *testing.T) {
	// All from one address: the per-source cap is not what this test is about.
	e := startLimited(t, 64, func(f *server.Front) {
		f.CertTimeout, f.MaxPendingPerSource, f.MaxHandshakesPerSource = 500*time.Millisecond, 512, 256
	})
	stall(t, e, 100)
	time.Sleep(100 * time.Millisecond)
	began := time.Now()
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a valid registration was refused behind stalled hellos")
	}
	if took := time.Since(began); took >= 500*time.Millisecond {
		t.Errorf("the valid registration took %s, as long as the certificate deadline", took)
	}
	sum := totals(e, func(s stats.Summary) bool { return s.HandshakesStalled >= 100 })
	if sum.HandshakesStalled != 100 || sum.HandshakesFailed != 0 || sum.HandshakesBusy != 0 {
		t.Fatalf("counted %+v", sum)
	}
}

// Past MaxPending the oldest waiting registration is closed; a new one is
// never refused.
func TestTheOldestStalledRegistrationIsShed(t *testing.T) {
	e := startLimited(t, 64, func(f *server.Front) { f.MaxPending = 10; f.CertTimeout = 3 * time.Second })
	stall(t, e, 20)
	sum := totals(e, func(s stats.Summary) bool { return s.HandshakesShed >= 10 })
	if sum.HandshakesShed != 10 {
		t.Fatalf("shed %+v, want 10", sum)
	}
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a valid registration was refused while the waiting list was full")
	}
}

// A valid registration whose certificate finds every slot in use waits for
// one, within its own wait budget, and passes. Past the budget it ends,
// counted as busy, and the client dials again.
func TestARegistrationWaitsForAVerificationSlot(t *testing.T) {
	held := make(chan struct{}, 1)
	e := startLimited(t, 1, func(f *server.Front) {
		f.SlotWait = 3 * time.Second
		var once sync.Once
		server.SetHold(f, func() { once.Do(func() { held <- struct{}{}; time.Sleep(time.Second) }) })
	})
	first := make(chan bool)
	go func() { first <- registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) }()
	<-held
	began := time.Now()
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a valid registration waiting for the slot was refused")
	}
	if took := time.Since(began); took < 500*time.Millisecond {
		t.Errorf("took %s: it did not wait for the slot", took)
	}
	if !<-first {
		t.Fatal("the slot holder was refused")
	}

	short := startLimited(t, 1, func(f *server.Front) {
		f.SlotWait = 200 * time.Millisecond
		var once sync.Once
		server.SetHold(f, func() { once.Do(func() { held <- struct{}{}; time.Sleep(time.Second) }) })
	})
	go func() { first <- registersFrom(t, "127.0.0.1", short.addr, short.public, short.good) }()
	<-held
	if registersFrom(t, "127.0.0.1", short.addr, short.public, short.good) {
		t.Fatal("passed without a slot")
	}
	<-first
	if sum := totals(short, func(s stats.Summary) bool { return s.HandshakesBusy >= 1 }); sum.HandshakesBusy != 1 || sum.HandshakesFailed != 0 {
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

// Many addresses (an IPv6 /64 holds 2^64) cannot each spend a burst: the
// limiter keys an IPv6 address by its /64, and all keys share a total
// bucket of four bursts.
func TestTheLimiterBoundsManyAddresses(t *testing.T) {
	l := &server.Limiter{Burst: 3, Refill: time.Hour}
	allowed := 0
	for i := range 1000 {
		if l.Allow(fmt.Sprintf("2001:db8:%x::%x", i, i)) {
			allowed++
		}
	}
	if allowed > 12 {
		t.Fatalf("1000 addresses got %d log lines", allowed)
	}
	l = &server.Limiter{Burst: 3, Refill: time.Hour}
	allowed = 0
	for i := range 100 {
		if l.Allow(fmt.Sprintf("2001:db8::%x", i)) {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("100 addresses of one /64 got %d lines, want one burst of 3", allowed)
	}
}

// publicConn opens a public HTTP/1.1 connection and answers whether a
// request on it is served.
func publicConn(t *testing.T, e *limitedEnv) (net.Conn, bool) {
	t.Helper()
	return publicConnFrom(t, e, "127.0.0.1")
}

func publicConnFrom(t *testing.T, e *limitedEnv, from string) (net.Conn, bool) {
	t.Helper()
	d := &net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := tls.DialWithDialer(d, "tcp", e.addr, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
	if err != nil {
		return nil, false
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n")); err != nil {
		return c, false
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return c, false
	}
	res.Body.Close()
	_ = c.SetDeadline(time.Time{})
	return c, res.StatusCode == http.StatusNotFound
}

// busyConn opens a public connection whose request runs until the test
// ends. (Half a request is not busy: it is evictable, as a slow client.)
func busyConn(t *testing.T, e *limitedEnv) net.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.Write([]byte("GET /block HTTP/1.1\r\nHost: a\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	return c
}

// closed tells whether the server closed c (a read ends at once).
func closed(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err != nil && !isTimeout(err)
}

// Past MaxConns the connection idle the longest is closed and the new one
// is served: one client holding every place locks no one out.
func TestTheLongestIdleConnectionMakesRoom(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxConns = 2 })
	first, ok1 := publicConn(t, e)
	time.Sleep(20 * time.Millisecond)
	second, ok2 := publicConn(t, e)
	if !ok1 || !ok2 {
		t.Fatal("the first two connections were not served")
	}
	if _, ok := publicConn(t, e); !ok {
		t.Fatal("a third connection was not served")
	}
	if !closed(first) {
		t.Fatal("the connection idle the longest stayed open")
	}
	if closed(second) {
		t.Fatal("a younger idle connection was closed")
	}
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a registration was refused because the public connections are full")
	}
	if sum := e.counts.Take(); sum.ConnectionsEvicted != 1 || sum.ConnectionsRefused != 0 {
		t.Fatalf("counted %+v", sum)
	}
}

// When every connection is busy, the new one is closed, counted and
// logged; a closed connection frees its place.
func TestBusyConnectionsAreNotEvicted(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxConns = 2 })
	a, b := busyConn(t, e), busyConn(t, e)
	time.Sleep(50 * time.Millisecond)
	if _, ok := publicConn(t, e); ok {
		t.Fatal("a third connection was served while two were busy")
	}
	if closed(b) {
		t.Fatal("a busy connection was closed")
	}
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := publicConn(t, e); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a closed connection freed no place")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sum := e.counts.Take(); sum.ConnectionsRefused < 1 {
		t.Fatalf("counted %+v", sum)
	}
	if n := e.logged.count(`"reason":"too-many-connections"`); n != 1 {
		t.Errorf("%d WARN lines, want 1 (once per 10 s)", n)
	}
}

// One source address holds at most MaxConnsPerSource connections, also on
// loopback (the cap applies unless the deployment says sources are
// shared); its own idle one makes room, others are untouched.
func TestConnectionsPerSourceAreCapped(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.MaxConns, f.MaxConnsPerSource = 10, 2
	})
	other, ok := publicConnFrom(t, e, "127.0.0.2")
	if !ok {
		t.Fatal("another source was not served")
	}
	first, _ := publicConnFrom(t, e, "127.0.0.1")
	time.Sleep(20 * time.Millisecond)
	publicConnFrom(t, e, "127.0.0.1")
	if _, ok := publicConnFrom(t, e, "127.0.0.1"); !ok {
		t.Fatal("a third connection of one source was not served")
	}
	if !closed(first) {
		t.Fatal("the source's oldest idle connection stayed open")
	}
	if closed(other) {
		t.Fatal("another source's connection was closed")
	}

	// Behind swarm's ingress every client shows the mesh's address; the
	// deployment says so, and no per-source cap acts.
	shared := startLimited(t, 0, func(f *server.Front) { f.MaxConns, f.MaxConnsPerSource, f.SharedSources = 10, 1, true })
	var conns []net.Conn
	for range 3 {
		c, ok := publicConnFrom(t, shared, "127.0.0.1")
		if !ok {
			t.Fatal("a connection from a shared address was refused")
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		if closed(c) {
			t.Fatal("a per-source cap acted with shared sources")
		}
	}
}

// Past MaxHandshakes connections that send nothing, the oldest is closed and
// a new client is served: a flood of silent connections delays, but locks
// out no one.
func TestTheOldestHandshakeIsShed(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxHandshakes = 5 })
	var silent []net.Conn
	for range 10 {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		silent = append(silent, c)
		// Let the server take each one before the next, so "oldest" is the
		// dial order.
		time.Sleep(20 * time.Millisecond)
	}
	// The five oldest are closed: a read ends at once.
	for i, c := range silent[:5] {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
			t.Errorf("silent connection %d was not closed: %v", i, err)
		}
	}
	if _, ok := publicConn(t, e); !ok {
		t.Fatal("a public client was locked out by silent connections")
	}
	if !registersFrom(t, "127.0.0.1", e.addr, e.public, e.good) {
		t.Fatal("a registration was locked out by silent connections")
	}
	if sum := e.counts.Take(); sum.PublicHandshakesShed < 5 {
		t.Fatalf("counted %+v", sum)
	}
	if n := e.logged.count(`"event":"shed"`); n != 1 {
		t.Errorf("%d WARN lines, want 1 (once per 10 s)", n)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// The public server's limits: small headers, 16 streams per HTTP/2
// connection, small receive windows, deadlines on headers, idle
// stalled HTTP/2 writes; no idle timeout (see Public: the Front's caps
// bound idle connections).
func TestThePublicServerHasLimits(t *testing.T) {
	s := server.Public("", server.NotFound(), loaded(t, testpki.NewCA(t, "public")))
	if s.MaxHeaderBytes != 16<<10 || s.ReadTimeout != 30*time.Second || s.ReadHeaderTimeout != 10*time.Second || s.IdleTimeout >= 0 {
		t.Fatalf("%+v", s)
	}
	h := s.HTTP2
	if h == nil || h.MaxConcurrentStreams != 16 || h.MaxReceiveBufferPerConnection != 64<<10 ||
		h.MaxReceiveBufferPerStream != 32<<10 || h.WriteByteTimeout != 30*time.Second {
		t.Fatalf("HTTP/2: %+v", h)
	}
}

// An HTTP/2 connection with a request running is busy too, and is not
// evicted; an idle one is.
func TestABusyHTTP2ConnectionIsNotEvicted(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxConns = 1 })
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test"}, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+e.addr+"/block", nil)
		res, err := (&http.Client{Transport: tr}).Do(req)
		if err == nil {
			res.Body.Close()
		}
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	if _, ok := publicConn(t, e); ok {
		t.Fatal("a new connection took the place of a busy HTTP/2 connection")
	}
	select {
	case err := <-done:
		t.Fatalf("the running HTTP/2 request ended: %v", err)
	default:
	}
}

// A connection whose request runs but forwards nothing (here a handler
// that holds it without a forwarding place) stays evictable: it cannot keep
// its place by keeping a request open.
func TestAConnectionThatForwardsNothingIsEvictable(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxConns = 1 })
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("GET /hold HTTP/1.1\r\nHost: a\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, ok := publicConn(t, e); !ok {
		t.Fatal("a connection that forwards nothing kept its place")
	}
	if !closed(c) {
		t.Fatal("the connection that forwards nothing stayed open")
	}
}

func TestTheSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
	} {
		if got := server.SourceKey(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
