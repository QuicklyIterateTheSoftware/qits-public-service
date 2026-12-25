// Package story_test runs qits-public end to end in one process: the claim
// table and the anchors as the deployer hands them over, the one public
// listener that takes both the public and the claiming services (ALPN
// qits-public/1 with a workload certificate), and small claiming services
// (testclient). Two CAs stand apart as they do live: the public certificate's
// issuer, which the clients trust, and the platform's anchors, which issue
// the workload certificates.
package story_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/config"
	"qits.wohlben.eu/qits-public-service/internal/keys"
	"qits.wohlben.eu/qits-public-service/internal/proxy"
	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/testclient"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

const (
	envName    = "dev"
	publicHost = "public.qits.example.test"
	onboarding = "application:qits-onboarding-service"
	githost    = "application:qits-githost-goservice"
)

type env struct {
	publicCA  *testpki.CA
	anchors   *testpki.CA
	registry  *routing.Registry
	reg       *register.Server
	front     *server.Front
	srv       *http.Server
	publicURL string
	addr      string
	public    *http.Client
	handler   *proxy.Handler
	// keys is what the issuers sent (qits-5197).
	keys *keys.Store
}

type options struct {
	holdWindow time.Duration
	holdMax    time.Duration
	claims     []claims.Claim
	// issuers are the table's issuer principals (qits-5197).
	issuers []string
	// addr reuses an address: a restarted task.
	addr string
	// publicCA and anchors reuse the CAs of an earlier task.
	publicCA, anchors *testpki.CA
	// log receives the registration's log lines.
	log *slog.Logger
	// firstClaim, maxSessions and maxPerPrincipal tune the registration's
	// limits; zero keeps the defaults.
	firstClaim                   time.Duration
	maxSessions, maxPerPrincipal int
	// maxConns caps the public connections (0: the default).
	maxConns int
	// maxRequests, maxPerSession and bodyTimeout tune the proxy's limits.
	maxRequests, maxPerSession int
	bodyTimeout                time.Duration
	maxPerSource               int
	queueWait, maxDuration     time.Duration
	minRate                    int64
	sharedSources              bool
	streamCloseTimeout         time.Duration
	responseHeaderTimeout      time.Duration
	maxRequestsPerPrincipal    int
	evictAfter                 time.Duration
}

func start(t *testing.T, o options) *env {
	t.Helper()
	if o.publicCA == nil {
		o.publicCA, o.anchors = testpki.NewCA(t, "public CA"), testpki.NewCA(t, "qits anchors")
	}
	if o.claims == nil {
		o.claims = []claims.Claim{
			{Principal: onboarding, Prefix: "/onboarding/api/redeem", Cookies: []string{"inside", "root", "own", "strict"}},
			{Principal: githost, Prefix: "/githost/public", Cookies: []string{"own"}},
		}
	}
	table := &claims.Table{Version: 1, Claims: o.claims, Issuers: o.issuers}
	issued := &keys.Store{}
	registry := routing.NewRegistry()
	registry.SetTable(1, table.Granted)
	reg := &register.Server{Registry: registry, Table: table, TaskID: "task-1", Log: o.log, Keys: issued,
		FirstClaimTimeout: o.firstClaim, MaxSessions: o.maxSessions, MaxSessionsPerPrincipal: o.maxPerPrincipal,
		MaxStreams: 2 * o.maxRequests, MaxStreamsPerSession: 2 * o.maxPerSession, StreamCloseTimeout: o.streamCloseTimeout,
		MaxStreamsPerPrincipal: 2 * o.maxRequestsPerPrincipal}

	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), o.publicCA.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	if o.holdMax == 0 {
		o.holdMax = 2 * time.Second
	}
	handler := &proxy.Handler{
		Registry: registry, Keys: issued, Table: func() *claims.Table { return table }, PublicHost: publicHost,
		Started: time.Now(), HoldWindow: o.holdWindow, HoldMax: o.holdMax, MaxHeld: o.maxRequests, Log: o.log,
		Limits: proxy.Limits{MaxStreams: o.maxRequests, MaxStreamsPerSession: o.maxPerSession, BodyTimeout: o.bodyTimeout,
			MaxStreamsPerSource: o.maxPerSource, QueueWait: o.queueWait, MaxDuration: o.maxDuration, MinRate: o.minRate,
			SharedSources: o.sharedSources, ResponseHeaderTimeout: o.responseHeaderTimeout,
			MaxStreamsPerPrincipal: o.maxRequestsPerPrincipal, EvictAfter: o.evictAfter, StreamLinger: o.streamCloseTimeout},
	}
	if o.addr == "" {
		o.addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		t.Fatal(err)
	}
	front := &server.Front{Certs: certs, Anchors: o.anchors.Pool(), RegisterALPN: register.ALPN, Register: reg.ServeConn,
		MaxClientValidity: config.DefaultMaxClientValidity, SharedSources: o.sharedSources, MaxConns: o.maxConns}
	front.PublicHost = publicHost
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	srv := server.Public("", server.OnlyHost(publicHost, []string{port}, nil, handler), certs)
	go front.Serve(ln, srv)
	e := &env{
		publicCA: o.publicCA, anchors: o.anchors, registry: registry, reg: reg, front: front, srv: srv, handler: handler, keys: issued,
		publicURL: "https://" + publicHost + ":" + port,
		addr:      ln.Addr().String(),
		public:    &http.Client{Transport: toListener(ln.Addr().String(), &tls.Config{RootCAs: o.publicCA.Pool(), ServerName: publicHost})},
	}
	t.Cleanup(e.stop)
	return e
}

// stop ends the task at once, as a killed container.
func (e *env) stop() {
	e.front.Close()
	_ = e.srv.Close()
	e.reg.Close()
}

// dial connects a claiming service of the application name.
func (e *env) dial(t *testing.T, name string) *testclient.Client {
	t.Helper()
	return e.dialAs(t, name, "")
}

// dialAs connects a claiming service of the application name from the task
// instance.
func (e *env) dialAs(t *testing.T, name, instance string) *testclient.Client {
	t.Helper()
	c, err := testclient.Dial(t, testclient.Options{
		Addr: e.addr, Cert: e.anchors.Application(t, envName, name),
		Roots: e.publicCA.Pool(), ServerName: publicHost, Instance: instance,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// refusedDial dials name and tells whether the registration was refused:
// the dial failed (closed before yamux) or the session closes.
func (e *env) refusedDial(t *testing.T, name, prefix string) bool {
	t.Helper()
	c, err := testclient.Dial(t, testclient.Options{
		Addr: e.addr, Cert: e.anchors.Application(t, envName, name),
		Roots: e.publicCA.Pool(), ServerName: publicHost,
	})
	if err != nil {
		return true
	}
	if m, err := c.Claim(prefix); err == nil && m.Op == "claimed" {
		return false
	}
	return closes(c, 3*time.Second)
}

func mustClaim(t *testing.T, c *testclient.Client, prefixes ...string) {
	t.Helper()
	m, err := c.Claim(prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if m.Op != "claimed" {
		t.Fatalf("claim %v: %+v", prefixes, m)
	}
}

func (e *env) get(t *testing.T, path string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.publicURL+path, nil)
	for k, v := range header {
		if k == "Host" {
			req.Host = v[0]
			continue
		}
		req.Header[k] = v
	}
	res, err := e.public.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(body)
}

// echo answers with what it received, as JSON.
// dialFrom dials the listener from the local address from ("" for any),
// whatever the URL's host.
func (e *env) dialFrom(from string) func(ctx context.Context, network, _ string) (net.Conn, error) {
	d := &net.Dialer{}
	if from != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
	}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, e.addr)
	}
}

// toListener is a transport that dials addr whatever the URL's host, as
// the public name resolves to the listener.
func toListener(addr string, cfg *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
}

func echo(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"served-by": name, "path": r.URL.RequestURI(), "host": r.Host, "header": r.Header})
	})
}

type echoed struct {
	ServedBy string              `json:"served-by"`
	Path     string              `json:"path"`
	Host     string              `json:"host"`
	Header   map[string][]string `json:"header"`
}

// Criterion 1: a claimed path answers, from the service that claimed it, with
// the path unchanged and the headers of contract C4.
func TestAClaimedPathAnswers(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("onboarding"))
	mustClaim(t, c, "/onboarding/api/redeem")

	res, body := e.get(t, "/onboarding/api/redeem/abc?x=1", http.Header{
		"Forwarded":         {"for=1.2.3.4"},
		"X-Forwarded-For":   {"1.2.3.4"},
		"X-Forwarded-Host":  {"evil.example"},
		"X-Forwarded-Proto": {"http"},
		"X-Qits-User":       {"admin"},
		"X-Qits-Roles":      {"qits:admin"},
		"Authorization":     {"Bearer public-token"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("answered %d: %s", res.StatusCode, body)
	}
	var got echoed
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.ServedBy != "onboarding" || got.Path != "/onboarding/api/redeem/abc?x=1" {
		t.Fatalf("served %+v", got)
	}
	// The service sees the public name as Host, never what the client sent.
	if got.Host != publicHost {
		t.Errorf("Host %q reached the service, want %q", got.Host, publicHost)
	}
	want := map[string]string{
		"X-Forwarded-Proto":    "https",
		"X-Forwarded-Host":     publicHost,
		"X-Qits-Public-Prefix": "/onboarding/api/redeem",
		"Forwarded":            `for="_hidden";proto=https`,
		"Authorization":        "Bearer public-token",
	}
	for k, v := range want {
		if vals := got.Header[k]; len(vals) != 1 || vals[0] != v {
			t.Errorf("%s: %q, want %q", k, vals, v)
		}
	}
	for _, k := range []string{"X-Forwarded-For", "X-Qits-User", "X-Qits-Roles"} {
		if _, ok := got.Header[k]; ok {
			t.Errorf("%s reached the service: %q", k, got.Header[k])
		}
	}
	if csp := res.Header.Values("Content-Security-Policy"); len(csp) != 1 || csp[0] != server.HostPolicy {
		t.Errorf("Content-Security-Policy %q", csp)
	}
}

// Criterion 2: a path nobody declared answers 404 to a valid key, and 401
// without one (qits-5197); so do the reserved paths, a path that only
// shares a name start with a prefix, and an undeclared path beside a
// claimed one.
func TestAnUnclaimedPathAnswers404(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("onboarding"))
	mustClaim(t, c, "/onboarding/api/redeem")
	key := e.key(t)
	for _, p := range []string{"/", "/q/health", "/.well-known/acme-challenge/x", "/onboarding/api/redeemx", "/onboarding/api", "/nothing"} {
		if res, _ := e.get(t, p, nil); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s answered %d without a key", p, res.StatusCode)
		}
		if res, _ := e.get(t, p, http.Header{"Qits-Key": {key}}); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d", p, res.StatusCode)
		}
	}
}

// key trusts a new issuer key in e's store, as an issuer's session would,
// and returns a valid key of it.
func (e *env) key(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e.keys.AddKeys("application:test-issuer", []ed25519.PublicKey{pub})
	var id [16]byte
	_, _ = rand.Read(id[:])
	return keys.Sign(priv, id, time.Now().Add(time.Hour))
}

// raw sends one HTTP/1.1 request with the request line and headers exactly
// as given, over TLS, so no client library cleans the path, and returns the
// status.
func (e *env) raw(t *testing.T, path string, header ...string) int {
	t.Helper()
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + publicHost + "\r\nConnection: close\r\n"
	for _, h := range header {
		req += h + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// A path the service could read as another path than the one matched
// answers 400 and never reaches the service: dot segments, `..;` and any
// other `;`, encoded slashes and backslashes. The paths are sent raw, as
// written here. A dot inside a segment is no dot segment and passes.
func TestAmbiguousPathsAnswer400(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	var reached atomic.Int32
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.WriteString(w, "served")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	for _, p := range []string{
		"/onboarding/api/redeem/../../../q",
		"/onboarding/api/redeem/..;/..;/q",
		"/onboarding/api/redeem/.;/x",
		"/onboarding/api/redeem/x;y",
		"/onboarding/api/redeem;x",
		"/onboarding/api/redeem/%2e%2e/%2e%2e/q",
		"/onboarding/api/redeem/%2E%2E%3B/x",
		"/onboarding/api/redeem/a%2Fb",
		"/onboarding%2fapi%2fredeem/x",
		"/onboarding/api/redeem/a%5Cb",
		"/onboarding/api/redeem/a\\b",
		"/onboarding/api/redeem//x",
		"/onboarding/api/redeem/./x",
		"/onboarding/api/redeem/a%00b",
		"/onboarding/api/redeem/%252e%252e/%252e%252e/q",
		"/onboarding/api/redeem/%25%32%66",
		"/onboarding/api/redeem/a%25b",
		"/onboarding/api/redeem/%c0%ae%c0%ae/x",
		"/onboarding/api/redeem/%e0%80%ae",
		"/onboarding/api/redeem/%ff",
	} {
		if got := e.raw(t, p); got != http.StatusBadRequest {
			t.Errorf("%s answered %d, want 400", p, got)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d ambiguous requests reached the service", n)
	}
	for _, p := range []string{"/onboarding/api/redeem/x.y", "/onboarding/api/redeem/.x", "/onboarding/api/redeem/..x"} {
		if got := e.raw(t, p); got != http.StatusOK {
			t.Errorf("%s answered %d, want 200", p, got)
		}
	}
}

// Criterion 3: a claim by another identity is refused, and so are an
// undeclared prefix, a reserved prefix and a principal that is no application.
func TestAClaimByAnotherIdentityIsRefused(t *testing.T) {
	e := start(t, options{})
	owner := e.dial(t, "qits-onboarding-service")
	owner.Serve(echo("onboarding"))
	mustClaim(t, owner, "/onboarding/api/redeem")

	thief := e.dial(t, "qits-githost-goservice")
	thief.Serve(echo("thief"))
	cases := []struct {
		prefixes []string
		reason   string
	}{
		{[]string{"/onboarding/api/redeem"}, routing.HeldByOther},
		{[]string{"/onboarding/api/redeem/sub"}, routing.HeldByOther},
		{[]string{"/githost/public", "/onboarding"}, routing.HeldByOther},
		{[]string{"/githost/other"}, routing.NotDeclared},
		{[]string{"/q"}, routing.Reserved},
		{[]string{"/.well-known/x"}, routing.Reserved},
		{[]string{"/"}, routing.Reserved},
		{[]string{"/Upper"}, routing.NotDeclared},
	}
	for _, tc := range cases {
		m, err := thief.Claim(tc.prefixes...)
		if err != nil {
			t.Fatal(err)
		}
		if m.Op != "refused" || m.Reason != tc.reason {
			t.Errorf("claim %v: %+v, want refused %s", tc.prefixes, m, tc.reason)
		}
	}
	// All or nothing: the refused claim with /githost/public granted nothing.
	if res, _ := e.get(t, "/githost/public/ping", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a refused claim routed /githost/public: %d", res.StatusCode)
	}
	// The owner still serves.
	_, body := e.get(t, "/onboarding/api/redeem", nil)
	if !strings.Contains(body, `"served-by":"onboarding"`) {
		t.Errorf("the owner lost its prefix: %s", body)
	}

	// A workload certificate of a project, not an application.
	project, err := testclient.Dial(t, testclient.Options{
		Addr: e.addr, Roots: e.publicCA.Pool(), ServerName: publicHost,
		Cert: e.anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:project:p1"}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}),
	})
	// It is closed before yamux starts: no claim is answered.
	if err == nil {
		if m, err := project.Claim("/onboarding/api/redeem"); err == nil {
			t.Errorf("a project principal got an answer: %+v", m)
		}
	}
}

// The registration on the public port checks the credential offline,
// against the anchors handed over at deploy: a certificate of another CA (the
// public certificate's own issuer included), an expired one, one without
// clientAuth and none at all get no session; a client that does not offer
// qits-public/1 is the public and gets no registration.
func TestTheRegistrationRefusesAWrongCredential(t *testing.T) {
	e := start(t, options{})
	other := testpki.NewCA(t, "another CA")
	app := "urn:qits:principal:application:qits-onboarding-service"
	try := func(name string, o testclient.Options) {
		t.Helper()
		o.Addr, o.Roots, o.ServerName = e.addr, e.publicCA.Pool(), publicHost
		c, err := testclient.Dial(t, o)
		if err == nil {
			// TLS 1.3 reports a refused client certificate on the first read.
			if m, err := c.Claim("/onboarding/api/redeem"); err == nil {
				t.Errorf("%s: a claim got an answer: %+v", name, m)
			}
		}
	}
	try("another CA", testclient.Options{Cert: other.Application(t, envName, "qits-onboarding-service")})
	try("the public certificate's issuer", testclient.Options{Cert: e.publicCA.Application(t, envName, "qits-onboarding-service")})
	try("expired", testclient.Options{Cert: e.anchors.Issue(t, testpki.Spec{URIs: []string{app}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Expired: true})})
	try("no clientAuth", testclient.Options{Cert: e.anchors.Issue(t, testpki.Spec{URIs: []string{app}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})})
	try("no certificate", testclient.Options{})
	try("another protocol", testclient.Options{Cert: e.anchors.Application(t, envName, "qits-onboarding-service"), ALPN: []string{"h2"}})
	if res, _ := e.get(t, "/onboarding/api/redeem", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("after the refused tries the claimed path answered %d, want 503 (granted, not connected)", res.StatusCode)
	}
}

// Longest prefix wins, and sessions of one principal take turns.
func TestLongestPrefixAndRoundRobin(t *testing.T) {
	e := start(t, options{claims: []claims.Claim{
		{Principal: githost, Prefix: "/githost/public"},
		{Principal: githost, Prefix: "/githost/public/deep"},
	}})
	a, b := e.dial(t, "qits-githost-goservice"), e.dial(t, "qits-githost-goservice")
	a.Serve(echo("a"))
	b.Serve(echo("b"))
	mustClaim(t, a, "/githost/public")
	mustClaim(t, b, "/githost/public", "/githost/public/deep")
	seen := map[string]int{}
	for range 6 {
		_, body := e.get(t, "/githost/public/x", nil)
		var got echoed
		_ = json.Unmarshal([]byte(body), &got)
		seen[got.ServedBy]++
	}
	if seen["a"] != 3 || seen["b"] != 3 {
		t.Errorf("round robin: %v", seen)
	}
	for range 3 {
		res, body := e.get(t, "/githost/public/deep/x", nil)
		var got echoed
		_ = json.Unmarshal([]byte(body), &got)
		if got.ServedBy != "b" || res.Header.Get("X-Prefix-Echo") != "" {
			t.Errorf("the deeper prefix went to %q", got.ServedBy)
		}
		if got.Header["X-Qits-Public-Prefix"][0] != "/githost/public/deep" {
			t.Errorf("prefix header %q", got.Header["X-Qits-Public-Prefix"])
		}
	}
}

// Hand-over with no gap: a new task claims, the old one releases while a
// request runs on it; the running request finishes and no request fails.
func TestHandOverBetweenTwoTasksFailsNoRequest(t *testing.T) {
	e := start(t, options{sharedSources: true}) // one test address: the per-address rate does not act
	release := make(chan struct{})
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/githost/public/slow" {
			<-release
		}
		_, _ = io.WriteString(w, "old")
	})
	old := e.dial(t, "qits-githost-goservice")
	old.Serve(slow)
	mustClaim(t, old, "/githost/public")

	var failures atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				res, err := e.public.Get(e.publicURL + "/githost/public/ping")
				if err != nil {
					failures.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != http.StatusOK {
					failures.Add(1)
				}
			}
		}()
	}
	slowDone := make(chan string, 1)
	go func() {
		res, err := e.public.Get(e.publicURL + "/githost/public/slow")
		if err != nil {
			slowDone <- err.Error()
			return
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		slowDone <- fmt.Sprintf("%d %s", res.StatusCode, body)
	}()
	time.Sleep(100 * time.Millisecond)

	next := e.dial(t, "qits-githost-goservice")
	next.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "new") }))
	mustClaim(t, next, "/githost/public")
	time.Sleep(100 * time.Millisecond)

	drained := make(chan error, 1)
	go func() { drained <- old.Release(context.Background()) }()
	time.Sleep(200 * time.Millisecond)
	close(release)
	if got := <-slowDone; got != "200 old" {
		t.Errorf("the running request: %s", got)
	}
	if err := <-drained; err != nil {
		t.Errorf("drain: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
	if n := failures.Load(); n != 0 {
		t.Errorf("%d requests failed during the hand-over", n)
	}
	_, body := e.get(t, "/githost/public/ping", nil)
	if body != "new" {
		t.Errorf("after the hand-over: %q", body)
	}
}

// A new qits-public task holds a request for a granted prefix until a session
// claims it; after the window it answers 503 with Retry-After.
func TestANewTaskHoldsRequestsForGrantedPrefixes(t *testing.T) {
	e := start(t, options{holdWindow: time.Minute, holdMax: 3 * time.Second})
	go func() {
		time.Sleep(300 * time.Millisecond)
		c := e.dial(t, "qits-githost-goservice")
		c.Serve(echo("githost"))
		mustClaim(t, c, "/githost/public")
	}()
	began := time.Now()
	res, body := e.get(t, "/githost/public/ping", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "githost") {
		t.Fatalf("held request: %d %s", res.StatusCode, body)
	}
	if time.Since(began) < 250*time.Millisecond {
		t.Errorf("the request was not held")
	}

	late := start(t, options{holdWindow: 0})
	res, _ = late.get(t, "/githost/public/ping", nil)
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Errorf("after the window: %d Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if res, _ := late.get(t, "/nobody", http.Header{"Qits-Key": {late.key(t)}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("an undeclared path: %d", res.StatusCode)
	}
}

// Cookies are written anew under the claim's marker: Path=<prefix>,
// never a Domain, always Secure and HttpOnly (internal/proxy answer_test
// has the details).
func TestCookiesAreWrittenForThePrefix(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, line := range []string{
			"inside=1; Path=/onboarding/api/redeem; Secure; HttpOnly",
			"root=1; Path=/",
			"own=1; Domain=qits.example.test",
			"__Host-x=1; Path=/; Secure",
			"undeclared=1",
		} {
			w.Header().Add("Set-Cookie", line)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	res, _ := e.get(t, "/onboarding/api/redeem", nil)
	var got []string
	for _, ck := range res.Cookies() {
		got = append(got, ck.Name+" "+ck.Path+" "+ck.Domain)
	}
	m, p := "__Secure-qp73d45d7dde67-", "/onboarding/api/redeem" // the claim's marker: SHA-256 of the prefix
	if strings.Join(got, ",") != m+"inside "+p+" ,"+m+"root "+p+" ,"+m+"own "+p+" ,__Host-qpb / " {
		t.Errorf("cookies: %q", got)
	}
	if csp := res.Header.Values("Content-Security-Policy"); len(csp) != 2 {
		t.Errorf("Content-Security-Policy: %q, want the service's and frame-ancestors", csp)
	}
}

// No protocol upgrade passes: the service never sees the Upgrade header,
// and a service that switches protocols anyway answers 502.
func TestAWebSocketUpgradeIsNotForwarded(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	sawUpgrade := make(chan string, 4)
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawUpgrade <- r.Header.Get("Upgrade")
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n")
		_ = rw.Flush()
		_, _ = rw.ReadString('\n')
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	conn, err := tls.Dial("tcp", e.addr, &tls.Config{
		RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /onboarding/api/redeem/ws HTTP/1.1\r\nHost: "+publicHost+"\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("answered %d, want 502", res.StatusCode)
	}
	if up := <-sawUpgrade; up != "" {
		t.Errorf("the service saw Upgrade: %q", up)
	}
}

// Server-sent events pass as they are written, not when the answer ends.
func TestServerSentEventsArriveAsTheyAreSent(t *testing.T) {
	e := start(t, options{})
	finish := make(chan struct{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		http.NewResponseController(w).Flush()
		<-finish
		_, _ = io.WriteString(w, "data: last\n\n")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	for _, h2 := range []bool{true, false} {
		client := e.public
		if !h2 {
			client = &http.Client{Transport: &http.Transport{DialContext: e.dialFrom(""), TLSClientConfig: &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost}}}
		}
		res, err := client.Get(e.publicURL + "/onboarding/api/redeem/events")
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(res.Body)
		got := make(chan string, 1)
		go func() {
			line, _ := br.ReadString('\n')
			got <- line
		}()
		select {
		case line := <-got:
			if line != "data: first\n" {
				t.Errorf("h2=%v: first line %q", h2, line)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("h2=%v: the first event did not arrive before the answer ended", h2)
		}
		res.Body.Close()
	}
	close(finish)
}

// Headers that act on the whole origin are dropped: one claimant may not
// clear the others' storage, set the origin's HSTS, widen a service worker
// beyond its prefix, or grant another origin credentials. Only an allowlist
// passes (internal/proxy answer_test has the whole list).
func TestHeadersThatActOnTheWholeOriginAreDropped(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Clear-Site-Data", `"*"`)
		h.Set("Strict-Transport-Security", "max-age=0")
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Service-Worker-Allowed", "/onboarding/api/redeem/")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	res, _ := e.get(t, "/onboarding/api/redeem/x", nil)
	for _, name := range []string{"Clear-Site-Data", "Service-Worker-Allowed", "Access-Control-Allow-Credentials"} {
		if v := res.Header.Values(name); len(v) != 0 {
			t.Errorf("%s passed: %q", name, v)
		}
	}
	if v := res.Header.Get("Access-Control-Allow-Origin"); v != "*" {
		t.Errorf("a wildcard origin (no credentials) was dropped: %q", v)
	}
	if v := res.Header.Values("Strict-Transport-Security"); len(v) != 1 || v[0] != server.HSTS {
		t.Errorf("Strict-Transport-Security %q, want qits-public's alone", v)
	}
	res, _ = e.get(t, "/nobody", nil)
	if v := res.Header.Get("Strict-Transport-Security"); v != server.HSTS {
		t.Errorf("a 404 carries Strict-Transport-Security %q", v)
	}
}

// Criterion 6: an unclaimed path answers 404; a path whose claimer stopped
// answers 503 with Retry-After, also on a task started after the claimer
// stopped: the handed-over table, not a live session, says the path is
// someone's.
func TestAStoppedClaimerAnswers503AndAnUnclaimedPath404(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(echo("githost"))
	mustClaim(t, c, "/githost/public")
	if res, _ := e.get(t, "/githost/public/ping", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("claimed: %d", res.StatusCode)
	}
	_ = c.Session.Close() // the service stops
	deadline := time.Now().Add(3 * time.Second)
	for {
		res, _ := e.get(t, "/githost/public/ping", nil)
		if res.StatusCode == http.StatusServiceUnavailable && res.Header.Get("Retry-After") != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a stopped claimer's path answered %d", res.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if res, _ := e.get(t, "/nobody/claimed/this", http.Header{"Qits-Key": {e.key(t)}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unclaimed path answered %d", res.StatusCode)
	}

	e.stop()
	restarted := start(t, options{publicCA: e.publicCA, anchors: e.anchors})
	if res, _ := restarted.get(t, "/githost/public/ping", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("after a restart the stopped claimer's path answered %d", res.StatusCode)
	}
	if res, _ := restarted.get(t, "/nobody/claimed/this", http.Header{"Qits-Key": {restarted.key(t)}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("after a restart an unclaimed path answered %d", res.StatusCode)
	}
}

// One service cannot claim another's declared path, even while the owner is
// not connected.
func TestAServiceCannotClaimAPathItDidNotDeclare(t *testing.T) {
	e := start(t, options{})
	thief := e.dial(t, "qits-githost-goservice")
	thief.Serve(echo("thief"))
	for _, p := range []string{"/onboarding/api/redeem", "/onboarding/api/redeem/x", "/onboarding"} {
		m, err := thief.Claim(p)
		if err != nil {
			t.Fatal(err)
		}
		if m.Op != "refused" || m.Reason != routing.HeldByOther {
			t.Errorf("claim %s: %+v", p, m)
		}
	}
	if res, _ := e.get(t, "/onboarding/api/redeem", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the owner's path answered %d after the refused claims", res.StatusCode)
	}
}

// A qits-public redeploy: the stopping task says goaway to every session and
// refuses new claims as draining; the service claims on the task that
// replaces it; the request running on the stopping task finishes there.
func TestAStoppingTaskSaysGoawayAndTheClaimMovesOn(t *testing.T) {
	old := start(t, options{})
	entered, finish := make(chan struct{}), make(chan struct{})
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/githost/public/slow" {
			close(entered)
			<-finish
		}
		_, _ = io.WriteString(w, "served")
	})
	c := old.dial(t, "qits-githost-goservice")
	c.Serve(slow)
	mustClaim(t, c, "/githost/public")
	running := make(chan string, 1)
	go func() {
		res, err := old.public.Get(old.publicURL + "/githost/public/slow")
		if err != nil {
			running <- err.Error()
			return
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		running <- fmt.Sprintf("%d %s", res.StatusCode, body)
	}()
	<-entered

	next := start(t, options{publicCA: old.publicCA, anchors: old.anchors})
	old.reg.Drain()
	deadline := time.Now().Add(3 * time.Second)
	for len(c.Revoked()) == 0 || c.Revoked()[0].Op != "goaway" {
		if time.Now().After(deadline) {
			t.Fatal("no goaway")
		}
		time.Sleep(10 * time.Millisecond)
	}
	late := old.dial(t, "qits-githost-goservice")
	if m, err := late.Claim("/githost/public"); err != nil || m.Op != "refused" || m.Reason != routing.Draining {
		t.Fatalf("a claim on the stopping task: %+v %v", m, err)
	}
	moved := next.dial(t, "qits-githost-goservice")
	moved.Serve(slow)
	mustClaim(t, moved, "/githost/public")
	if res, body := next.get(t, "/githost/public/ping", nil); res.StatusCode != http.StatusOK || body != "served" {
		t.Fatalf("the next task: %d %q", res.StatusCode, body)
	}
	close(finish)
	if got := <-running; got != "200 served" {
		t.Fatalf("the request running on the stopping task: %s", got)
	}
}

// An application with no prefix in the table holds no session, even with a
// good workload certificate: its claim is refused and the session ends.
func TestAnApplicationOutsideTheTableHoldsNoSession(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-stranger-service")
	m, err := c.Claim("/stranger")
	if err != nil || m.Op != "refused" || m.Reason != routing.NotDeclared {
		t.Fatalf("%+v %v", m, err)
	}
	select {
	case <-c.Session.CloseChan():
	case <-time.After(3 * time.Second):
		t.Fatal("the session stayed open")
	}
}

// logLines is a JSON log sink a test reads.
type logLines struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) events(event string) []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(l.buf.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// A second task of the same application joining a held prefix is a
// hand-over, logged at INFO; a second session of the same task is not; a
// session of another application is refused and logged at WARN with its
// reason. Every registration of a certificate and every session end is
// one line.
func TestHandOversAndRefusalsAreLogged(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	a := e.dialAs(t, "qits-githost-goservice", "task-a")
	a.Serve(echo("a"))
	mustClaim(t, a, "/githost/public")
	again := e.dialAs(t, "qits-githost-goservice", "task-a")
	again.Serve(echo("a"))
	mustClaim(t, again, "/githost/public")
	if h := lines.events("handover"); len(h) != 0 {
		t.Fatalf("a second session of one task logged a hand-over: %v", h)
	}
	b := e.dialAs(t, "qits-githost-goservice", "task-b")
	b.Serve(echo("b"))
	mustClaim(t, b, "/githost/public")
	h := lines.events("handover")
	if len(h) != 1 || h[0]["level"] != "INFO" || h[0]["from"] != "task-a" || h[0]["to"] != "task-b" || h[0]["prefix"] != "/githost/public" {
		t.Fatalf("hand-over lines: %v", h)
	}
	thief := e.dialAs(t, "qits-onboarding-service", "task-x")
	if m, _ := thief.Claim("/githost/public"); m.Reason != routing.HeldByOther {
		t.Fatalf("%+v", m)
	}
	r := lines.events("refused")
	if len(r) != 1 || r[0]["level"] != "WARN" || r[0]["reason"] != routing.HeldByOther || r[0]["principal"] != onboarding {
		t.Fatalf("refusal lines: %v", r)
	}
	if reg := lines.events("registered"); len(reg) != 3 {
		t.Fatalf("registration lines: %v", reg)
	}
	_ = b.Session.Close()
	deadline := time.Now().Add(3 * time.Second)
	for len(lines.events("session-end")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no session-end line")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The instance a client sends is its own word; every line about a session
// also carries the serial of its workload certificate, which the client
// cannot choose.
func TestEveryLogLineCarriesTheCertificateSerial(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	cert := e.anchors.Application(t, envName, "qits-githost-goservice")
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	serial := leaf.SerialNumber.Text(16)
	c, err := testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: cert, Roots: e.publicCA.Pool(),
		ServerName: publicHost, Instance: "serial:00ff"})
	if err != nil {
		t.Fatal(err)
	}
	c.Serve(echo("g"))
	mustClaim(t, c, "/githost/public")
	if m, _ := c.Claim("/onboarding/api/redeem"); m.Reason != routing.HeldByOther {
		t.Fatalf("%+v", m)
	}
	if err := c.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(lines.events("session-end")) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no session-end line")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, event := range []string{"registered", "refused", "release", "session-end"} {
		got := lines.events(event)
		if len(got) == 0 {
			t.Errorf("no %s line", event)
		}
		for _, l := range got {
			if l["serial"] != serial || l["instance"] != "serial:00ff" {
				t.Errorf("%s: serial %v, instance %v; want serial %s beside the sent instance", event, l["serial"], l["instance"], serial)
			}
		}
	}
}

// closes waits for c's session to end.
func closes(c *testclient.Client, within time.Duration) bool {
	select {
	case <-c.Session.CloseChan():
		return true
	case <-time.After(within):
		return false
	}
}

// An authenticated session that claims nothing ends at the first-claim
// deadline; one that claimed stays.
func TestASessionWithNoClaimEnds(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{firstClaim: 300 * time.Millisecond, log: slog.New(slog.NewJSONHandler(lines, nil))})
	idle := e.dial(t, "qits-onboarding-service")
	busy := e.dial(t, "qits-githost-goservice")
	busy.Serve(echo("g"))
	mustClaim(t, busy, "/githost/public")
	if !closes(idle, 3*time.Second) {
		t.Fatal("a session with no claim stayed open")
	}
	if closes(busy, 500*time.Millisecond) {
		t.Fatal("a session with a granted claim was ended")
	}
	r := lines.events("refused")
	if len(r) != 1 || r[0]["reason"] != register.NoClaim || r[0]["principal"] != onboarding || r[0]["serial"] == nil {
		t.Fatalf("refusal lines: %v", r)
	}
}

// One principal holds at most MaxSessionsPerPrincipal sessions, all of them
// at most MaxSessions; a session past a cap is closed and the others go on.
// A place frees when a session ends.
func TestSessionsAreCapped(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{maxSessions: 3, maxPerPrincipal: 2, log: slog.New(slog.NewJSONHandler(lines, nil))})
	claimed := func(c *testclient.Client, prefix string) bool {
		m, err := c.Claim(prefix)
		return err == nil && m.Op == "claimed"
	}
	// One after the other: the server reserves a session place when it
	// serves the connection, which may come after the next dial returns.
	a1 := e.dial(t, "qits-githost-goservice")
	if !claimed(a1, "/githost/public") {
		t.Fatal("the first session of a principal was refused")
	}
	a2 := e.dial(t, "qits-githost-goservice")
	if !claimed(a2, "/githost/public") {
		t.Fatal("the second session of a principal was refused")
	}
	if !e.refusedDial(t, "qits-githost-goservice", "/githost/public") {
		t.Fatal("a third session of one principal was taken")
	}
	b1 := e.dial(t, "qits-onboarding-service")
	if !claimed(b1, "/onboarding/api/redeem") {
		t.Fatal("another principal's first session was refused")
	}
	if !e.refusedDial(t, "qits-onboarding-service", "/onboarding/api/redeem") {
		t.Fatal("a session past the total cap was taken")
	}
	reasons := map[any]int{}
	for _, l := range lines.events("refused") {
		reasons[l["reason"]]++
	}
	if reasons[register.TooManyForPrincipal] != 1 || reasons[register.TooManySessions] != 1 {
		t.Fatalf("refusal reasons: %v", reasons)
	}
	_ = a1.Session.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if !e.refusedDial(t, "qits-onboarding-service", "/onboarding/api/redeem") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("an ended session freed no place")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// blocker is a service handler that holds every request until release.
type blocker struct {
	running atomic.Int32
	most    atomic.Int32
	release chan struct{}
}

func (b *blocker) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	n := b.running.Add(1)
	for {
		m := b.most.Load()
		if n <= m || b.most.CompareAndSwap(m, n) {
			break
		}
	}
	<-b.release
	b.running.Add(-1)
	_, _ = io.WriteString(w, "done")
}

func (b *blocker) until(t *testing.T, n int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.running.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d requests running, want %d", b.running.Load(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Past the cap of forwarded requests, of one session or of all, a request
// answers 503 after a short wait; when one finishes the next is served.
func TestForwardedRequestsAreCapped(t *testing.T) {
	e := start(t, options{maxRequests: 3, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: 200 * time.Millisecond})
	a := &blocker{release: make(chan struct{})}
	b := &blocker{release: make(chan struct{})}
	ca, cb := e.dial(t, "qits-onboarding-service"), e.dial(t, "qits-githost-goservice")
	ca.Serve(a)
	cb.Serve(b)
	mustClaim(t, ca, "/onboarding/api/redeem")
	mustClaim(t, cb, "/githost/public")
	results := make(chan int, 8)
	send := func(path string) {
		go func() {
			res, err := e.public.Get(e.publicURL + path)
			if err != nil {
				results <- 0
				return
			}
			res.Body.Close()
			results <- res.StatusCode
		}()
	}
	send("/onboarding/api/redeem")
	send("/onboarding/api/redeem")
	a.until(t, 2)
	// The session's cap: 2.
	if res, _ := e.get(t, "/onboarding/api/redeem", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a third request on one session answered %d", res.StatusCode)
	}
	send("/githost/public")
	b.until(t, 1)
	// The total cap: 3.
	if res, _ := e.get(t, "/githost/public", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a fourth request in all answered %d", res.StatusCode)
	}
	close(a.release)
	close(b.release)
	for range 3 {
		if got := <-results; got != http.StatusOK {
			t.Fatalf("a held request answered %d", got)
		}
	}
	if res, body := e.get(t, "/githost/public", nil); res.StatusCode != http.StatusOK || body != "done" {
		t.Fatalf("after the release: %d %q", res.StatusCode, body)
	}
}

// One HTTP/2 connection carries at most 16 requests at once: the server
// says so in its SETTINGS, and refuses a 17th stream. Frames are written by
// hand, so no client library keeps to the limit on its own.
func TestAnHTTP2ConnectionCarriesAtMost16Streams(t *testing.T) {
	e := start(t, options{maxRequests: 64, maxPerSession: 64, sharedSources: true})
	b := &blocker{release: make(chan struct{})}
	defer close(b.release)
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(b)
	mustClaim(t, c, "/onboarding/api/redeem")
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	frame := func(typ, flags byte, stream uint32, payload []byte) []byte {
		n := len(payload)
		h := []byte{byte(n >> 16), byte(n >> 8), byte(n), typ, flags,
			byte(stream >> 24 & 0x7f), byte(stream >> 16), byte(stream >> 8), byte(stream)}
		return append(h, payload...)
	}
	read := func() (typ byte, stream uint32, payload []byte) {
		h := make([]byte, 9)
		if _, err := io.ReadFull(conn, h); err != nil {
			t.Fatal(err)
		}
		payload = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			t.Fatal(err)
		}
		return h[3], uint32(h[5]&0x7f)<<24 | uint32(h[6])<<16 | uint32(h[7])<<8 | uint32(h[8]), payload
	}
	out := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	out = append(out, frame(0x4, 0, 0, nil)...)
	if _, err := conn.Write(out); err != nil {
		t.Fatal(err)
	}
	// The server's SETTINGS, then the ack of ours.
	var max uint32
	for acked, settled := false, false; !acked || !settled; {
		typ, _, p := read()
		if typ != 0x4 {
			continue
		}
		if len(p) == 0 {
			acked = true
			continue
		}
		for i := 0; i+6 <= len(p); i += 6 {
			if p[i] == 0 && p[i+1] == 0x3 {
				max = uint32(p[i+2])<<24 | uint32(p[i+3])<<16 | uint32(p[i+4])<<8 | uint32(p[i+5])
			}
		}
		settled = true
		if _, err := conn.Write(frame(0x4, 0x1, 0, nil)); err != nil {
			t.Fatal(err)
		}
	}
	if max != 16 {
		t.Fatalf("SETTINGS_MAX_CONCURRENT_STREAMS %d, want 16", max)
	}
	// 17 GET requests, HPACK without indexing (literal names), each END_STREAM.
	lit := func(name, value string) []byte {
		return append(append([]byte{0x00, byte(len(name))}, name...), append([]byte{byte(len(value))}, value...)...)
	}
	var block []byte
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", publicHost}, {":path", "/onboarding/api/redeem"}} {
		block = append(block, lit(f[0], f[1])...)
	}
	for i := range uint32(17) {
		if _, err := conn.Write(frame(0x1, 0x4|0x1, 1+2*i, block)); err != nil {
			t.Fatal(err)
		}
	}
	// The 17th stream (id 33) is reset; the 16 others run in the service.
	for {
		typ, stream, p := read()
		if typ == 0x3 && stream == 33 {
			if code := uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3]); code != 0x7 && code != 0x1 {
				t.Fatalf("stream 33 reset with code %d, want REFUSED_STREAM or PROTOCOL_ERROR", code)
			}
			break
		}
		if typ == 0x3 || typ == 0x7 {
			t.Fatalf("frame %d on stream %d before the 17th was refused", typ, stream)
		}
	}
	b.until(t, 16)
	if most := b.most.Load(); most != 16 {
		t.Fatalf("%d requests ran at once on one connection, want 16", most)
	}
}

// A request body that stalls ends after the body timeout; the service sees
// the body fail, and the place is freed.
func TestAStalledRequestBodyEnds(t *testing.T) {
	e := start(t, options{bodyTimeout: 300 * time.Millisecond})
	c := e.dial(t, "qits-onboarding-service")
	failed := make(chan error, 1)
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		failed <- err
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// 1000 bytes promised, 10 sent, then nothing.
	_, _ = conn.Write([]byte("POST /onboarding/api/redeem HTTP/1.1\r\nHost: " + publicHost + "\r\nContent-Length: 1000\r\n\r\n0123456789"))
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("the service read a whole body that was never sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled body held the request past the body timeout")
	}
}

// A client that stops reading a response is dropped after the body
// timeout, and its forwarding place is freed for the next request.
func TestAClientThatStopsReadingIsDropped(t *testing.T) {
	e := start(t, options{bodyTimeout: 300 * time.Millisecond, maxRequests: 1, queueWait: 5 * time.Second})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/onboarding/api/redeem/big" {
			_, _ = io.WriteString(w, "small")
			return
		}
		chunk := make([]byte, 64<<10)
		for range 4096 { // 256 MiB, far more than every buffer between
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /onboarding/api/redeem/big HTTP/1.1\r\nHost: " + publicHost + "\r\n\r\n"))
	// Read nothing. The one place is taken until the write times out; a
	// request that finds it taken waits for it and is served.
	time.Sleep(100 * time.Millisecond)
	began := time.Now()
	res, body := e.get(t, "/onboarding/api/redeem/small", nil)
	if res.StatusCode != http.StatusOK || body != "small" {
		t.Fatalf("the waiting request: %d %q", res.StatusCode, body)
	}
	if took := time.Since(began); took < 100*time.Millisecond {
		t.Fatalf("served in %s: the place was free while the big response ran", took)
	}
}

// getFrom sends a GET from the local address from; 0 is an error.
func (e *env) getFrom(from, path string) int {
	client := &http.Client{Transport: &http.Transport{
		DialContext:     e.dialFrom(from),
		TLSClientConfig: &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost},
	}}
	res, err := client.Get(e.publicURL + path)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

// A request past a cap waits briefly for a place and is served when one
// frees; past the wait it answers 503. No running request is cut for it.
func TestARequestWaitsBrieflyForAPlace(t *testing.T) {
	e := start(t, options{maxRequests: 1, queueWait: 2 * time.Second})
	b := &blocker{release: make(chan struct{})}
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(b)
	mustClaim(t, c, "/onboarding/api/redeem")
	first := make(chan int, 1)
	go func() {
		res, err := e.public.Get(e.publicURL + "/onboarding/api/redeem")
		if err != nil {
			first <- 0
			return
		}
		res.Body.Close()
		first <- res.StatusCode
	}()
	b.until(t, 1)
	time.AfterFunc(300*time.Millisecond, func() { close(b.release) })
	began := time.Now()
	if res, _ := e.get(t, "/onboarding/api/redeem", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("the waiting request answered %d", res.StatusCode)
	}
	if took := time.Since(began); took < 250*time.Millisecond {
		t.Fatalf("served after %s, before the place freed", took)
	}
	if got := <-first; got != http.StatusOK {
		t.Fatalf("the running request answered %d", got)
	}
}

// One client address holds at most MaxStreamsPerSource forwarded requests;
// another address is not held back. When the deployment says every client
// shows one shared address, no per-source cap acts.
func TestForwardedRequestsPerSourceAreCapped(t *testing.T) {
	e := start(t, options{maxRequests: 10, maxPerSession: 10, maxPerSource: 1, queueWait: 200 * time.Millisecond})
	b := &blocker{release: make(chan struct{})}
	defer close(b.release)
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(b)
	mustClaim(t, c, "/onboarding/api/redeem")
	go e.getFrom("127.0.0.1", "/onboarding/api/redeem")
	b.until(t, 1)
	if got := e.getFrom("127.0.0.1", "/onboarding/api/redeem"); got != http.StatusServiceUnavailable {
		t.Fatalf("a second request of one source answered %d", got)
	}
	go e.getFrom("127.0.0.2", "/onboarding/api/redeem")
	b.until(t, 2)

	shared := start(t, options{maxRequests: 10, maxPerSession: 10, maxPerSource: 1, queueWait: 200 * time.Millisecond,
		sharedSources: true})
	sb := &blocker{release: make(chan struct{})}
	defer close(sb.release)
	sc := shared.dial(t, "qits-onboarding-service")
	sc.Serve(sb)
	mustClaim(t, sc, "/onboarding/api/redeem")
	for range 3 {
		go shared.getFrom("127.0.0.1", "/onboarding/api/redeem")
	}
	sb.until(t, 3)
}

// A request body that trickles in, each read making a little progress,
// still ends once it falls behind the minimum rate.
func TestATricklingRequestBodyEnds(t *testing.T) {
	e := start(t, options{bodyTimeout: 500 * time.Millisecond, minRate: 1024})
	c := e.dial(t, "qits-onboarding-service")
	failed := make(chan error, 1)
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		failed <- err
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("POST /onboarding/api/redeem HTTP/1.1\r\nHost: " + publicHost + "\r\nContent-Length: 100000\r\n\r\n"))
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				if _, err := conn.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("the service read a whole body that was never sent")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a body at 10 bytes a second ran past the minimum rate")
	}
}

// A client that reads a response slowly is dropped once it falls behind
// the minimum rate, and its place frees.
func TestASlowReaderIsDropped(t *testing.T) {
	// The client reads 64 KiB every 10 ms (about 6 MiB/s), so every write
	// moves on within the 2 s body timeout and a timeout per write alone
	// would never end it; the minimum rate of this test, 64 MiB/s, does.
	e := start(t, options{bodyTimeout: 2 * time.Second, minRate: 64 << 20, maxRequests: 1, queueWait: 100 * time.Millisecond})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/onboarding/api/redeem/big" {
			_, _ = io.WriteString(w, "small")
			return
		}
		chunk := make([]byte, 64<<10)
		for range 4096 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /onboarding/api/redeem/big HTTP/1.1\r\nHost: " + publicHost + "\r\n\r\n"))
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				if _, err := conn.Read(buf); err != nil {
					return
				}
			}
		}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for {
		res, body := e.get(t, "/onboarding/api/redeem/small", nil)
		if res.StatusCode == http.StatusOK && body == "small" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a slow reader held its place past the minimum rate")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Every forwarded request ends at the longest duration, also a stream of
// server-sent events that keeps sending.
func TestARequestEndsAtTheLongestDuration(t *testing.T) {
	e := start(t, options{maxDuration: 500 * time.Millisecond})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for {
			if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	began := time.Now()
	res, err := e.public.Get(e.publicURL + "/onboarding/api/redeem")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if took := time.Since(began); took > 3*time.Second || took < 400*time.Millisecond {
		t.Fatalf("the stream ran %s, want about 500ms", took)
	}
}

// A request that is not forwarded, with a body that never comes, is
// answered and its connection closed; the body is not waited for.
func TestARequestThatIsNotForwardedClosesItsConnection(t *testing.T) {
	e := start(t, options{})
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("POST /nothing HTTP/1.1\r\nHost: " + publicHost + "\r\nQits-Key: " + e.key(t) + "\r\nContent-Length: 100000\r\n\r\n0123"))
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound || !res.Close {
		t.Fatalf("answered %d, close %v", res.StatusCode, res.Close)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("the connection stayed open for the body")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection stayed open for the body")
	}
}
