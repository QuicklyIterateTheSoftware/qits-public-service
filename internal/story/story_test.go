// Package story_test runs qits-public end to end in one process: the claim
// table from a fake qits-deployments, the registration listener with a test
// CA and real workload certificates, the public TLS listener, and small
// claiming services (testclient).
package story_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/claims"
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

// deployments is a fake qits-deployments: GET /deployments/api/public-claims
// with an ETag equal to the version.
type deployments struct {
	mu    sync.Mutex
	table claims.Table
	gets  atomic.Int64
}

func (d *deployments) set(claimsList ...claims.Claim) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.table = claims.Table{Version: d.table.Version + 1, Claims: claimsList}
}

// restore serves a table with a LOWER version, as a deployer restored from a
// backup would.
func (d *deployments) restore(version int64, claimsList ...claims.Claim) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.table = claims.Table{Version: version, Claims: claimsList}
}

func (d *deployments) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.gets.Add(1)
	d.mu.Lock()
	t := d.table
	d.mu.Unlock()
	etag := `"` + strconv.FormatInt(t.Version, 10) + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(t)
}

type env struct {
	ca           *testpki.CA
	deployments  *deployments
	keeper       *claims.Keeper
	registry     *routing.Registry
	reg          *register.Server
	publicURL    string
	registerAddr string
	public       *http.Client
}

type options struct {
	holdWindow time.Duration
	holdMax    time.Duration
	networks   string
	claims     []claims.Claim
}

func start(t *testing.T, o options) *env {
	t.Helper()
	ca := testpki.NewCA(t, "qits test CA")
	d := &deployments{}
	if o.claims == nil {
		o.claims = []claims.Claim{
			{Principal: onboarding, Prefix: "/onboarding/api/redeem"},
			{Principal: githost, Prefix: "/githost/public"},
		}
	}
	d.set(o.claims...)
	fake := httptest.NewServer(http.StripPrefix("/deployments/api/public-claims", d))
	t.Cleanup(fake.Close)

	registry := routing.NewRegistry()
	serverCert := ca.Application(t, envName, "qits-public")
	if o.networks == "" {
		o.networks = "127.0.0.0/8"
	}
	_, network, err := net.ParseCIDR(o.networks)
	if err != nil {
		t.Fatal(err)
	}
	reg := &register.Server{
		Registry:    registry,
		Certificate: func() *tls.Certificate { return &serverCert },
		ClientCAs:   ca.Pool,
		Networks:    []*net.IPNet{network},
		TaskID:      "task-1",
	}
	keeper := &claims.Keeper{
		Client:   &claims.Client{URL: fake.URL + "/deployments/api/public-claims"},
		Interval: time.Hour,
		MinGap:   10 * time.Millisecond,
		OnChange: func(seq uint64, _, t *claims.Table) { reg.Apply(seq, t) },
	}
	reg.Claims = keeper
	if err := keeper.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}

	regLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go reg.Serve(regLn)
	t.Cleanup(reg.Close)

	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), ca.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	if o.holdMax == 0 {
		o.holdMax = 2 * time.Second
	}
	handler := &proxy.Handler{
		Registry: registry, Table: keeper.Table, PublicHost: publicHost,
		Started: time.Now(), HoldWindow: o.holdWindow, HoldMax: o.holdMax,
	}
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pub := server.Public("", handler, certs)
	go pub.ServeTLS(pubLn, "", "")
	t.Cleanup(func() { pub.Close() })

	return &env{
		ca: ca, deployments: d, keeper: keeper, registry: registry, reg: reg,
		publicURL:    "https://" + pubLn.Addr().String(),
		registerAddr: regLn.Addr().String(),
		public: &http.Client{Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: ca.Pool(), ServerName: publicHost},
			ForceAttemptHTTP2: true,
		}},
	}
}

// dial connects a claiming service of the application name.
func (e *env) dial(t *testing.T, name string) *testclient.Client {
	t.Helper()
	c, err := testclient.Dial(t, testclient.Options{
		Addr: e.registerAddr, Cert: e.ca.Application(t, envName, name),
		Roots: e.ca.Pool(), ServerName: envName + "-qits-public",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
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
func echo(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"served-by": name, "path": r.URL.RequestURI(), "host": r.Host, "header": r.Header})
	})
}

type echoed struct {
	ServedBy string              `json:"served-by"`
	Path     string              `json:"path"`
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
	want := map[string]string{
		"X-Forwarded-Proto":    "https",
		"X-Forwarded-Host":     publicHost,
		"X-Qits-Public-Prefix": "/onboarding/api/redeem",
		"Forwarded":            `for="_swarm-ingress";proto=https`,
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
	if csp := res.Header.Values("Content-Security-Policy"); len(csp) != 1 || csp[0] != "frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy %q", csp)
	}
}

// Criterion 2: a path nobody declared answers 404; so do the reserved paths,
// a path that only shares a name start with a prefix, and an undeclared path
// beside a claimed one.
func TestAnUnclaimedPathAnswers404(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("onboarding"))
	mustClaim(t, c, "/onboarding/api/redeem")
	for _, p := range []string{"/", "/q/health", "/.well-known/acme-challenge/x", "/onboarding/api/redeemx", "/onboarding/api", "/nothing"} {
		if res, _ := e.get(t, p, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d", p, res.StatusCode)
		}
	}
	if res, _ := e.get(t, "/onboarding/api/redeem/../../../q", nil); res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusNotFound {
		t.Errorf("a dot-segment path answered %d", res.StatusCode)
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
		Addr: e.registerAddr, Roots: e.ca.Pool(), ServerName: envName + "-qits-public",
		Cert: e.ca.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:project:p1"}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := project.Claim("/onboarding/api/redeem"); m.Op != "refused" || m.Reason != routing.BadIdentity {
		t.Errorf("a project principal: %+v", m)
	}
}

// The handshake refuses a certificate of another CA, one without clientAuth,
// a client without the ALPN, and a connection outside the allowed networks.
func TestTheRegistrationListenerRefusesStrangers(t *testing.T) {
	e := start(t, options{})
	other := testpki.NewCA(t, "another CA")
	try := func(e *env, name string, o testclient.Options) {
		t.Helper()
		o.Addr, o.Roots, o.ServerName = e.registerAddr, e.ca.Pool(), envName+"-qits-public"
		c, err := testclient.Dial(t, o)
		if err == nil {
			// TLS 1.3 reports a refused client certificate on the first read.
			if _, err = c.Claim("/onboarding/api/redeem"); err == nil {
				t.Errorf("%s: a claim got through", name)
			}
		}
	}
	try(e, "another CA", testclient.Options{Cert: other.Application(t, envName, "qits-onboarding-service")})
	try(e, "no clientAuth", testclient.Options{Cert: e.ca.Issue(t, testpki.Spec{
		URIs: []string{"urn:qits:principal:application:qits-onboarding-service"}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})})
	try(e, "another protocol", testclient.Options{Cert: e.ca.Application(t, envName, "qits-onboarding-service"), ALPN: []string{"h2"}})

	closed := start(t, options{networks: "10.231.0.0/20"})
	try(closed, "outside qits-private", testclient.Options{Cert: closed.ca.Application(t, envName, "qits-onboarding-service")})
}

// A prefix the table did not hold yet is fetched again before a refusal: a
// start-first task may claim a prefix its own deploy just declared.
func TestANewlyDeclaredPrefixIsFetchedBeforeRefusing(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(echo("githost"))
	e.deployments.set(
		claims.Claim{Principal: onboarding, Prefix: "/onboarding/api/redeem"},
		claims.Claim{Principal: githost, Prefix: "/githost/public"},
		claims.Claim{Principal: githost, Prefix: "/githost/new"},
	)
	time.Sleep(20 * time.Millisecond) // past MinGap
	mustClaim(t, c, "/githost/public", "/githost/new")
	if res, _ := e.get(t, "/githost/new/x", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("answered %d", res.StatusCode)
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
	e := start(t, options{})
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
	if res, _ := late.get(t, "/nobody", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("an undeclared path: %d", res.StatusCode)
	}
}

// A table change that moves a prefix away revokes it: the session is told and
// the path no longer goes there.
func TestATableChangeRevokesAMovedPrefix(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(echo("githost"))
	mustClaim(t, c, "/githost/public")
	e.deployments.set(claims.Claim{Principal: onboarding, Prefix: "/githost/public"})
	time.Sleep(20 * time.Millisecond)
	if err := e.keeper.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(c.Revoked()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r := c.Revoked(); len(r) != 1 || len(r[0].Prefixes) != 1 || r[0].Prefixes[0] != "/githost/public" {
		t.Fatalf("revoked: %+v", r)
	}
	if res, body := e.get(t, "/githost/public/ping", nil); strings.Contains(body, "githost") {
		t.Errorf("the revoked prefix still routes: %d %s", res.StatusCode, body)
	}
}

// Cookies: only those with a Path inside the prefix and no Domain pass.
func TestOnlyCookiesInsideThePrefixPass(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, line := range []string{
			"inside=1; Path=/onboarding/api/redeem; Secure; HttpOnly",
			"deeper=1; Path=/onboarding/api/redeem/x",
			"root=1; Path=/",
			"nopath=1",
			"domain=1; Path=/onboarding/api/redeem; Domain=qits.example.test",
			"sibling=1; Path=/onboarding/api/redeemx",
		} {
			w.Header().Add("Set-Cookie", line)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	res, _ := e.get(t, "/onboarding/api/redeem", nil)
	var names []string
	for _, ck := range res.Cookies() {
		names = append(names, ck.Name)
	}
	if strings.Join(names, ",") != "inside,deeper" {
		t.Errorf("cookies passed: %v", names)
	}
	if csp := res.Header.Values("Content-Security-Policy"); len(csp) != 2 {
		t.Errorf("Content-Security-Policy: %q, want the service's and frame-ancestors", csp)
	}
}

// A WebSocket upgrade passes end to end: the 101 and then raw bytes both ways.
func TestAWebSocketUpgradePasses(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n")
		_ = rw.Flush()
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = rw.WriteString("echo " + line)
			_ = rw.Flush()
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	conn, err := tls.Dial("tcp", strings.TrimPrefix(e.publicURL, "https://"), &tls.Config{
		RootCAs: e.ca.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /onboarding/api/redeem/ws HTTP/1.1\r\nHost: "+publicHost+"\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("answered %d", res.StatusCode)
	}
	for _, msg := range []string{"hello\n", "again\n"} {
		_, _ = io.WriteString(conn, msg)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := br.ReadString('\n')
		if err != nil || got != "echo "+msg {
			t.Fatalf("got %q %v", got, err)
		}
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
			client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool(), ServerName: publicHost}}}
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
// beyond its prefix, or allow every origin with credentials.
func TestHeadersThatActOnTheWholeOriginAreDropped(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Clear-Site-Data", `"*"`)
		h.Set("Strict-Transport-Security", "max-age=0")
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Credentials", "true")
		switch r.URL.Path {
		case "/onboarding/api/redeem/sw-wide":
			h.Set("Service-Worker-Allowed", "/")
		case "/onboarding/api/redeem/sw-inside":
			h.Set("Service-Worker-Allowed", "/onboarding/api/redeem/")
		case "/onboarding/api/redeem/cors-plain":
			h.Del("Access-Control-Allow-Credentials")
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	res, _ := e.get(t, "/onboarding/api/redeem/sw-wide", nil)
	for _, name := range []string{"Clear-Site-Data", "Service-Worker-Allowed", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
		if v := res.Header.Values(name); len(v) != 0 {
			t.Errorf("%s passed: %q", name, v)
		}
	}
	if v := res.Header.Values("Strict-Transport-Security"); len(v) != 1 || v[0] != server.HSTS {
		t.Errorf("Strict-Transport-Security %q, want qits-public's alone", v)
	}
	res, _ = e.get(t, "/onboarding/api/redeem/sw-inside", nil)
	if v := res.Header.Get("Service-Worker-Allowed"); v != "/onboarding/api/redeem/" {
		t.Errorf("a scope inside the prefix was dropped: %q", v)
	}
	res, _ = e.get(t, "/onboarding/api/redeem/cors-plain", nil)
	if v := res.Header.Get("Access-Control-Allow-Origin"); v != "*" {
		t.Errorf("a wildcard origin without credentials was dropped: %q", v)
	}
	res, _ = e.get(t, "/nobody", nil)
	if v := res.Header.Get("Strict-Transport-Security"); v != server.HSTS {
		t.Errorf("a 404 carries Strict-Transport-Security %q", v)
	}
}

// A restored deployer serves a lower version that no longer grants a prefix:
// qits-public applies it anyway, revokes the prefix and refuses a new claim.
func TestARestoredDeployerWithALowerVersionRevokes(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(echo("githost"))
	mustClaim(t, c, "/githost/public")
	e.deployments.restore(0, claims.Claim{Principal: onboarding, Prefix: "/onboarding/api/redeem"})
	time.Sleep(20 * time.Millisecond)
	if err := e.keeper.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := e.registry.Pick("/githost/public/ping"); ok {
		t.Fatal("a grant the restored table withdrew is still in force")
	}
	time.Sleep(20 * time.Millisecond)
	if m, _ := c.Claim("/githost/public"); m.Op != "refused" || m.Reason != routing.NotDeclared {
		t.Fatalf("a claim against the restored table: %+v", m)
	}
}
