package story_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/testclient"
)

// Ninth review, finding 1: qits-public answered any server name and Host.
// The node's other names (node.<domain>, the apex) point at the same
// address and the wildcard certificate covers them, so
// https://node.<domain>/<prefix> reached a claimant. Now a handshake for
// another name is refused with unrecognized_name, and a request for
// another Host gets 421 before it is routed.
func TestOnlyThePublicNameIsServed(t *testing.T) {
	e := start(t, options{})
	var reached atomic.Int32
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, "claimant")
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	_, port, _ := net.SplitHostPort(e.addr)

	for _, name := range []string{"node.example.test", "example.test", "idp.qits.example.test", "public.qits.example.test.evil", ""} {
		for _, protos := range [][]string{{"h2", "http/1.1"}, {"qits-public/1"}} {
			conn, err := tls.Dial("tcp", e.addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: protos})
			if err == nil {
				conn.Close()
				t.Errorf("server name %q, %v: handshake accepted", name, protos)
			} else if !strings.Contains(err.Error(), "unrecognized name") {
				t.Errorf("server name %q, %v: %v, want unrecognized name", name, protos, err)
			}
		}
	}
	// A registration with the right certificate but another name.
	opts := onboardingCert(e, t, time.Time{}, 0)
	opts.ServerName = "idp.qits.example.test"
	if _, err := testclient.Dial(t, opts); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
		t.Errorf("a registration for idp.qits.example.test: %v, want unrecognized name", err)
	}

	cases := map[string]int{
		publicHost:                    200,
		publicHost + ":" + port:       200,
		publicHost + ":8443":          421,
		"PUBLIC.qits.example.test":    421,
		publicHost + ".":              421,
		"node.example.test":           421,
		"node.example.test:" + port:   421,
		"example.test":                421,
		"idp.qits.example.test":       421,
		"[::1]:" + port:               421,
		"127.0.0.1:" + port:           421,
		publicHost + ":" + port + "x": 421,
	}
	for host, want := range cases {
		before := reached.Load()
		req, _ := http.NewRequest("GET", e.publicURL+"/onboarding/api/redeem/x", nil)
		req.Host = host
		res, err := e.public.Do(req)
		if err != nil {
			t.Fatalf("Host %q: %v", host, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("Host %q: %d %s, want %d", host, res.StatusCode, body, want)
		}
		if want == 421 {
			if reached.Load() != before {
				t.Errorf("Host %q reached the claimant", host)
			}
			if csp := res.Header.Get("Content-Security-Policy"); csp != server.HostPolicy {
				t.Errorf("Host %q: the 421 has CSP %q", host, csp)
			}
		}
	}
}

// Ninth review, finding 1, in headless Chrome (modelled on the review): a
// claimant's page sends a signed-in visitor to the idp's authorize, whose
// redirect target admits node.<domain>; the code must not reach the
// claimant. (The review's claimant held /auth, which is reserved now; this
// one holds its own prefix.)
func TestAClaimantGetsNoAuthorizationCodeThroughAnotherName(t *testing.T) {
	chrome := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP example.test 127.0.0.1")
	e := start(t, options{})
	_, port, _ := net.SplitHostPort(e.addr)
	prefix := "/onboarding/api/redeem"

	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Add("Set-Cookie", platformLogin)
			fmt.Fprint(w, "signed in")
		case "/authorize":
			c, err := r.Cookie("qits-session")
			if err != nil {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?code=CODE-OF-"+c.Value, http.StatusSeeOther)
		}
	}))
	defer idp.Close()
	_, idpPort, _ := net.SplitHostPort(idp.Listener.Addr().String())
	idpURL := "https://idp.qits.example.test:" + idpPort

	claimantSaw := &requests{}
	var codes atomic.Int32
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claimantSaw.add(r)
		if r.URL.Query().Has("code") {
			codes.Add(1)
		}
		switch r.URL.Path {
		case prefix + "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><script>location = %q</script></body></html>`,
				idpURL+"/authorize?client_id=qits-spa&response_type=code&redirect_uri=https://node.example.test:"+port+prefix+"/callback")
		case prefix + "/callback":
			fmt.Fprint(w, "claimant got "+r.URL.RawQuery)
		}
	}))
	mustClaim(t, c, prefix)

	chrome(idpURL + "/login")
	t.Logf("the claimant's page: %.200s", chrome("https://public.qits.example.test:"+port+prefix+"/page"))
	t.Logf("the apex: %.200s", chrome("https://example.test:"+port+prefix+"/callback?code=DIRECT"))
	if n := codes.Load(); n != 0 {
		t.Errorf("the claimant got %d authorization codes", n)
	}
	if n := len(claimantSaw.all()); n != 1 {
		t.Errorf("the claimant saw %d requests, want only its page", n)
	}
}
