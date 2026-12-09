package story_test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-public-service/internal/claims"
)

// Eighth review, finding 1: one claimant filled the browser's cookie jar for
// the registrable domain through the redirects of one navigation, and
// Chrome evicted the platform session (set by the idp with
// Domain=example.test), the other claim's cookie and __Host-qpb. Only
// declared names are set now, so the public host holds at most
// claims.MaxCookies+1 cookies in a jar. The table is JSON, as the deployer
// hands it over.
func TestAClaimantCannotEvictOtherCookies(t *testing.T) {
	chrome := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1")
	table, err := claims.Parse(`{"version": 1, "claims": [
		{"principal": "application:qits-onboarding-service", "prefix": "/onboarding/api/redeem", "cookies": ["own"]},
		{"principal": "application:qits-githost-goservice", "prefix": "/githost/public", "cookies": ["aa", "ab"]},
		{"principal": "application:qits-githost-goservice", "prefix": "/githost/raw", "cookies": ["ga"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	e := start(t, options{claims: table.Claims})
	_, port, _ := net.SplitHostPort(e.addr)
	pub := "https://public.qits.example.test:" + port

	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", "qits-session=REAL; Path=/; Domain=example.test; Max-Age=3600; HttpOnly; SameSite=Lax; Secure")
		}
		fmt.Fprint(w, "idp got Cookie: "+r.Header.Get("Cookie"))
	}))
	defer idp.Close()
	_, idpPort, _ := net.SplitHostPort(idp.Listener.Addr().String())
	idpURL := "https://idp.qits.example.test:" + idpPort

	victim := e.dial(t, "qits-onboarding-service")
	victim.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/set") {
			w.Header().Add("Set-Cookie", "own=1; Max-Age=600")
		}
		fmt.Fprint(w, "onboarding got Cookie: "+r.Header.Get("Cookie"))
	}))
	mustClaim(t, victim, "/onboarding/api/redeem")

	// 12 hops over both prefixes, 16 new names on each: 192 cookies.
	attacker := e.dial(t, "qits-githost-goservice")
	attacker.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, _ := strconv.Atoi(r.URL.Query().Get("i"))
		for j := 0; j < 16; j++ {
			w.Header().Add("Set-Cookie", fmt.Sprintf("%c%c=1; Max-Age=600", 'a'+i, 'a'+j))
		}
		if i >= 12 {
			fmt.Fprintf(w, "flooded; attacker request carried %d cookies", strings.Count(r.Header.Get("Cookie"), "="))
			return
		}
		next := "/githost/public"
		if i+1 >= 6 {
			next = "/githost/raw"
		}
		if strings.HasPrefix(r.URL.Path, next) {
			w.Header().Set("Location", fmt.Sprintf("%s/flood?i=%d", next, i+1))
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a id=a href="%s/flood?i=%d">x</a><script>location.href=document.getElementById("a").href</script>`, next, i+1)
	}))
	mustClaim(t, attacker, "/githost/public", "/githost/raw")

	chrome(idpURL + "/login")
	chrome(pub + "/onboarding/api/redeem/set")
	if got := chrome(idpURL + "/echo"); got != "idp got Cookie: qits-session=REAL" {
		t.Fatalf("before: %q", got)
	}
	t.Log("the attacker's link:", chrome(pub+"/githost/public/flood?i=0"))
	if got := chrome(idpURL + "/echo"); got != "idp got Cookie: qits-session=REAL" {
		t.Errorf("after the flood the idp got %q, want qits-session=REAL", got)
	}
	if got := chrome(pub + "/onboarding/api/redeem/x"); got != "onboarding got Cookie: own=1" {
		t.Errorf("after the flood the other claim got %q, want own=1", got)
	}
	// The attacker kept only what it declared: aa, ab on /githost/public.
	if got := chrome(pub + "/githost/public/flood?i=12"); got != "flooded; attacker request carried 2 cookies" {
		t.Errorf("the attacker's own claim: %q", got)
	}
}
