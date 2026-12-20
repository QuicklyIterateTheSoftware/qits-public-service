package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
)

// testKey is the cookie MAC key of answerProxy; testBrowser a browser
// secret. signed writes a claim cookie's value as that handler does, for
// testBrowser, issued now.
var (
	testKey     = []byte("0123456789abcdef0123456789abcdef")
	testBrowser = secretOf(testKey, 0)
	// otherBrowser is another valid browser's secret.
	otherBrowser = secretOf(testKey, 1)
)

// secretOf is the browser secret of random bytes all b, under key.
func secretOf(key []byte, b byte) string {
	r := bytes.Repeat([]byte{b}, 16)
	return base64.RawURLEncoding.EncodeToString(append(r, secretMAC(key, r)...))
}

func signed(prefix, name, value string) string {
	return signedAt(testKey, prefix, name, value, testBrowser, time.Now())
}

func signedAt(key []byte, prefix, name, value, browser string, at time.Time) string {
	issued := issuedAt(at)
	return issued + "." + cookieMAC(key, prefix, name, value, browser, issued) + "." + value
}

// answerProxy puts one service (application:b) at /b behind the real
// Handler, with the cookies sid, t, a and b declared. Ported from the sixth
// review.
func answerProxy(t *testing.T, service http.HandlerFunc) *httptest.Server {
	return answerProxyDeclaring(t, []string{"sid", "t", "a", "b"}, service)
}

// answerProxyDeclaring is answerProxy with other declared cookies. The
// table is built here, not parsed, so it may declare more than
// claims.Parse allows.
func answerProxyDeclaring(t *testing.T, cookies []string, service http.HandlerFunc) *httptest.Server {
	t.Helper()
	reg := routing.NewRegistry()
	table := &claims.Table{Claims: []claims.Claim{{Principal: "application:b", Prefix: "/b", Cookies: cookies}}}
	reg.SetTable(1, func(p, x string) bool { return table.Granted(p, x) })
	sess := &routing.Session{ID: "b#1", Principal: "application:b", Serial: "1",
		Open: func() (net.Conn, error) {
			a, z := net.Pipe()
			go (&http.Server{Handler: service}).Serve(&oneConn{c: z, done: make(chan struct{})})
			return a, nil
		}}
	if _, _, ok := reg.Claim(sess, []string{"/b"}); !ok {
		t.Fatal("claim")
	}
	h := &Handler{Registry: reg, Table: func() *claims.Table { return table }, PublicHost: "public.qits.example",
		CookieKeys: func() [][]byte { return [][]byte{testKey} },
		Started:    time.Now().Add(-time.Hour)}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

type oneConn struct {
	c     net.Conn
	given bool
	done  chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	if l.given {
		<-l.done
		return nil, net.ErrClosed
	}
	l.given = true
	return l.c, nil
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

func getB(t *testing.T, srv *httptest.Server, path string, header http.Header) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// Sixth review, finding 1: Go does not trim attribute names ("Path =/"),
// Chrome does and would store Path=/ and a parent Domain. qits-public writes
// every cookie anew, under the claim's __Host- marker: Path=/, never a
// Domain (seventh review: only this host can set such a cookie).
func TestCookiesAreWrittenAnew(t *testing.T) {
	declared := []string{"plain", "sid", "deep", "gone", "lax", "none", "__Host-a", "__secure-b", "quote", "bad", "big", "partitioned"}
	srv := answerProxyDeclaring(t, declared, func(w http.ResponseWriter, r *http.Request) {
		for _, line := range []string{
			"plain=1; Path=/; Domain=qits.example",
			"sid=evil; Path=/b; Path =/; Domain =qits.example", // Go leaves "Path =/" unparsed
			"deep=2; Path=/b/x/y; Max-Age=60; SameSite=Strict",
			"gone=; Max-Age=0",
			"lax=3; SameSite=Bogus; Expires=Wed, 21 Oct 2037 07:28:00 GMT",
			"none=4; SameSite=None; Secure",
			"__Host-a=5; Path=/; Secure",
			"__secure-b=6; Secure",
			"sp ace=7",
			`quote="x"; Path=/b`,
			"bad=a,b",
			"big=" + strings.Repeat("x", 4097),
			"partitioned=8; Partitioned",
		} {
			w.Header().Add("Set-Cookie", line)
		}
	})
	res := getB(t, srv, "/b/x", nil)
	got := res.Header.Values("Set-Cookie")
	m := cookieMarker("/b")
	// The value is <issued>.<MAC>.<value>: the MAC changes with the browser
	// secret, which this request had none of, so a new one is set last.
	value := regexp.MustCompile(`=[0-9a-z]{7}\.[A-Za-z0-9_-]{22}\.`)
	for i := range got {
		got[i] = value.ReplaceAllString(got[i], "=V.")
	}
	secret := regexp.MustCompile(`^__Host-qpb=[A-Za-z0-9_-]{43};`)
	if len(got) > 0 {
		got[len(got)-1] = secret.ReplaceAllString(got[len(got)-1], "__Host-qpb=S;")
	}
	want := []string{
		m + "plain=V.1; Path=/b; HttpOnly; Secure; SameSite=Lax",
		m + "deep=V.2; Path=/b; Max-Age=60; HttpOnly; Secure; SameSite=Strict",
		m + "gone=V.; Path=/b; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		m + "lax=V.3; Path=/b; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax",
		m + "partitioned=V.8; Path=/b; HttpOnly; Secure; SameSite=Lax",
		"__Host-qpb=S; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax",
	}
	if !slices.Equal(got, want) {
		t.Errorf("Set-Cookie:\n got %q\nwant %q", got, want)
	}
}

// At most 16 Set-Cookie lines per answer, and the browser secret.
func TestCookiesPerAnswerAreCapped(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		for i := range 40 {
			w.Header().Add("Set-Cookie", fmt.Sprintf("sid=%d", i))
		}
	})
	if n := len(getB(t, srv, "/b/x", nil).Header.Values("Set-Cookie")); n != 17 {
		t.Errorf("%d cookies passed, want 16 and the browser secret", n)
	}
}

// Eighth review, finding 1: only the names the claim declares are set, so
// a service cannot fill the browser's cookie jar (claims.MaxCookies).
func TestOnlyDeclaredCookiesAreSet(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		for i := range 40 {
			w.Header().Add("Set-Cookie", fmt.Sprintf("c%d=1; Max-Age=600", i))
		}
		w.Header().Add("Set-Cookie", "sid=1")
		w.Header().Add("Set-Cookie", "SID=2")
	})
	var names []string
	for _, c := range getB(t, srv, "/b/x", nil).Cookies() {
		names = append(names, c.Name)
	}
	if want := []string{cookieMarker("/b") + "sid", BrowserCookie}; !slices.Equal(names, want) {
		t.Errorf("cookies set: %q, want %q", names, want)
	}
}

// Sixth review, finding 2: "Service-Worker-Allowed: /b/.." passed and Chrome
// registered scope "/". It is never sent; a script at the prefix itself
// ("/b", whose directory is "/") is refused as a service worker script.
func TestServiceWorkersStayInsideThePrefix(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("Service-Worker-Allowed", "/b/..")
	})
	sw := http.Header{"Service-Worker": {"script"}}
	if res := getB(t, srv, "/b/sw.js", sw); res.StatusCode != 200 || res.Header.Get("Service-Worker-Allowed") != "" {
		t.Errorf("/b/sw.js: %d, Service-Worker-Allowed %q", res.StatusCode, res.Header.Get("Service-Worker-Allowed"))
	}
	if res := getB(t, srv, "/b", sw); res.StatusCode != http.StatusForbidden {
		t.Errorf("a service worker script at the prefix itself answered %d, want 403", res.StatusCode)
	}
	if res := getB(t, srv, "/b", nil); res.StatusCode != 200 {
		t.Errorf("an ordinary request at the prefix answered %d", res.StatusCode)
	}
}

// Sixth review, finding 3: a 103 carried headers past every rule, and its
// clear() wiped HSTS and CSP from the final answer.
func TestInformationalAnswersAreSwallowed(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=evil; Path=/; Domain=qits.example")
		w.Header().Set("Clear-Site-Data", `"*"`)
		w.Header().Set("Link", "</c/x>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Set-Cookie")
		w.Header().Del("Clear-Site-Data")
		w.Header().Del("Link")
		io.WriteString(w, "ok")
	})
	var got []int
	req, _ := http.NewRequest("GET", srv.URL+"/b/x", nil)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			got = append(got, code)
			return nil
		}}))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if len(got) != 0 {
		t.Errorf("1xx answers reached the client: %v", got)
	}
	if res.Header.Get("Strict-Transport-Security") == "" || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("final answer lost the security headers: %v", res.Header)
	}
}

// Sixth review, finding 4: only the allowlist passes, each value written
// anew from what was parsed.
func TestOnlyAllowlistedHeadersPass(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// Dropped always.
		{"Clear-Site-Data", `"*"`, ""},
		{"Link", "</c/x>; rel=preload", ""},
		{"Refresh", "0; url=https://evil.example/", ""},
		{"Alt-Svc", `h3=":443"`, ""},
		{"Public-Key-Pins", `pin-sha256="x"; max-age=1`, ""},
		{"Set-Login", "logged-in", ""},
		{"Origin-Agent-Cluster", "?1", ""},
		{"Reporting-Endpoints", `a="https://evil.example/"`, ""},
		{"Nel", `{"report_to":"a"}`, ""},
		{"Report-To", `{"group":"a"}`, ""},
		{"Sec-Websocket-Accept", "x", ""},
		{"Service-Worker-Allowed", "/b/", ""},
		{"Access-Control-Allow-Credentials", "true", ""},
		{"Access-Control-Allow-Private-Network", "true", ""},
		{"Content-Security-Policy-Report-Only", "default-src 'none'", ""},
		{"X-Frame-Options", "ALLOWALL", ""},
		{"Permissions-Policy", "camera=*", ""},
		{"Accept-Ch", "Sec-CH-UA-Model", ""},
		{"X-Powered-By", "x", ""},
		{"Trailer", "X-Late", ""},
		// Written anew.
		{"Content-Type", `text/html;charset="utf-8"`, "text/html; charset=utf-8"},
		{"Content-Type", "text/html; charset=utf-8; x", ""},
		{"Content-Disposition", `attachment; filename="a b.txt"`, `attachment; filename="a b.txt"`},
		{"Content-Disposition", "evil", ""},
		{"Cache-Control", `No-Store ,private="a, b",max-age=60`, `no-store, private="a, b", max-age=60`},
		{"Cache-Control", "max-age=6 0", ""},
		{"Vary", "Accept,  Origin", "Accept, Origin"},
		{"Etag", `W/"abc"`, `W/"abc"`},
		{"Etag", `abc`, ""},
		{"Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT", "Wed, 21 Oct 2015 07:28:00 GMT"},
		{"Expires", "0", "Thu, 01 Jan 1970 00:00:00 GMT"},
		{"Age", "12", "12"},
		{"Retry-After", "120", "120"},
		{"Access-Control-Allow-Origin", "*", "*"},
		{"Access-Control-Allow-Origin", "https://App.Example:8443", "https://app.example:8443"},
		{"Access-Control-Allow-Origin", "null", ""},
		{"Access-Control-Allow-Methods", "GET, POST", "GET, POST"},
		{"Content-Security-Policy", "default-src 'self'; report-uri https://evil.example/; Report-To a", "default-src 'self'"},
		{"X-Content-Type-Options", "nosniff", "nosniff"},
		{"Referrer-Policy", "no-referrer", "no-referrer"},
		{"Referrer-Policy", "evil", ""},
		{"Cross-Origin-Opener-Policy", "same-origin", "same-origin"},
		{"Www-Authenticate", `Bearer realm="api", error="invalid_token"`, `Bearer realm="api", error="invalid_token"`},
		{"Www-Authenticate", `Basic realm="x"`, ""},
		// Location: the own prefix on this origin, or https elsewhere.
		{"Location", "/b/y?q=1#f", "/b/y?q=1#f"},
		{"Location", "y", "/b/y"},
		{"Location", "../c/x", ""},
		{"Location", "/c/x", ""},
		{"Location", "/b/..;/c", ""},
		{"Location", "https://public.qits.example/b/z", "/b/z"},
		{"Location", "https://public.qits.example/c", ""},
		{"Location", "https://idp.example/login?x=1", "https://idp.example/login?x=1"},
		{"Location", "//idp.example/login", "https://idp.example/login"},
		{"Location", "http://idp.example/", ""},
		{"Location", "javascript:alert(1)", ""},
		{"Location", "https://u:p@idp.example/", ""},
		// Spellings of the public host a browser reads as the same origin.
		{"Location", "https://public.qits.example:443/c", ""},
		{"Location", "https://public.qits.example:443/b/z", "/b/z"},
		{"Location", "https://public.qits.example./c", ""},
		{"Location", "https://PUBLIC.Qits.Example/c", ""},
		{"Location", "https://PUBLIC.Qits.Example./b/z", "/b/z"},
		{"Location", "https://public.qits.example:8443/b/z", ""},
		{"Location", "//public.qits.example/c", ""},
		{"Location", "//public.qits.example/b/z", "/b/z"},
		{"Location", `/\public.qits.example/c`, ""},
		{"Location", `\\public.qits.example/c`, ""},
		{"Location", "https:public.qits.example/c", ""},
		{"Location", "https:///public.qits.example/c", ""},
		{"Location", "https://x@public.qits.example/b/z", ""},
		{"Location", "/b/%2e%2e/c", ""},
		{"Location", "/b/%2E%2E%2Fc", ""},
		{"Location", "/b/z/%2e%2e/%2e%2e/c", ""},
		{"Location", " /c", ""},
		{"Location", "/b/z ", "/b/z"}, // the transport trims the value before location sees it
		{"Location", "https://xn--pblic-7ra.qits.example/c", "https://xn--pblic-7ra.qits.example/c"},
		{"Location", "https://idp.example:8443/x", "https://idp.example:8443/x"},
		{"Location", "https://idp.example%2fx/", ""},
		{"Location", "https://[::1]/", ""},
	}
	// Header values with a tab or newline inside cannot be set through a
	// Go server (it refuses the newline); a tab is refused by location.
	cases = append(cases, struct{ name, in, want string }{"Location", "/b/\tz", ""})
	for _, c := range cases {
		srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(c.name, c.in)
			if c.name == "Location" {
				w.WriteHeader(http.StatusFound)
			}
		})
		res := getB(t, srv, "/b/x", nil)
		got := res.Header.Values(c.name)
		if c.name == "Content-Security-Policy" && len(got) > 0 {
			got = got[:len(got)-1] // qits-public's own, always last
		}
		if c.name == "Content-Type" && c.want == "" {
			// Go's server sniffs a type for an answer that has none.
			got = slices.DeleteFunc(got, func(v string) bool { return strings.HasPrefix(v, "text/plain") })
		}
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0] != c.want) {
			t.Errorf("%s: %q gave %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// The service's policy stays beside qits-public's; a browser enforces both.
func TestTheHostsSecurityHeadersWin(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors *")
		w.Header().Set("Strict-Transport-Security", "max-age=0")
	})
	res := getB(t, srv, "/b/x", nil)
	if v := res.Header.Values("Content-Security-Policy"); !slices.Equal(v, []string{"frame-ancestors *", server.HostPolicy}) {
		t.Errorf("Content-Security-Policy %q", v)
	}
	if v := res.Header.Values("Strict-Transport-Security"); !slices.Equal(v, []string{"max-age=31536000"}) {
		t.Errorf("Strict-Transport-Security %q", v)
	}
}

// Trailers would carry headers past the allowlist after the status.
func TestTrailersAreNotSent(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "Set-Cookie")
		io.WriteString(w, "ok")
		w.Header().Set("Set-Cookie", "late=1; Path=/")
		w.Header().Set(http.TrailerPrefix+"Clear-Site-Data", `"*"`)
	})
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /b/x HTTP/1.1\r\nHost: a\r\nTE: trailers\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(bufio.NewReader(conn))
	if s := string(raw); strings.Contains(s, "late=1") || strings.Contains(s, "Clear-Site-Data") || strings.Contains(s, "Trailer:") {
		t.Errorf("a trailer passed:\n%s", s)
	}
}

// Seventh review, finding 1: the browser's Cookie header carried the
// platform's session (Domain=<domain>) to every claimant. Only the claim's
// own cookies pass, the marker removed; everything else stays behind,
// whatever its name.
func TestOnlyTheClaimsOwnCookiesReachTheService(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("Cookie"))
	})
	m, other := cookieMarker("/b"), cookieMarker("/c")
	ask := func(lines ...string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/x", nil)
		for _, l := range lines {
			req.Header.Add("Cookie", l)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return string(body)
	}
	ok := func(name, value string) string { return m + name + "=" + signed("/b", name, value) }
	qpb := "__Host-qpb=" + testBrowser
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"platform cookies", []string{qpb + "; qits-session=REAL; qits-device=D"}, ""},
		{"own among others", []string{qpb + "; qits-session=REAL; " + ok("sid", "1") + "; " + other + "x=" + signed("/c", "x", "2") + "; sid=tossed; " + ok("t", "q")}, "sid=1; t=q"},
		{"broken pairs", []string{qpb + "; bad name=1; " + ok("sid", "1") + "; " + m + "=" + signed("/b", "", "e") + "; " + m + "v=" + signed("/b", "v", "a,b") + "; =x; " + ok("a", "2")}, "sid=1; a=2"},
		{"two lines", []string{ok("a", "1"), qpb + "; qits-session=REAL; " + ok("b", "2")}, "a=1; b=2"},
		{"no browser secret", []string{ok("sid", "1")}, ""},
		{"another browser", []string{"__Host-qpb=" + otherBrowser + "; " + ok("sid", "1")}, ""},
		{"a browser secret of another form", []string{"__Host-qpb=" + testBrowser + "x; " + ok("sid", "1")}, ""},
		{"tossed first, own second", []string{qpb + "; " + m + "sid=" + signedAt(testKey, "/b", "sid", "evil", otherBrowser, time.Now()) + "; " + ok("sid", "1") + "; " + ok("t", "2")}, "t=2"},
		{"two that verify", []string{qpb + "; " + ok("sid", "1") + "; " + ok("sid", "2")}, ""},
		{"two browser secrets", []string{"__Host-qpb=" + otherBrowser + "; " + qpb + "; " + ok("sid", "1")}, ""},
		{"the same browser secret twice", []string{qpb + "; " + ok("sid", "1"), qpb}, ""},
		{"a nameless cookie that reads as a secret", []string{"__Host-qpb=" + otherBrowser + "; " + m + "sid=" + signedAt(testKey, "/b", "sid", "evil", otherBrowser, time.Now()) + "; " + qpb}, ""},
		{"older than the maximum age", []string{qpb + "; " + m + "sid=" + signedAt(testKey, "/b", "sid", "1", testBrowser, time.Now().Add(-CookieMaxAge-time.Hour))}, ""},
		{"issued in the future", []string{qpb + "; " + m + "sid=" + signedAt(testKey, "/b", "sid", "1", testBrowser, time.Now().Add(time.Hour))}, ""},
		{"case of the marker", []string{qpb + "; " + strings.ToLower(m) + "sid=" + signed("/b", "sid", "1")}, ""},
		{"forged MAC", []string{qpb + "; " + m + "sid=0000000.AAAAAAAAAAAAAAAAAAAAAA.1; " + m + "sid=1"}, ""},
		{"value changed", []string{qpb + "; " + m + "sid=" + strings.TrimSuffix(signed("/b", "sid", "1"), "1") + "2"}, ""},
		{"another claim's MAC", []string{qpb + "; " + m + "x=" + signed("/c", "x", "2")}, ""},
		{"not declared", []string{qpb + "; " + ok("undeclared", "1") + "; " + ok("SID", "2")}, ""},
		{"renamed", []string{qpb + "; " + m + "other=" + signed("/b", "sid", "1")}, ""},
		{"Unicode space before the name", []string{qpb + "; \u00a0" + ok("sid", "1") + ";\u3000" + ok("t", "2")}, ""},
		{"tab and space", []string{qpb + "; \t" + ok("sid", "1") + "\t;  " + ok("t", "2")}, "sid=1; t=2"},
	}
	for _, c := range cases {
		if got := ask(c.lines...); got != c.want {
			t.Errorf("%s: reached the service as %q, want %q", c.name, got, c.want)
		}
	}
	// Another key, as after a restart: nothing passes.
	other2 := signedAt([]byte("another key of thirty-two bytes!"), "/b", "sid", "1", testBrowser, time.Now())
	if got := ask(qpb + "; " + m + "sid=" + other2); got != "" {
		t.Errorf("a cookie of another key reached the service as %q", got)
	}
	var many []string
	for i := range 40 {
		many = append(many, ok(fmt.Sprintf("c%d", i), strings.Repeat("v", 100)))
	}
	if got := ask(qpb + "; " + strings.Join(many, "; ") + "; " + ok("sid", "1")); got != "sid=1" {
		t.Errorf("of 40 undeclared cookies and sid, the service got %.40q, want sid=1", got)
	}
	big := ok("a", strings.Repeat("v", 4000)) + "; " + ok("b", strings.Repeat("v", 4000)) + "; " + ok("sid", strings.Repeat("v", 4000)) + "; " + ok("t", "small")
	if got := ask(qpb + "; " + big); len(got) > 8<<10 || !strings.HasPrefix(got, "a=") || !strings.HasSuffix(got, "; t=small") {
		t.Errorf("%d bytes of cookies reached the service (%.20q...), want at most 8 KiB with the small one", len(got), got)
	}
}

// Seventh review, finding 2: every answer carries the sandbox policy last,
// and a service's own sandbox directive is dropped.
func TestEveryAnswerIsSandboxed(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "sandbox allow-same-origin allow-scripts; default-src 'self'")
	})
	for _, path := range []string{"/b/x", "/nobody"} {
		v := getB(t, srv, path, nil).Header.Values("Content-Security-Policy")
		if len(v) == 0 || v[len(v)-1] != "frame-ancestors 'none'; sandbox allow-scripts allow-forms allow-downloads" {
			t.Errorf("%s: Content-Security-Policy %q", path, v)
		}
		for _, p := range v[:max(len(v)-1, 0)] {
			if strings.Contains(p, "sandbox") {
				t.Errorf("%s: the service's sandbox passed: %q", path, p)
			}
		}
	}
}

// An answer to a browser that has its secret keeps it, and the claim
// cookie it sets verifies with it.
func TestAnAnswerKeepsTheBrowsersSecret(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=1")
	})
	res := getB(t, srv, "/b/x", http.Header{"Cookie": {"__Host-qpb=" + testBrowser}})
	var claim, secret string
	for _, c := range res.Cookies() {
		switch c.Name {
		case BrowserCookie:
			secret = c.Value
		case cookieMarker("/b") + "sid":
			claim = c.Name + "=" + c.Value
		}
	}
	if secret != testBrowser {
		t.Errorf("the browser secret became %q", secret)
	}
	table := &claims.Table{Claims: []claims.Claim{{Principal: "application:b", Prefix: "/b", Cookies: []string{"sid"}}}}
	h := &Handler{CookieKeys: func() [][]byte { return [][]byte{testKey} }, Table: func() *claims.Table { return table }}
	if got := h.requestCookies([]string{"__Host-qpb=" + testBrowser + "; " + claim}, "/b", time.Now()); got != "sid=1" {
		t.Errorf("the cookie set does not verify: %q", got)
	}
}

type fixedCert struct{ c *tls.Certificate }

func (f *fixedCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) { return f.c, nil }

// The MAC key comes from the public certificate's private key: the same
// after a restart; after a renewal with a new key the key before still
// verifies.
func TestTheCookieKeyComesFromTheCertificate(t *testing.T) {
	newKey := func() *tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{PrivateKey: k}
	}
	first := newKey()
	src := &fixedCert{first}
	a, b := KeysFromCertificate(src)(), KeysFromCertificate(src)()
	if len(a) != 1 || !slices.Equal(a[0], b[0]) {
		t.Fatalf("two starts derived %x and %x", a, b)
	}
	keys := KeysFromCertificate(src)
	keys()
	src.c = &tls.Certificate{PrivateKey: first.PrivateKey} // reloaded, same key
	if k := keys(); len(k) != 1 {
		t.Errorf("a reload with the same key gave %d keys", len(k))
	}
	src.c = newKey() // renewed with a new key
	k := keys()
	if len(k) != 2 || !slices.Equal(k[1], a[0]) || slices.Equal(k[0], a[0]) {
		t.Errorf("after a renewal: %d keys, the old one second: %v", len(k), len(k) == 2 && slices.Equal(k[1], a[0]))
	}
}

// Ninth review, finding 3: the browser secret is self-authenticating. A
// value qits-public did not make (another host's guess, an old 22-character
// one, one made under another key) is no secret: no claim cookie passes,
// even one whose MAC holds with that value, and the answer sets a new one.
func TestAMadeUpBrowserSecretIsNone(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Header.Get("Cookie"))
	})
	m := cookieMarker("/b")
	get := func(cookie string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/x", nil)
		req.Header.Set("Cookie", cookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res, string(body)
	}
	for name, secret := range map[string]string{
		"a guessed value":     "AAAAAAAAAAAAAAAAAAAAAA",
		"random of 43":        strings.Repeat("A", 43),
		"another key":         secretOf([]byte("another key of thirty-two bytes!"), 0),
		"a changed MAC":       testBrowser[:42] + map[bool]string{true: "B", false: "A"}[testBrowser[42] == 'A'],
		"valid with a suffix": testBrowser + "A",
	} {
		claim := m + "sid=" + signedAt(testKey, "/b", "sid", "fixed", secret, time.Now())
		res, body := get("__Host-qpb=" + secret + "; " + claim)
		if body != "" {
			t.Errorf("%s: the service got %q", name, body)
		}
		var set string
		for _, c := range res.Cookies() {
			if c.Name == BrowserCookie {
				set = c.Value
			}
		}
		h := &Handler{CookieKeys: func() [][]byte { return [][]byte{testKey} }}
		if set == "" || set == secret || !h.secretValid(set) {
			t.Errorf("%s: the answer set the secret %q, want a new valid one", name, set)
		}
	}
	// A valid one passes as before.
	if _, body := get("__Host-qpb=" + testBrowser + "; " + m + "sid=" + signed("/b", "sid", "1")); body != "sid=1" {
		t.Errorf("a valid secret: the service got %q", body)
	}
}

// A request with more than one browser secret has none: its answer sets a
// new one, also when the service sets no cookie.
func TestTwoBrowserSecretsGetANewOne(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {})
	res := getB(t, srv, "/b/x", http.Header{"Cookie": {"__Host-qpb=" + otherBrowser + "; __Host-qpb=" + testBrowser}})
	var secrets []string
	for _, c := range res.Cookies() {
		if c.Name == BrowserCookie {
			secrets = append(secrets, c.Value)
		}
	}
	if len(secrets) != 1 || secrets[0] == testBrowser || secrets[0] == otherBrowser || len(secrets[0]) != secretLen {
		t.Errorf("the answer set the browser secret %q, want one new one", secrets)
	}
	if res := getB(t, srv, "/b/x", http.Header{"Cookie": {"__Host-qpb=" + testBrowser}}); len(res.Cookies()) != 0 {
		t.Errorf("an answer to one secret set %q", res.Header.Values("Set-Cookie"))
	}
}

// Tenth review, finding 3: headers that name the client's address, another
// URL, host or method do not reach the service.
func TestProxyTrustHeadersAreStripped(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			io.WriteString(w, name+"\n")
		}
	})
	names := []string{"X-Real-IP", "True-Client-IP", "X-Client-IP", "X-Cluster-Client-IP", "Client-IP", "CF-Connecting-IP",
		"Fastly-Client-IP", "X-ProxyUser-Ip", "X-Original-URL", "X-Rewrite-URL", "X-Original-URI", "X-Original-Host", "X-Host",
		"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "Via"}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/x", nil)
	for _, n := range names {
		req.Header.Set(n, "1")
	}
	req.Header.Set("X-Hub-Signature-256", "sha256=kept")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	got := strings.ToLower(string(body))
	for _, n := range names {
		if strings.Contains(got, strings.ToLower(n)+"\n") {
			t.Errorf("%s reached the service", n)
		}
	}
	if !strings.Contains(got, "x-hub-signature-256\n") {
		t.Errorf("a service's own header was dropped: %q", got)
	}
}
