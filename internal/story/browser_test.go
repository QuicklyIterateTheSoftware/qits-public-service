package story_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/cors"
)

// The seventh review's checks in headless Chrome. The public host shares
// its site, and the platform session cookie's Domain (example.test here),
// with the private hosts. Skipped where no browser is installed, except in
// CI.

// browserBinary is Chrome's headless shell, the build of Chrome that
// Playwright runs headless: chrome-headless-shell on PATH, else the newest
// under PLAYWRIGHT_BROWSERS_PATH (the CI image: /ms-playwright), else under
// ~/.cache/ms-playwright. Not the full Chrome: Chrome for Testing 153 with
// --headless=new --dump-dom never prints the page nor exits, on a
// workstation as in the CI image (Chrome 151 does), so every check timed
// out in CI. The shell is the same Blink and network stack. Without it the
// test skips on a workstation and fails in a CI step (QITS_CI_SHA set), so
// CI never passes without the browser checks.
func browserBinary(t *testing.T) string {
	t.Helper()
	if bin, err := exec.LookPath("chrome-headless-shell"); err == nil {
		return bin
	}
	var roots []string
	if p := os.Getenv("PLAYWRIGHT_BROWSERS_PATH"); p != "" {
		roots = append(roots, p)
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, ".cache", "ms-playwright"))
	}
	for _, root := range roots {
		found, _ := filepath.Glob(filepath.Join(root, "chromium_headless_shell-*", "chrome-headless-shell-*", "chrome-headless-shell"))
		// The newest revision: the directory names end in a number.
		slices.SortFunc(found, func(a, b string) int { return revision(b) - revision(a) })
		for _, bin := range found {
			if st, err := os.Stat(bin); err == nil && st.Mode()&0o111 != 0 {
				return bin
			}
		}
	}
	if os.Getenv("QITS_CI_SHA") != "" {
		t.Fatal("no chrome-headless-shell (PATH, PLAYWRIGHT_BROWSERS_PATH): in CI the browser checks must run")
	}
	t.Skip("no chrome-headless-shell (PATH, PLAYWRIGHT_BROWSERS_PATH, ~/.cache/ms-playwright): the browser checks need one")
	return ""
}

// revision is the number at the end of a Playwright browser directory
// (chromium_headless_shell-1243), 0 when there is none.
func revision(bin string) int {
	dir := filepath.Base(filepath.Dir(filepath.Dir(bin)))
	n, _ := strconv.Atoi(dir[strings.LastIndex(dir, "-")+1:])
	return n
}

// chromeFlags are what Chrome needs in a CI step container, and nothing
// it would do on its own:
//   - --no-sandbox: the step container offers no user namespace (unshare
//     fails) and sets no_new_privs, so Chrome's sandbox cannot start.
//     Acceptable in a test: Chrome loads only pages of the test's own
//     servers on loopback.
//   - --disable-dev-shm-usage: /dev/shm of a container is 64 MiB.
//   - --disable-gpu: there is none.
//   - no network of its own (component updates, safe browsing, metrics,
//     GCM): Chrome tried to reach Google from the CI step.
//   - --enable-logging=stderr: a failed load names its net::ERR_ code.
//   - its own profile per chromeAt (--user-data-dir), so cookies persist
//     between that chromeAt's pages and nowhere else.
var chromeFlags = []string{"--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
	"--disable-background-networking", "--disable-component-update", "--disable-default-apps",
	"--disable-sync", "--no-first-run", "--metrics-recording-only", "--disable-breakpad",
	"--ignore-certificate-errors", "--enable-logging=stderr"}

// pageTimeout is how long one page may take. The shell answers in about a
// second; a CI node runs several steps at once.
const pageTimeout = 30 * time.Second

// chromeAt runs headless Chrome with one profile (cookies persist from one
// call to the next) and returns the page's body text after scripts ran.
// A run that hits pageTimeout, or whose load failed with
// ERR_NETWORK_CHANGED, is tried once more; a run that ends with a wrong
// page or another load error is not (the caller sees it).
func chromeAt(t *testing.T, extra ...string) func(url string) string {
	t.Helper()
	bin := browserBinary(t)
	dir := t.TempDir()
	return func(url string) string {
		t.Helper()
		args := append(append(append([]string{}, chromeFlags...), "--user-data-dir="+dir,
			"--virtual-time-budget=4000", "--dump-dom"), extra...)
		out, timedOut, err := runChrome(bin, append(args, url))
		if timedOut || networkChanged(err) {
			t.Logf("chrome %s: no answer in %s or the machine's network changed, trying once more: %v", url, pageTimeout, err)
			out, timedOut, err = runChrome(bin, append(args, url))
		}
		if err != nil {
			t.Logf("chrome %s: %v (timed out: %v)", url, err, timedOut)
		}
		dom := out
		if i := strings.Index(dom, "<body>"); i >= 0 {
			dom = dom[i+len("<body>"):]
		}
		dom = strings.TrimSuffix(strings.TrimSpace(dom), "</body></html>")
		dom = strings.ReplaceAll(dom, `<pre style="word-wrap: break-word; white-space: pre-wrap;">`, "")
		return strings.TrimSpace(strings.ReplaceAll(dom, "</pre>", ""))
	}
}

// networkChanged says whether Chrome's page load failed because the
// machine's network interfaces changed (Docker creating a network on a
// workstation): not a result of the page.
func networkChanged(err error) bool {
	return err != nil && strings.Contains(err.Error(), "net::ERR_NETWORK_CHANGED")
}

// reaper makes the test process the subreaper of its descendants once:
// Chrome's children left behind when Chrome ends are then the test's to
// reap (runChrome), not the container's first process's, which in a CI
// step (no init) reaps nothing.
var reaper sync.Once

// runChrome runs Chrome in a process group of its own, up to pageTimeout,
// then kills what is left of the group and reaps it.
func runChrome(bin string, args []string) (string, bool, error) {
	reaper.Do(func() { _ = setSubreaper() })
	var out strings.Builder
	cmd := exec.Command(bin, args...)
	cmd.Stdout = &out
	cmd.Stderr = &lastBytes{n: 2048}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return "", false, err
	}
	pgid := cmd.Process.Pid
	var timedOut atomic.Bool
	timer := time.AfterFunc(pageTimeout, func() {
		timedOut.Store(true)
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	})
	err := cmd.Wait()
	timer.Stop()
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	reapGroup(pgid)
	if err != nil {
		err = fmt.Errorf("%w; stderr ends: %s", err, cmd.Stderr)
	}
	return out.String(), timedOut.Load(), err
}

// lastBytes keeps the last n bytes written to it.
type lastBytes struct {
	n int
	b []byte
}

func (l *lastBytes) Write(p []byte) (int, error) {
	l.b = append(l.b, p...)
	if len(l.b) > l.n {
		l.b = l.b[len(l.b)-l.n:]
	}
	return len(p), nil
}

func (l *lastBytes) String() string { return string(l.b) }

// requests records what a test server saw.
type requests struct {
	mu  sync.Mutex
	saw []string
}

func (r *requests) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.saw = append(r.saw, req.Method+" "+req.URL.Path+" Origin: "+req.Header.Get("Origin")+" Cookie: "+req.Header.Get("Cookie"))
}

func (r *requests) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.saw...)
}

const platformLogin = "qits-session=REAL-PLATFORM-SESSION; Path=/; Domain=example.test; Max-Age=3600; HttpOnly; SameSite=Lax; Secure"

// A visitor signed in to the platform opens claimant pages. The claimant
// gets nothing of the platform session; its page can neither plant a
// cookie for the parent domain nor send the session along with a
// same-site POST to the idp. The claimant's own cookies and a plain form
// POST to its own path still work.
func TestAClaimantGetsNothingOfThePlatformSession(t *testing.T) {
	chrome := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1")
	e := start(t, options{})
	_, port, _ := net.SplitHostPort(e.addr)
	public := "https://public.qits.example.test:" + port + "/onboarding/api/redeem"

	idpSaw := &requests{}
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idpSaw.add(r)
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", platformLogin)
		}
		fmt.Fprint(w, "idp got Cookie: "+r.Header.Get("Cookie"))
	}))
	defer idp.Close()
	_, idpPort, _ := net.SplitHostPort(idp.Listener.Addr().String())
	idpURL := "https://idp.qits.example.test:" + idpPort

	claimantSaw := &requests{}
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claimantSaw.add(r)
		switch strings.TrimPrefix(r.URL.Path, "/onboarding/api/redeem") {
		case "/leak":
			fmt.Fprint(w, "claimant received Cookie: "+r.Header.Get("Cookie"))
		case "/set":
			// Max-Age: each chromeAt call is a new Chrome, which keeps
			// only persistent cookies.
			w.Header().Add("Set-Cookie", "own=1; Path=/onboarding/api/redeem; Max-Age=600")
			w.Header().Add("Set-Cookie", "strict=1; Max-Age=600; SameSite=Strict")
			fmt.Fprint(w, "set")
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body>wait<script>
const r = [];
try { document.cookie = "qits-session=ATTACKER-SESSION; Domain=example.test; Path=/echo; Secure; Max-Age=3600"; r.push("cookie write: no error"); } catch (e) { r.push("cookie write: " + e.name); }
try { localStorage.setItem("a", "1"); r.push("storage: written"); } catch (e) { r.push("storage: " + e.name); }
r.push("origin: " + self.origin);
fetch(%q, {method: "POST", credentials: "include", mode: "no-cors", body: "x"})
  .then(() => r.push("idp post: sent"), e => r.push("idp post: " + e))
  .then(() => fetch("/onboarding/api/redeem/leak", {credentials: "include"}))
  .then(res => res.text().then(t => r.push("own fetch: read " + t)), e => r.push("own fetch: " + e.name))
  .finally(() => { document.body.textContent = r.join(" | "); });
</script></body></html>`, idpURL+"/state-change")
		case "/form":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><form method=post action="/onboarding/api/redeem/post"><input name=a value=1></form>
<script>document.forms[0].submit()</script></body></html>`)
		case "/post":
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "%s %s with Cookie: %s", r.Method, body, r.Header.Get("Cookie"))
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")

	steps := []struct{ name, url string }{
		{"sign in at the private idp", idpURL + "/login"},
		{"open a public path of the claimant", public + "/leak"},
		{"open the claimant's page", public + "/page"},
		{"later, the private idp", idpURL + "/echo"},
		{"the claimant sets its own cookie", public + "/set"},
		{"a form on the claimant's page posts to its own path", public + "/form"},
		{"a link opened later", public + "/leak"},
	}
	got := map[string]string{}
	for _, s := range steps {
		got[s.name] = chrome(s.url)
		t.Logf("%s: %s", s.name, got[s.name])
	}
	for _, s := range idpSaw.all() {
		t.Logf("idp saw: %s", s)
	}
	for _, s := range claimantSaw.all() {
		t.Logf("claimant saw: %s", s)
	}

	if !strings.Contains(got["sign in at the private idp"], "idp got") {
		t.Fatal("the sign-in did not load")
	}
	if g := got["open a public path of the claimant"]; g != "claimant received Cookie:" {
		t.Errorf("the claimant received cookies: %q", g)
	}
	page := got["open the claimant's page"]
	for _, want := range []string{"cookie write: SecurityError", "storage: SecurityError", "origin: null", "idp post: sent", "own fetch: TypeError"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page reported %q, want %q in it", page, want)
		}
	}
	posted := false
	for _, s := range idpSaw.all() {
		if strings.HasPrefix(s, "POST /state-change") {
			posted = true
			if strings.Contains(s, "REAL-PLATFORM-SESSION") || !strings.Contains(s, "Origin: null") {
				t.Errorf("the page's POST reached the idp as %q", s)
			}
		}
	}
	if !posted {
		t.Error("the page's POST never reached the idp: the check proves nothing")
	}
	if g := got["later, the private idp"]; strings.Contains(g, "ATTACKER") || !strings.Contains(g, "REAL-PLATFORM-SESSION") {
		t.Errorf("the idp later got %q", g)
	}
	for _, s := range claimantSaw.all() {
		if strings.Contains(s, "REAL-PLATFORM-SESSION") {
			t.Errorf("the claimant saw the platform session: %q", s)
		}
	}
	// A form POST from the sandboxed page arrives, with "Origin: null" and
	// without the claimant's cookies: the page's origin is opaque, so the
	// POST is cross-site, and SameSite Lax and Strict cookies stay home.
	// A top-level GET (a link, a typed address) carries them.
	if g := got["a form on the claimant's page posts to its own path"]; g != "POST a=1 with Cookie:" {
		t.Errorf("the form post answered %q", g)
	}
	if g := got["a link opened later"]; g != "claimant received Cookie: own=1; strict=1" {
		t.Errorf("a top-level GET carried %q, want the claimant's own cookies, renamed back", g)
	}
}

// marker is the start of the names of the claim's cookies, as qits-public
// writes them.
func marker(prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return "__Secure-qp" + hex.EncodeToString(sum[:6]) + "-"
}

// One claim's cookies stay off the others' requests, and a cookie bomb of
// one claim leaves the others working. A cookie another host of the domain
// plants under the claim's marker (Domain=<parent>) never reaches the
// claimant, also when it is a valid one the attacker got from qits-public
// in their own browser: it is bound to that browser's secret, which no
// other host can set (checked here too).
func TestOneClaimsCookiesStayWithIt(t *testing.T) {
	victim := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1")
	fresh := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1")
	e := start(t, options{})
	_, port, _ := net.SplitHostPort(e.addr)
	base := "https://public.qits.example.test:" + port
	leak := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "received Cookie: "+r.Header.Get("Cookie"))
	})
	var sets atomic.Int32
	b := e.dial(t, "qits-onboarding-service")
	b.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/onboarding/api/redeem") {
		case "/set":
			w.Header().Add("Set-Cookie", fmt.Sprintf("own=%d; Max-Age=600", sets.Add(1)))
		case "/bomb":
			// Every declared name at almost 4 KiB, and names it did not declare.
			for _, n := range []string{"inside", "root", "own", "strict", "b" + r.URL.RawQuery} {
				w.Header().Add("Set-Cookie", fmt.Sprintf("%s=%s; Max-Age=600", n, strings.Repeat("x", 3700)))
			}
		}
		leak(w, r)
	}))
	mustClaim(t, b, "/onboarding/api/redeem")
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(leak)
	mustClaim(t, c, "/githost/public")

	// The attacker's own browser gets own=1, valid, and its secret.
	res, _ := e.get(t, "/onboarding/api/redeem/set", nil)
	var claim, secret string
	for _, ck := range res.Cookies() {
		if ck.Name == "__Host-qpb" {
			secret = ck.Value
		} else {
			claim = ck.Name + "=" + ck.Value
		}
	}
	if claim == "" || secret == "" {
		t.Fatalf("the attacker got no cookies: %q", res.Header.Values("Set-Cookie"))
	}
	m := marker("/onboarding/api/redeem")
	plant := []string{
		claim + "; Domain=example.test; Path=/onboarding/api/redeem; Secure; Max-Age=600",
		m + "sid=0000000.AAAAAAAAAAAAAAAAAAAAAA.forged; Domain=example.test; Path=/onboarding/api/redeem; Secure; Max-Age=600",
		"__Host-qpb=" + secret + "; Domain=example.test; Path=/; Secure; Max-Age=600",
		"__Host-qpb=" + secret + "; Path=/; Secure; Max-Age=600",
		// A nameless cookie whose value reads as the secret: Chrome (as
		// tested) refuses it, while it keeps a nameless one without "="
		// and sends it as its bare value. qits-public does not rely on
		// that: a request with two secrets has none.
		"=__Host-qpb=" + secret + "; Domain=example.test; Path=/onboarding/api/redeem; Secure; Max-Age=600",
		"qitsnameless; Domain=example.test; Path=/onboarding/api/redeem; Secure; Max-Age=600",
	}
	sibling := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			fmt.Fprint(w, "sibling got Cookie: "+r.Header.Get("Cookie"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>wait<script>\n")
		for _, p := range plant {
			fmt.Fprintf(w, "document.cookie = %q;\n", p)
		}
		fmt.Fprint(w, `document.body.textContent = "planted";</script></body></html>`)
	}))
	defer sibling.Close()
	_, sport, _ := net.SplitHostPort(sibling.Listener.Addr().String())
	siblingURL := "https://idp.qits.example.test:" + sport

	t.Logf("the victim gets its own cookie at b: %s", victim(base+"/onboarding/api/redeem/set"))
	for name, chrome := range map[string]func(string) string{"victim": victim, "fresh": fresh} {
		chrome(siblingURL + "/")
		// The planted claim cookies exist: the browser sends them to any
		// host of the domain on that path, the sibling included. The
		// __Host- one for the domain was refused; the sibling's own
		// host-only __Host-qpb is the sibling's.
		got := chrome(siblingURL + "/onboarding/api/redeem/x")
		t.Logf("%s: the sibling sees %s", name, got)
		if !strings.Contains(got, claim) || !strings.Contains(got, m+"sid=") || !strings.Contains(got, "; qitsnameless;") ||
			strings.Count(got, "__Host-qpb=") != 1 {
			t.Fatalf("%s: the planted cookies are not as expected: %q", name, got)
		}
	}
	// The victim holds two cookies named own now, its own and the planted
	// one: a name that comes twice passes not at all (no fixation; the
	// planting host can only make the claim's cookie of that name fail).
	if got := victim(base + "/onboarding/api/redeem/x"); got != "received Cookie:" {
		t.Errorf("victim: b received %q, want none of the twice-named own", got)
	}
	if got := fresh(base + "/onboarding/api/redeem/x"); got != "received Cookie:" {
		t.Errorf("fresh browser: b received %q, want nothing of the planted ones", got)
	}
	if got := victim(base + "/githost/public/x"); got != "received Cookie:" {
		t.Errorf("c received %q, want no cookie", got)
	}
	for i := range 6 {
		victim(fmt.Sprintf("%s/onboarding/api/redeem/bomb?%d", base, i))
	}
	t.Logf("b after its own cookie bomb: %.120s", victim(base+"/onboarding/api/redeem/x"))
	if got := victim(base + "/githost/public/x"); got != "received Cookie:" {
		t.Errorf("after b's cookie bomb c answered %.200q", got)
	}
}

// A claimant's page cannot read a private service's API with the visitor's
// session, although that service's CORS admits every https origin under
// the domain with credentials (qits-integrations-golib cors as released):
// the sandboxed page's origin is null.
func TestAClaimantsPageCannotReadAPrivateAPI(t *testing.T) {
	e := start(t, options{})
	private := httptest.NewTLSServer(cors.Middleware("example.test")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", platformLogin)
			fmt.Fprint(w, "logged in")
			return
		}
		c, err := r.Cookie("qits-session")
		if err != nil {
			http.Error(w, "401 no session", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"private":"projects of the user with session %s"}`, c.Value)
	})))
	defer private.Close()
	proxy := connectProxy(t, map[string]string{
		"public.qits.example.test:443":   e.addr,
		"projects.qits.example.test:443": private.Listener.Addr().String(),
	})
	chrome := chromeAt(t, "--proxy-server=http://"+proxy)
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>wait<script>
fetch("https://projects.qits.example.test/api/projects", {credentials: "include"})
  .then(r => r.text()).then(t => { document.body.textContent = "read cross-origin: " + t; })
  .catch(err => { document.body.textContent = "blocked: " + err; });
</script></body></html>`)
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	t.Logf("sign in on the private side: %s", chrome("https://projects.qits.example.test/login"))
	got := chrome("https://public.qits.example.test/onboarding/api/redeem/page")
	t.Logf("open the claimant's public page: %s", got)
	if !strings.HasPrefix(got, "blocked:") {
		t.Errorf("the page read a private API: %q", got)
	}
}

// What the sandbox rests on, checked in Chrome directly: two policies with
// sandbox act together, so a second one that allows the same origin does
// not undo the first.
func TestChromeAppliesBothSandboxPolicies(t *testing.T) {
	chrome := chromeAt(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Content-Security-Policy", "sandbox allow-scripts allow-same-origin")
		w.Header().Add("Content-Security-Policy", "frame-ancestors 'none'; sandbox allow-scripts allow-forms")
		fmt.Fprint(w, `<html><body>wait<script>document.body.textContent = "origin: " + self.origin;</script></body></html>`)
	}))
	defer srv.Close()
	if got := chrome(srv.URL + "/"); got != "origin: null" {
		t.Errorf("with both policies the page reported %q, want an opaque origin", got)
	}
}

// connectProxy maps host:443 to a local address, so Chrome sees origins
// without a port, as live.
func connectProxy(t *testing.T, routes map[string]string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		to, ok := routes[r.Host]
		if r.Method != http.MethodConnect || !ok {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", to)
		if err != nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		conn, buf, _ := http.NewResponseController(w).Hijack()
		go func() { io.Copy(up, buf); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	}))
	return ln.Addr().String()
}
