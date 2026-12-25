package story_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/keys"
	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/testclient"
)

// Download keys (qits-5197): a path the table does not grant as open
// answers only to a valid key, before any service is asked.

const keyBody = "401 a valid key is required\n"

// keyClaims: onboarding is the issuer and holds /onboarding open and
// /onboarding/key key-only; githost holds /githost/public open and is no
// issuer.
func keyClaims() options {
	return options{
		claims: []claims.Claim{
			{Principal: onboarding, Prefix: "/onboarding"},
			{Principal: onboarding, Prefix: "/onboarding/key", Access: claims.AccessKey},
			{Principal: githost, Prefix: "/githost/public"},
		},
		issuers: []string{onboarding},
	}
}

type issuerKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newIssuerKey(t *testing.T) issuerKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return issuerKey{pub, priv}
}

func (k issuerKey) text() string { return base64.RawURLEncoding.EncodeToString(k.pub) }

// sign makes a key with a random id, valid for life; it returns the key and
// its id as an ended line names it.
func (k issuerKey) sign(t *testing.T, life time.Duration) (string, string) {
	t.Helper()
	var id [16]byte
	_, _ = rand.Read(id[:])
	return keys.Sign(k.priv, id, time.Now().Add(life)), base64.RawURLEncoding.EncodeToString(id[:])
}

// countingEcho answers like echo and counts the requests it got.
func countingEcho(name string, n *atomic.Int64, extra func(http.ResponseWriter)) http.Handler {
	inner := echo(name)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if extra != nil {
			extra(w)
		}
		inner.ServeHTTP(w, r)
	})
}

// settle waits until the lines sent before it were read: lines are handled in
// order, and a claim is answered.
func settle(t *testing.T, c *testclient.Client, prefixes ...string) {
	t.Helper()
	mustClaim(t, c, prefixes...)
}

// issuer dials onboarding, claims its prefixes and sends ended (backlog
// first) and then issuer-keys.
func (e *env) issuer(t *testing.T, served *atomic.Int64, extra func(http.ResponseWriter), ended []register.EndedKey, ks ...issuerKey) *testclient.Client {
	t.Helper()
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(countingEcho("onboarding", served, extra))
	mustClaim(t, c, "/onboarding", "/onboarding/key")
	if len(ended) > 0 {
		if err := c.Send(register.Message{Op: register.OpEnded, Ended: ended}); err != nil {
			t.Fatal(err)
		}
	}
	var texts []string
	for _, k := range ks {
		texts = append(texts, k.text())
	}
	if err := c.Send(register.Message{Op: register.OpIssuerKeys, Keys: texts}); err != nil {
		t.Fatal(err)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	return c
}

// refusedAlike checks the one answer of every refusal.
func refusedAlike(t *testing.T, what string, res *http.Response, body string) {
	t.Helper()
	if res.StatusCode != http.StatusUnauthorized || body != keyBody ||
		res.Header.Get("Content-Type") != "text/plain; charset=utf-8" ||
		strings.Join(res.Header.Values("WWW-Authenticate"), "|") != `Basic realm="qits"` {
		t.Errorf("%s: %d %q Content-Type %q WWW-Authenticate %q", what, res.StatusCode, body,
			res.Header.Get("Content-Type"), res.Header.Values("WWW-Authenticate"))
	}
}

func TestAnOpenPathAnswersWithoutAKeyAsBefore(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	e.issuer(t, &served, func(w http.ResponseWriter) { w.Header().Set("Cache-Control", "public, max-age=60") }, nil, newIssuerKey(t))
	res, body := e.get(t, "/onboarding/page?x=1", nil)
	if res.StatusCode != http.StatusOK || served.Load() != 1 {
		t.Fatalf("an open path: %d %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "public, max-age=60" || res.Header.Get("Referrer-Policy") != "" {
		t.Errorf("an open path's answer changed: Cache-Control %q Referrer-Policy %q",
			res.Header.Get("Cache-Control"), res.Header.Get("Referrer-Policy"))
	}
	var got echoed
	_ = json.Unmarshal([]byte(body), &got)
	if got.Path != "/onboarding/page?x=1" {
		t.Errorf("the service saw %q", got.Path)
	}
}

func TestAKeyPathWithoutAKeyAnswers401AndTheServiceGetsNothing(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	e.issuer(t, &served, nil, nil, newIssuerKey(t))
	res, body := e.get(t, "/onboarding/key/file", nil)
	refusedAlike(t, "no key", res, body)
	res, body = e.get(t, "/unclaimed", nil)
	refusedAlike(t, "an unclaimed path", res, body)
	if n := served.Load(); n != 0 {
		t.Fatalf("the service got %d requests", n)
	}
}

func TestAValidKeyInEachPlaceIsForwardedWithoutIt(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	k := newIssuerKey(t)
	e.issuer(t, &served, func(w http.ResponseWriter) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Referrer-Policy", "unsafe-url")
	}, nil, k)
	key, _ := k.sign(t, time.Hour)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:"+key))
	var res *http.Response
	for name, req := range map[string]struct {
		path   string
		header http.Header
	}{
		"header": {"/onboarding/key/file?x=1", http.Header{"Qits-Key": {key}}},
		"basic":  {"/onboarding/key/file?x=1", http.Header{"Authorization": {basic}}},
		"query":  {"/onboarding/key/file?x=1&k=" + key + "&y=2", nil},
	} {
		res, body := e.get(t, req.path, req.header)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %s", name, res.StatusCode, body)
			continue
		}
		var got echoed
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got.Header["Qits-Key"]; ok {
			t.Errorf("%s: Qits-Key reached the service", name)
		}
		if _, ok := got.Header["Authorization"]; ok {
			t.Errorf("%s: Authorization reached the service", name)
		}
		if strings.Contains(got.Path, "k=") || strings.Contains(body, key) {
			t.Errorf("%s: the key reached the service: %s", name, got.Path)
		}
		want := "/onboarding/key/file?x=1"
		if name == "query" {
			want = "/onboarding/key/file?x=1&y=2"
		}
		if got.Path != want {
			t.Errorf("%s: the service saw %q, want %q", name, got.Path, want)
		}
		if res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "private, no-store" {
			t.Errorf("%s: Referrer-Policy %q Cache-Control %q", name, res.Header.Get("Referrer-Policy"), res.Header.Get("Cache-Control"))
		}
	}
	// An unclaimed path with a key: 404, with the two headers too.
	res, _ = e.get(t, "/unclaimed", http.Header{"Qits-Key": {key}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("Cache-Control") != "private, no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("an unclaimed path with a key: %d %q %q", res.StatusCode, res.Header.Get("Cache-Control"), res.Header.Get("Referrer-Policy"))
	}
	// A key sent to an open path does not reach the service either, and
	// its answer gets the two headers.
	res, body := e.get(t, "/onboarding/page?k="+key, http.Header{"Qits-Key": {key}, "Authorization": {basic}})
	if strings.Contains(body, key) || strings.Contains(body, "Authorization") {
		t.Errorf("a key reached the service of an open path: %s", body)
	}
	if res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "private, no-store" {
		t.Errorf("an open path with a key: Referrer-Policy %q Cache-Control %q", res.Header.Get("Referrer-Policy"), res.Header.Get("Cache-Control"))
	}
	// A wrong key on an open path is no refusal.
	for range 12 {
		if res, _ := e.get(t, "/onboarding/page", http.Header{"Qits-Key": {"wrong"}}); res.StatusCode != http.StatusOK {
			t.Fatalf("an open path with a wrong key: %d", res.StatusCode)
		}
	}
}

func TestEveryRefusedKeyGetsTheSameAnswer(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	k := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	c := e.issuer(t, &served, nil, nil, k)
	if err := c.Send(register.Message{Op: register.OpEnded, Ended: []register.EndedKey{{ID: usedID, Until: time.Now().Add(time.Hour).Unix()}}}); err != nil {
		t.Fatal(err)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	valid, _ := k.sign(t, time.Hour)
	expired, _ := k.sign(t, -time.Second)
	unknown, _ := newIssuerKey(t).sign(t, time.Hour)
	b := []byte(valid)
	b[len(b)-5] ^= 1
	tampered := string(b)
	for name, key := range map[string]string{
		"malformed": "qk1.nothing", "expired": expired, "ended": used, "unknown kid": unknown, "tampered": tampered,
	} {
		res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {key}})
		refusedAlike(t, name, res, body)
	}
	if served.Load() != 0 {
		t.Fatal("a refused key reached the service")
	}
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {valid}}); res.StatusCode != http.StatusOK {
		t.Fatalf("a valid key: %d", res.StatusCode)
	}
}

func TestRefusedKeysAreLimitedAndAValidKeyStillPasses(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	k := newIssuerKey(t)
	e.issuer(t, &served, nil, nil, k)
	for i := range 10 {
		if res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {"wrong"}}); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refusal %d: %d %s", i+1, res.StatusCode, body)
		}
	}
	for _, h := range []http.Header{{"Qits-Key": {"wrong"}}, nil} {
		if res, _ := e.get(t, "/onboarding/key/file", h); res.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("past 10 refusals: %d", res.StatusCode)
		}
	}
	valid, _ := k.sign(t, time.Hour)
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {valid}}); res.StatusCode != http.StatusOK {
		t.Fatalf("a valid key past the limit: %d", res.StatusCode)
	}
	if res, _ := e.get(t, "/onboarding/page", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("an open path past the limit: %d", res.StatusCode)
	}
}

func TestIssuerLinesOfANonIssuerAreIgnored(t *testing.T) {
	e := start(t, keyClaims())
	var served atomic.Int64
	e.issuer(t, &served, nil, nil, newIssuerKey(t))
	g := e.dial(t, "qits-githost-goservice")
	g.Serve(echo("githost"))
	mustClaim(t, g, "/githost/public")
	k := newIssuerKey(t)
	if err := g.Send(register.Message{Op: register.OpIssuerKeys, Keys: []string{k.text()}}); err != nil {
		t.Fatal(err)
	}
	settle(t, g, "/githost/public")
	if n, _ := e.keys.Held(githost); n != 0 {
		t.Fatalf("a non-issuer's keys are held: %d", n)
	}
	key, _ := k.sign(t, time.Hour)
	res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {key}})
	refusedAlike(t, "a non-issuer's key", res, body)
}

func TestIssuerLinesBeforeTheFirstClaimOrMalformedChangeNothing(t *testing.T) {
	e := start(t, keyClaims())
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("onboarding"))
	k := newIssuerKey(t)
	if err := c.Send(register.Message{Op: register.OpIssuerKeys, Keys: []string{k.text()}}); err != nil {
		t.Fatal(err)
	}
	mustClaim(t, c, "/onboarding", "/onboarding/key")
	if n, _ := e.keys.Held(onboarding); n != 0 {
		t.Fatalf("keys sent before the first claim are held: %d", n)
	}
	five := []string{k.text(), k.text(), k.text(), k.text(), k.text()}
	for _, line := range []register.Message{
		{Op: register.OpIssuerKeys},
		{Op: register.OpIssuerKeys, Keys: five},
		{Op: register.OpIssuerKeys, Keys: []string{k.text(), "short"}},
		{Op: register.OpEnded},
		{Op: register.OpEnded, Ended: []register.EndedKey{{ID: "not-an-id", Until: time.Now().Add(time.Hour).Unix()}}},
	} {
		if err := c.Send(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SendRaw(`{"op":"ended","ended":[{"id":"AAAAAAAAAAAAAAAAAAAAAA","until":"soon"}]}`); err != nil {
		t.Fatal(err)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	if n, m := e.keys.Held(onboarding); n != 0 || m != 0 {
		t.Fatalf("malformed lines changed the store: %d keys, %d ended", n, m)
	}
}

// After a restart of qits-public the issuer sends its ended backlog, then
// issuer-keys: the used key never verifies, another does; and the keys
// stay when the issuer's session ends.
func TestARestartedEntryRefusesAnEndedKeyFromTheBacklog(t *testing.T) {
	first := start(t, keyClaims())
	var served atomic.Int64
	k := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	unused, _ := k.sign(t, time.Hour)
	first.stop()

	o := keyClaims()
	o.publicCA, o.anchors = first.publicCA, first.anchors
	e := start(t, o)
	if res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a key before its issuer registered: %d %s", res.StatusCode, body)
	}
	c := e.issuer(t, &served, nil, []register.EndedKey{{ID: usedID, Until: time.Now().Add(time.Hour).Unix()}}, k)
	res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {used}})
	refusedAlike(t, "the ended key of the backlog", res, body)
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusOK {
		t.Fatalf("another key: %d", res.StatusCode)
	}
	// The session ends; the key stays: an unclaimed path still answers 404.
	_ = c.Session.Close()
	if res, _ := e.get(t, "/unclaimed", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("after the issuer's session ended: %d", res.StatusCode)
	}
}
