package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/routing"
)

// Claim cookies. Every claimant shares the public host, and every other
// host of the domain can plant a cookie of any name for it (Domain=<the
// parent>). So qits-public never forwards a cookie because of its name:
//
//   - It sets one browser cookie itself, BrowserCookie, a random 128-bit
//     secret, host-only with the __Host- prefix: a browser takes such a
//     cookie only from this host, so no other host can set or replace it.
//   - A service's cookie is written as
//     __Secure-qp<hash of the prefix>-<name>=<issued>.<MAC>.<value> with
//     Path=<prefix>, so one claim's cookies never go with another's
//     requests. The MAC covers the key, the claim, the name, the value, the
//     browser secret and the issue time.
//   - A request's claim cookie is forwarded, as <name>=<value>, only when
//     the browser secret is present and the MAC holds with it, and it is
//     at most CookieMaxAge old. So a cookie copied into another browser
//     (planted there by another host) does not pass. The browser secret
//     never reaches a service.

// BrowserCookie is the name of qits-public's own browser secret.
const BrowserCookie = "__Host-qpb"

// CookieMaxAge is the longest a claim cookie lives: its Max-Age and
// Expires are cut to it, and an older one no longer passes.
const CookieMaxAge = 30 * 24 * time.Hour

// Caps on cookies: per answer, per request, per cookie.
const (
	maxCookies            = 16   // Set-Cookie lines kept per answer
	maxCookieBytes        = 4096 // name and value of one cookie, as a browser counts
	maxRequestCookies     = 16
	maxRequestCookieBytes = 8 << 10
)

const (
	markerLen  = len("__Secure-qp") + 12 + 1
	macLen     = 22 // 16 bytes, base64url without padding
	issuedLen  = 7  // Unix seconds, base 36, padded
	secretLen  = 43 // 16 random bytes and their 16-byte MAC, base64url without padding
	valueExtra = issuedLen + 1 + macLen + 1
)

// cookieMarker starts the name of every cookie qits-public sets for the
// claim of prefix: "__Secure-qp" and 12 hex digits of the prefix's
// SHA-256, then "-".
func cookieMarker(prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return "__Secure-qp" + hex.EncodeToString(sum[:6]) + "-"
}

// KeysFromCertificate derives the MAC key from the private key of the
// public certificate: stable across restarts. Every holder of that key can
// forge claim cookies; with the wildcard certificate that is every service
// deployed with `tls: wildcard` (README, "Cookies"). When the
// certificate is renewed with a new key, the key before is kept as well
// (it verifies, it does not sign) until the process ends.
func KeysFromCertificate(src certsource.CertSource) func() [][]byte {
	var mu sync.Mutex
	var last any // the private key the keys were derived from
	var keys [][]byte
	return func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		cert, err := src.GetCertificate(nil)
		if err != nil || cert == nil || cert.PrivateKey == last {
			return keys
		}
		der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			return keys
		}
		last = cert.PrivateKey
		m := hmac.New(sha256.New, der)
		m.Write([]byte("qits-public claim cookies v1"))
		if k := m.Sum(nil); len(keys) == 0 || !hmac.Equal(k, keys[0]) {
			keys = append([][]byte{k}, keys...)[:min(len(keys)+1, 2)]
		}
		return keys
	}
}

func (h *Handler) keys() [][]byte {
	if h.CookieKeys != nil {
		return h.CookieKeys()
	}
	h.keyOnce.Do(func() {
		h.randomKey = make([]byte, 32)
		if _, err := rand.Read(h.randomKey); err != nil {
			panic("qits-public: no random bytes for the cookie key: " + err.Error())
		}
	})
	return [][]byte{h.randomKey}
}

func cookieMAC(key []byte, prefix, name, value, browser, issued string) string {
	m := hmac.New(sha256.New, key)
	for _, p := range []string{prefix, name, value, browser, issued} {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// browserSecret is the request's BrowserCookie, and whether the answer
// must set a new one. Another host cannot set a __Host- cookie, but it can
// make the header carry a second such pair (a nameless cookie whose value
// is "__Host-qpb=..." is sent as just that value; Chrome refuses one, a
// browser may not). So a request with more than one has no secret, and
// neither has one whose value is not a secret qits-public made: 16 random
// bytes and their MAC under a key it holds. A host that knows a valid
// secret (its own browser's) can still plant it; a value it made up never
// counts. With no secret none of the request's claim cookies passes, and
// the answer sets a new one.
func (h *Handler) browserSecret(lines []string) (secret string, renew bool) {
	n := 0
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			name, value, ok := strings.Cut(strings.Trim(part, " \t"), "=")
			if ok && name == BrowserCookie {
				n++
				secret = value
			}
		}
	}
	if n != 1 || !h.secretValid(secret) {
		return "", n > 0
	}
	return secret, false
}

// secretValid tells whether v is a browser secret made with one of the keys.
func (h *Handler) secretValid(v string) bool {
	if len(v) != secretLen || !base64url(v) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) != 32 {
		return false
	}
	for _, k := range h.keys() {
		if hmac.Equal(raw[16:], secretMAC(k, raw[:16])) {
			return true
		}
	}
	return false
}

func secretMAC(key, random []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("qits-public browser secret v1\x00"))
	m.Write(random)
	return m.Sum(nil)[:16]
}

func base64url(v string) bool {
	for i := 0; i < len(v); i++ {
		if b := v[i]; !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

// cookies writes a new Set-Cookie line for each of a service's cookies
// that parses strictly (see the top of this file), and BrowserCookie when
// one is set. Refused: anything Go leaves unparsed, SameSite=None, the
// __Host- and __Secure- prefixes, a quoted value, a cookie past
// maxCookieBytes, every cookie past maxCookies, and every name the claim
// does not declare (claims.MaxCookies: the declared names bound what the
// public host can hold in a browser's jar).
func (h *Handler) cookies(lines []string, a *answer, sess *routing.Session) []string {
	declared := h.declared(a.prefix)
	var out []string
	refused := ""
	browser := a.browser
	now := time.Now()
	issued := issuedAt(now)
	for _, line := range lines {
		name, ok := "?", false
		var c *http.Cookie
		if len(out) < maxCookies && printable(line) {
			var err error
			if c, err = http.ParseSetCookie(line); err == nil {
				name = c.Name
				ok = strictCookie(c) && slices.Contains(declared, c.Name)
			}
		}
		if ok && len(h.keys()) == 0 {
			ok = false // no key yet: no claim cookie can be set
		}
		if !ok {
			sess.DroppedCookie()
			if refused == "" {
				refused = name
			}
			continue
		}
		if browser == "" {
			browser = h.newSecret()
		}
		built := &http.Cookie{Name: cookieMarker(a.prefix) + c.Name,
			Value: issued + "." + cookieMAC(h.keys()[0], a.prefix, c.Name, c.Value, browser, issued) + "." + c.Value,
			Path:  a.prefix, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: c.MaxAge, Expires: c.Expires}
		if c.SameSite == http.SameSiteStrictMode {
			built.SameSite = http.SameSiteStrictMode
		}
		limit := int(CookieMaxAge / time.Second)
		if built.MaxAge > limit || built.MaxAge == 0 && !built.Expires.IsZero() && built.Expires.After(now.Add(CookieMaxAge)) {
			built.MaxAge, built.Expires = limit, time.Time{}
		}
		out = append(out, built.String())
	}
	if a.renew && browser == "" && len(h.keys()) > 0 {
		browser = h.newSecret()
	}
	if len(out) > 0 || a.renew {
		// Sent again with every answer that sets a claim cookie, so it
		// lives as long as they may.
		secret := &http.Cookie{Name: BrowserCookie, Value: browser, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode, MaxAge: int(CookieMaxAge / time.Second)}
		out = append(out, secret.String())
	}
	if refused != "" && sess.FirstWarning(routing.WarnCookie) {
		h.log().Warn("dropped a Set-Cookie qits-public does not rewrite; later ones of this session are counted in its session-end line",
			"session", sess.ID, "serial", sess.Serial, "prefix", a.prefix, "cookie", cut(refused, 64))
	}
	return out
}

// declared are the cookie names the claim table gives prefix.
func (h *Handler) declared(prefix string) []string {
	if h.Table == nil {
		return nil
	}
	return h.Table().Cookies(prefix)
}

// newSecret is 16 random bytes and their MAC under the signing key.
func (h *Handler) newSecret() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("qits-public: no random bytes for a browser secret: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(append(b, secretMAC(h.keys()[0], b)...))
}

// issuedAt writes t as Unix seconds in base 36, padded to issuedLen.
func issuedAt(t time.Time) string {
	s := strconv.FormatInt(t.Unix(), 36)
	return strings.Repeat("0", max(issuedLen-len(s), 0)) + s
}

func strictCookie(c *http.Cookie) bool {
	if len(c.Unparsed) > 0 || c.Quoted || markerLen+len(c.Name)+valueExtra+len(c.Value) > maxCookieBytes || c.SameSite == http.SameSiteNoneMode {
		return false
	}
	lower := strings.ToLower(c.Name)
	if strings.HasPrefix(lower, "__host-") || strings.HasPrefix(lower, "__secure-") {
		return false
	}
	return isToken(c.Name) && cookieValue(c.Value)
}

// requestCookies builds the Cookie header for the service of prefix from
// the browser's: only claim cookies that verify (see the top of this
// file), as name=value, none of a name that comes twice, at most maxRequestCookies
// and maxRequestCookieBytes (the rest is dropped, the request still goes).
// Pairs are split at ";" and trimmed of SP and HTAB only, as a browser
// does; the marker is matched on the raw name. "" when none is left.
func (h *Handler) requestCookies(lines []string, prefix string, now time.Time) string {
	browser, _ := h.browserSecret(lines)
	if browser == "" {
		return ""
	}
	marker := cookieMarker(prefix)
	keys := h.keys()
	declared := h.declared(prefix)
	// A name that comes more than once passes not at all: another host may
	// have planted one of them, and which comes first is its choice.
	type pair struct{ name, value string }
	var pairs []pair
	count := map[string]int{}
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			name, value, ok := strings.Cut(strings.Trim(part, " \t"), "=")
			if !ok || !isToken(name) || !strings.HasPrefix(name, marker) {
				continue
			}
			count[name]++
			pairs = append(pairs, pair{name, value})
		}
	}
	var out []string
	size := 0
	for _, p := range pairs {
		if count[p.name] != 1 {
			continue
		}
		name, value := p.name[len(marker):], p.value
		if !slices.Contains(declared, name) || name == "" || len(value) < valueExtra || value[issuedLen] != '.' || value[issuedLen+1+macLen] != '.' {
			continue
		}
		issued, mac, val := value[:issuedLen], value[issuedLen+1:issuedLen+1+macLen], value[valueExtra:]
		t, err := strconv.ParseInt(issued, 36, 64)
		if err != nil || !cookieValue(val) {
			continue
		}
		if age := now.Sub(time.Unix(t, 0)); age > CookieMaxAge || age < -time.Minute {
			continue
		}
		valid := false
		for _, k := range keys {
			if hmac.Equal([]byte(mac), []byte(cookieMAC(k, prefix, name, val, browser, issued))) {
				valid = true
			}
		}
		if !valid {
			continue
		}
		pair := name + "=" + val
		if len(out) >= maxRequestCookies || size+len(pair)+2 > maxRequestCookieBytes {
			continue
		}
		out = append(out, pair)
		size += len(pair) + 2
	}
	return strings.Join(out, "; ")
}
