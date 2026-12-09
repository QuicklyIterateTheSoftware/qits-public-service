package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
)

// Every claimant shares one origin, and a browser parses a header more
// leniently than Go does. So the proxy never passes a service's header line
// on: it parses the value and writes a new line from what it parsed, for
// the headers in answerHeaders only. Every other header is dropped.

// Caps on what one answer may set.
const (
	maxCookies        = 16   // Set-Cookie lines kept per answer
	maxCookieBytes    = 4096 // name and value of one cookie
	maxValuesPerField = 16   // lines kept per other header
)

// answerHeaders maps each header a service may send to the function that
// builds its new value. A builder returns "" to drop the value.
var answerHeaders = map[string]func(v string, a *answer) string{
	// Content.
	"Content-Type":        mediaType(false),
	"Content-Disposition": mediaType(true),
	"Content-Encoding":    tokenList,
	"Content-Language":    tokenList,
	"Content-Length":      number,
	"Content-Range":       contentRange,
	"Accept-Ranges":       tokenList,
	// Caching.
	"Cache-Control": directiveList,
	"Pragma":        directiveList,
	"Expires":       expires,
	"Etag":          etag,
	"Last-Modified": date,
	"Age":           number,
	"Vary":          tokenList,
	// Others.
	"Location":         location,
	"Retry-After":      retryAfter,
	"Allow":            tokenList,
	"Www-Authenticate": bearerChallenge,
	// CORS, never with credentials (see corsOrigin).
	"Access-Control-Allow-Origin":   corsOrigin,
	"Access-Control-Allow-Methods":  tokenList,
	"Access-Control-Allow-Headers":  tokenList,
	"Access-Control-Expose-Headers": tokenList,
	"Access-Control-Max-Age":        number,
	// Restrictions of the service's own document or resource.
	"Content-Security-Policy":      csp,
	"X-Content-Type-Options":       oneOf("nosniff"),
	"Referrer-Policy":              oneOf("no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"),
	"Cross-Origin-Resource-Policy": oneOf("same-origin", "same-site", "cross-origin"),
	"Cross-Origin-Opener-Policy":   oneOf("same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"),
	"Cross-Origin-Embedder-Policy": oneOf("require-corp", "credentialless", "unsafe-none"),
}

// quietlyDropped are dropped without a count or a warning: qits-public
// writes its own (Date, Strict-Transport-Security), or they say nothing a
// client needs (Server).
var quietlyDropped = map[string]bool{"Date": true, "Server": true, "Strict-Transport-Security": true}

// answer is what the builders need to know of one forwarded request.
type answer struct {
	prefix     string   // the claimed prefix that matched
	reqURL     *url.URL // the public request's URL
	publicHost string
}

// answerWriter sits between the reverse proxy and the client. It swallows
// every 1xx answer (a service's 103 would carry headers past the builders),
// and at the final status it replaces the headers by what the builders
// write, then sets qits-public's own security headers last, so nothing a
// service sent can clear or replace them. Headers set after the status (the
// proxy's trailers) go to a map that is never sent.
type answerWriter struct {
	http.ResponseWriter
	h     *Handler
	a     answer
	sess  *routing.Session
	wrote bool
	after http.Header
}

func (w *answerWriter) Header() http.Header {
	if w.wrote {
		if w.after == nil {
			w.after = http.Header{}
		}
		return w.after
	}
	return w.ResponseWriter.Header()
}

func (w *answerWriter) WriteHeader(code int) {
	if w.wrote || code < 200 {
		return
	}
	w.wrote = true
	hd := w.ResponseWriter.Header()
	// The handler set qits-public's own policy before forwarding; it is
	// no service's and is added again last.
	hd["Content-Security-Policy"] = slices.DeleteFunc(hd["Content-Security-Policy"], func(v string) bool { return v == server.HostPolicy })
	built := w.h.answerHeaders(hd, &w.a, w.sess)
	clear(hd)
	for k, v := range built {
		hd[k] = v
	}
	server.SecurityHeaders(hd)
	w.ResponseWriter.WriteHeader(code)
}

func (w *answerWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *answerWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *answerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// answerHeaders builds the headers to send from a service's headers.
func (h *Handler) answerHeaders(in http.Header, a *answer, sess *routing.Session) http.Header {
	out := http.Header{}
	dropped := ""
	for name, values := range in {
		if name == "Set-Cookie" {
			continue
		}
		build, ok := answerHeaders[name]
		if !ok && quietlyDropped[name] {
			continue
		}
		if !ok {
			dropped = name
			sess.DroppedHeader()
			continue
		}
		for _, v := range values {
			if len(out[name]) >= maxValuesPerField || !printable(v) {
				dropped = name
				sess.DroppedHeader()
				continue
			}
			if nv := build(v, a); nv != "" {
				out[name] = append(out[name], nv)
			} else {
				dropped = name
				sess.DroppedHeader()
			}
		}
	}
	if dropped != "" && sess.FirstWarning(routing.WarnHeader) {
		h.log().Warn("dropped a response header outside the allowlist or with a value qits-public does not write; later ones of this session are counted in its session-end line",
			"session", sess.ID, "serial", sess.Serial, "prefix", a.prefix, "header", cut(dropped, 64))
	}
	if cookies := h.cookies(in.Values("Set-Cookie"), a.prefix, sess); len(cookies) > 0 {
		out["Set-Cookie"] = cookies
	}
	return out
}

// cookies writes a new Set-Cookie line for each cookie that parses
// strictly: <claim marker><name>=<MAC>.<value>; Path=<prefix>; Secure;
// HttpOnly; SameSite Lax or Strict; Max-Age and Expires as parsed. A
// service cannot choose the name's start, the Path or a Domain. Refused:
// anything Go leaves unparsed, SameSite=None, the __Host- and __Secure-
// prefixes, a quoted value, a cookie past maxCookieBytes, and every cookie
// past maxCookies.
//
// Another host of the domain can set a cookie of any name for this host
// (Domain=<parent>), so the name proves nothing. The MAC does: it covers
// the claim, the name and the value with a key only this process holds
// (cookieKey), and requestCookies forwards only cookies whose MAC holds.
// Path=<prefix> keeps one claim's cookies off the requests of the others.
func (h *Handler) cookies(lines []string, prefix string, sess *routing.Session) []string {
	var out []string
	refused := ""
	for _, line := range lines {
		name, ok := "?", false
		var c *http.Cookie
		if len(out) < maxCookies && printable(line) {
			var err error
			if c, err = http.ParseSetCookie(line); err == nil {
				name = c.Name
				ok = strictCookie(c)
			}
		}
		if !ok {
			sess.DroppedCookie()
			if refused == "" {
				refused = name
			}
			continue
		}
		built := &http.Cookie{Name: cookieMarker(prefix) + c.Name, Value: h.cookieMAC(prefix, c.Name, c.Value) + "." + c.Value,
			Path: prefix, Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode, MaxAge: c.MaxAge, Expires: c.Expires}
		if c.SameSite == http.SameSiteStrictMode {
			built.SameSite = http.SameSiteStrictMode
		}
		out = append(out, built.String())
	}
	if refused != "" && sess.FirstWarning(routing.WarnCookie) {
		h.log().Warn("dropped a Set-Cookie qits-public does not rewrite; later ones of this session are counted in its session-end line",
			"session", sess.ID, "serial", sess.Serial, "prefix", prefix, "cookie", cut(refused, 64))
	}
	return out
}

func strictCookie(c *http.Cookie) bool {
	if len(c.Unparsed) > 0 || c.Quoted || markerLen+len(c.Name)+macLen+1+len(c.Value) > maxCookieBytes || c.SameSite == http.SameSiteNoneMode {
		return false
	}
	lower := strings.ToLower(c.Name)
	if strings.HasPrefix(lower, "__host-") || strings.HasPrefix(lower, "__secure-") {
		return false
	}
	if !isToken(c.Name) {
		return false
	}
	for i := 0; i < len(c.Value); i++ {
		if !cookieOctet(c.Value[i]) {
			return false
		}
	}
	return true
}

// cookieOctet is RFC 6265's cookie-octet.
func cookieOctet(b byte) bool {
	return b == 0x21 || (b >= 0x23 && b <= 0x2b) || (b >= 0x2d && b <= 0x3a) || (b >= 0x3c && b <= 0x5b) || (b >= 0x5d && b <= 0x7e)
}

// printable: visible ASCII, space and tab only.
func printable(v string) bool {
	for i := 0; i < len(v); i++ {
		if b := v[i]; (b < 0x20 && b != '\t') || b > 0x7e {
			return false
		}
	}
	return true
}

func tchar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tchar(s[i]) {
			return false
		}
	}
	return true
}

// items splits a comma list, keeping commas inside quoted strings, and
// trims each item.
func items(v string) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(v); i++ {
		switch {
		case quoted && v[i] == '\\':
			i++
		case v[i] == '"':
			quoted = !quoted
		case !quoted && v[i] == ',':
			out = append(out, strings.TrimSpace(v[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(v[start:]))
}

// tokenList: a comma list of tokens, written as "a, b".
func tokenList(v string, _ *answer) string {
	var out []string
	for _, it := range items(v) {
		if it == "" {
			continue
		}
		if !isToken(it) {
			return ""
		}
		out = append(out, it)
	}
	return strings.Join(out, ", ")
}

var quotedString = regexp.MustCompile(`^"(?:[\t \x21\x23-\x5b\x5d-\x7e]|\\[\t \x21-\x7e])*"$`)

// directiveList: Cache-Control's grammar, token or token=(token|quoted).
func directiveList(v string, _ *answer) string {
	var out []string
	for _, it := range items(v) {
		if it == "" {
			continue
		}
		k, val, has := strings.Cut(it, "=")
		k, val = strings.TrimSpace(k), strings.TrimSpace(val)
		if !isToken(k) || has && !isToken(val) && !quotedString.MatchString(val) {
			return ""
		}
		if has {
			out = append(out, strings.ToLower(k)+"="+val)
		} else {
			out = append(out, strings.ToLower(k))
		}
	}
	return strings.Join(out, ", ")
}

// mediaType parses and writes Content-Type, or Content-Disposition
// (inline or attachment) when disposition.
func mediaType(disposition bool) func(string, *answer) string {
	return func(v string, _ *answer) string {
		t, params, err := mime.ParseMediaType(v)
		if err != nil {
			return ""
		}
		if disposition && t != "inline" && t != "attachment" {
			return ""
		}
		return mime.FormatMediaType(t, params)
	}
}

func number(v string, _ *answer) string {
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 63)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func date(v string, _ *answer) string {
	t, err := http.ParseTime(strings.TrimSpace(v))
	if err != nil {
		return ""
	}
	return t.UTC().Format(http.TimeFormat)
}

// expires: an invalid date means "already expired", so it is written as
// the epoch rather than dropped (dropping could make the answer cacheable).
func expires(v string, a *answer) string {
	if d := date(v, a); d != "" {
		return d
	}
	return time.Unix(0, 0).UTC().Format(http.TimeFormat)
}

func retryAfter(v string, a *answer) string {
	if n := number(v, a); n != "" {
		return n
	}
	return date(v, a)
}

var etagGrammar = regexp.MustCompile(`^(W/)?"[\x21\x23-\x7e]*"$`)

func etag(v string, _ *answer) string {
	v = strings.TrimSpace(v)
	if !etagGrammar.MatchString(v) {
		return ""
	}
	return v
}

var rangeGrammar = regexp.MustCompile(`^bytes (?:(\d{1,18})-(\d{1,18})|\*)/(\d{1,18}|\*)$`)

func contentRange(v string, _ *answer) string {
	m := rangeGrammar.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return ""
	}
	r := "*"
	if m[1] != "" {
		a, _ := strconv.ParseUint(m[1], 10, 63)
		b, _ := strconv.ParseUint(m[2], 10, 63)
		r = strconv.FormatUint(a, 10) + "-" + strconv.FormatUint(b, 10)
	}
	return "bytes " + r + "/" + m[3]
}

func oneOf(allowed ...string) func(string, *answer) string {
	return func(v string, _ *answer) string {
		v = strings.ToLower(strings.TrimSpace(v))
		for _, a := range allowed {
			if v == a {
				return a
			}
		}
		return ""
	}
}

// location builds a Location anew. On the public origin only a path under
// the claimed prefix passes, written as a path without the host; another
// host only over https, written as a new absolute URL. Anything that
// url.Parse and a browser's (WHATWG) parser could read differently is
// refused: spaces, tabs, backslashes, "https:host" and "https:///host"
// forms, user information, a port other than 443 on the public host.
// Relative references are resolved against the public request here.
func location(v string, a *answer) string {
	if v == "" || strings.ContainsAny(v, " \t\\") || !printable(v) {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u.User != nil || u.Opaque != "" {
		return ""
	}
	same := false
	switch {
	case u.Scheme == "" && u.Host == "":
		if strings.HasPrefix(v, "//") {
			return "" // "//" with an empty host
		}
		u, same = (&url.URL{Path: a.reqURL.Path}).ResolveReference(u), true
	case u.Scheme == "" || u.Scheme == "https":
		// "//host/x" takes the request's scheme, https. A scheme needs
		// "//" right after it: "https:host" and "https:///host" are read
		// as the host by a browser.
		if u.Host == "" || u.Scheme == "https" && !strings.HasPrefix(strings.ToLower(v), "https://") {
			return ""
		}
	default:
		return ""
	}
	host := ""
	if !same {
		var ok bool
		if host, ok = normalHost(u.Host); !ok {
			return ""
		}
		// publicHost is a bare lower-case name, checked at start (config).
		if name, port, _ := strings.Cut(host, ":"); name == a.publicHost {
			if port != "" {
				return ""
			}
			same = true
		}
	}
	if same {
		if !routing.Covers(a.prefix, u.Path) || !canonical(u) {
			return ""
		}
		return (&url.URL{Path: u.Path, RawQuery: u.RawQuery, Fragment: u.Fragment}).String()
	}
	return (&url.URL{Scheme: "https", Host: host, Path: u.Path, RawQuery: u.RawQuery, Fragment: u.Fragment}).String()
}

// normalHost writes host as a browser compares it: lower case, one
// trailing dot dropped, port 443 dropped. Only ASCII letters, digits, "-"
// and "." in the name (punycode stays as it is), and a port of digits.
func normalHost(h string) (string, bool) {
	name, port, hasPort := strings.Cut(h, ":")
	name = normalName(name)
	if !hostName.MatchString(name) || hasPort && !portGrammar.MatchString(port) {
		return "", false
	}
	if hasPort && port != "443" {
		return name + ":" + port, true
	}
	return name, true
}

func normalName(n string) string { return strings.TrimSuffix(strings.ToLower(n), ".") }

var (
	hostName    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
	portGrammar = regexp.MustCompile(`^[0-9]{1,5}$`)
)

var hostGrammar = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})(?::\d{1,5})?$`)

func validHost(h string) bool { return hostGrammar.MatchString(h) }

// corsOrigin: "*" or one origin (scheme, host, port), never "null". A
// service cannot grant credentials: Access-Control-Allow-Credentials is not
// in the allowlist, so a page of another origin never reads an answer made
// with the public host's cookies.
func corsOrigin(v string, _ *answer) string {
	v = strings.TrimSpace(v)
	if v == "*" {
		return v
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !validHost(u.Host) || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return ""
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

// bearerChallenge: only the Bearer scheme. Basic, Digest and Negotiate
// make a browser keep credentials for the whole origin.
func bearerChallenge(v string, _ *answer) string {
	v = strings.TrimSpace(v)
	scheme, rest, _ := strings.Cut(v, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	var params []string
	for _, it := range items(rest) {
		if it == "" {
			continue
		}
		k, val, ok := strings.Cut(it, "=")
		k, val = strings.TrimSpace(k), strings.TrimSpace(val)
		if !ok || !isToken(k) || !isToken(val) && !quotedString.MatchString(val) {
			return ""
		}
		params = append(params, strings.ToLower(k)+"="+val)
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}

var cspDirective = regexp.MustCompile(`^[a-z0-9-]+$`)

// csp writes the service's policy again, directive by directive, without
// report-uri and report-to (no report leaves for an address the service
// chose) and without sandbox. A browser enforces every policy, so qits-public's own policy,
// added after it, still holds.
func csp(v string, _ *answer) string {
	var policies []string
	for _, policy := range strings.Split(v, ",") {
		var dirs []string
		for _, d := range strings.Split(policy, ";") {
			f := strings.Fields(d)
			if len(f) == 0 {
				continue
			}
			name := strings.ToLower(f[0])
			if !cspDirective.MatchString(name) {
				return ""
			}
			// sandbox: qits-public's own (server.HostPolicy) is the one
			// that acts; a service's could only add flags to read.
			if name == "report-uri" || name == "report-to" || name == "sandbox" {
				continue
			}
			dirs = append(dirs, strings.Join(append([]string{name}, f[1:]...), " "))
		}
		if len(dirs) > 0 {
			policies = append(policies, strings.Join(dirs, "; "))
		}
	}
	return strings.Join(policies, ", ")
}

// cookieMarker starts the name of every cookie qits-public sets for the
// claim of prefix: "__Secure-qp" and 12 hex digits of the prefix's
// SHA-256, then "-". The hash keeps the name short and of the cookie
// grammar. "__Secure-": a browser takes the cookie only over https.
func cookieMarker(prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return "__Secure-qp" + hex.EncodeToString(sum[:6]) + "-"
}

const (
	markerLen = len("__Secure-qp") + 12 + 1
	macLen    = 22 // 16 bytes, base64url without padding
)

// cookieKey is the MAC key: 32 random bytes made at the first use, held in
// memory only. A restart makes a new one, so the cookies of the task
// before no longer pass (their services see none and start over).
func (h *Handler) cookieKey() []byte {
	h.keyOnce.Do(func() {
		if h.CookieKey == nil {
			h.CookieKey = make([]byte, 32)
			if _, err := rand.Read(h.CookieKey); err != nil {
				panic("qits-public: no random bytes for the cookie key: " + err.Error())
			}
		}
	})
	return h.CookieKey
}

// cookieMAC binds a cookie's value to its claim and name.
func (h *Handler) cookieMAC(prefix, name, value string) string {
	m := hmac.New(sha256.New, h.cookieKey())
	m.Write([]byte(prefix))
	m.Write([]byte{0})
	m.Write([]byte(name))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// Caps on the cookies forwarded with one request.
const (
	maxRequestCookies     = 16
	maxRequestCookieBytes = 8 << 10
)

// requestCookies builds the Cookie header for the service of prefix from
// the browser's: only cookies with the claim's marker in their raw name and
// a MAC that holds, as name=value, at most maxRequestCookies and
// maxRequestCookieBytes (the rest is dropped, the request still goes).
// Every other cookie stays behind, whatever its name: the platform's
// session, another claim's, one planted for the parent domain by another
// host. Each pair is parsed on its own, trimmed of SP and HTAB only (as a
// browser does), so a malformed cookie of another host cannot drop the
// claim's own ones. "" when none is left.
func (h *Handler) requestCookies(lines []string, prefix string) string {
	marker := cookieMarker(prefix)
	var out []string
	size := 0
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			name, value, ok := strings.Cut(strings.Trim(part, " \t"), "=")
			if !ok || !isToken(name) || !strings.HasPrefix(name, marker) {
				continue
			}
			name = name[len(marker):]
			mac, value, ok := strings.Cut(value, ".")
			if !ok || name == "" || !cookieValue(value) ||
				!hmac.Equal([]byte(mac), []byte(h.cookieMAC(prefix, name, value))) {
				continue
			}
			pair := name + "=" + value
			if len(out) >= maxRequestCookies || size+len(pair)+2 > maxRequestCookieBytes {
				continue
			}
			out = append(out, pair)
			size += len(pair) + 2
		}
	}
	return strings.Join(out, "; ")
}

func cookieValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if !cookieOctet(v[i]) {
			return false
		}
	}
	return true
}
