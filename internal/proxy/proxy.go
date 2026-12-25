// Package proxy is the public listener's handler: it sends each request down
// a stream of the session that claimed its path, and answers 404 for a path
// nobody declared.
//
// qits-public dials nothing for a public request: every request goes down a
// socket a service opened.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/keys"
	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/stats"
)

// PrefixHeader names the claimed prefix a request matched (contract C4).
const PrefixHeader = "X-Qits-Public-Prefix"

// Handler is the public handler.
type Handler struct {
	Registry *routing.Registry
	// Table is the claim table held, for the hold of a new task.
	Table func() *claims.Table
	// PublicHost is the forwarded Host and X-Forwarded-Host:
	// public.qits.<domain>.
	PublicHost string
	// CookieKeys are the keys of the claim cookies' MAC (cookies.go): the
	// first signs, every one verifies. main derives them from the public
	// certificate's key (KeysFromCertificate); nil makes one random key
	// at the first use (tests).
	CookieKeys func() [][]byte
	keyOnce    sync.Once
	randomKey  []byte
	// Started is when this task started; HoldWindow after it, a request for
	// a granted prefix with no session yet waits up to HoldMax for one.
	Started    time.Time
	HoldWindow time.Duration
	HoldMax    time.Duration
	// MaxHeld caps the requests waiting in the hold at once (default 64);
	// one more answers 503 at once.
	MaxHeld int
	held    atomic.Int64
	// RetryAfter is the Retry-After of a 503, in seconds.
	RetryAfter string
	Log        *slog.Logger
	// Keys holds the issuers' public keys and ended key ids (package
	// register fills it); a path not granted as open answers only to a
	// valid key. Nil: no key is valid.
	Keys *keys.Store
	// Stats counts the answers for the summary line; nil counts nothing.
	Stats *stats.Stats
	// Limits bound what the forwarded requests hold (limits.go).
	Limits

	slots       slots
	rates       addrRates
	refusedKeys refusedRates

	rateMu   sync.Mutex
	rateLast time.Time
	rateRest int

	failMu   sync.Mutex
	failLast time.Time
	failRest int // failures since the last line
}

// tooFast counts a request answered 429 and logs at most one line per
// 10 s with the count.
func (h *Handler) tooFast(remote string) {
	h.Stats.RateLimited()
	h.rateMu.Lock()
	h.rateRest++
	now := time.Now()
	if now.Sub(h.rateLast) < 10*time.Second {
		h.rateMu.Unlock()
		return
	}
	n := h.rateRest
	h.rateLast, h.rateRest = now, 0
	h.rateMu.Unlock()
	h.log().Warn("answered 429: an address sent more than 50 requests per second past a burst of 100 (at most one line per 10 s)",
		"event", "refused", "reason", "too-fast", "requests", n, "lastRemote", remote)
}

// failed counts a forwarded request that broke off; an anonymous client
// can cause any number, so at most one line per 10 s is logged, with the
// count since the last one.
func (h *Handler) failed(sess *routing.Session, prefix string, err error) {
	h.Stats.ForwardFailed()
	h.failMu.Lock()
	h.failRest++
	now := time.Now()
	if now.Sub(h.failLast) < 10*time.Second {
		h.failMu.Unlock()
		return
	}
	n := h.failRest
	h.failLast, h.failRest = now, 0
	h.failMu.Unlock()
	h.log().Info("forwarded requests failed (at most one line per 10 s; the summary counts each)", "failed", n,
		"session", sess.ID, "serial", sess.Serial, "prefix", prefix, "lastError", cut(err.Error(), 256))
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	server.SecurityHeaders(w.Header())
	// A request that is not forwarded has its body never read: the
	// connection closes after the answer instead of draining it, so a slow
	// body cannot keep it.
	forwarded := false
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		w.Header().Set("Connection", "close")
		// The server would read up to 256 KiB of the unread body before it
		// closes; a read deadline in the past stops that at once.
		defer func() {
			if !forwarded {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now())
			}
		}()
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		// TRACE, CONNECT and unknown methods are forwarded nowhere.
		h.Stats.BadRequest()
		w.Header().Set("Allow", "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.rates.allow(h.sources(r.RemoteAddr), time.Now()) {
		h.tooFast(r.RemoteAddr)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "429 too many requests", http.StatusTooManyRequests)
		return
	}
	p := r.URL.Path
	if !canonical(r.URL) || !plainQuery(r.URL.RawQuery) {
		h.Stats.BadRequest()
		http.Error(w, "400 bad request", http.StatusBadRequest)
		return
	}
	// Before the route lookup: a request without a valid key learns
	// neither the table nor which service is up.
	keyed, answered := h.checkKey(w, r, p, time.Now())
	if answered {
		return
	}
	prefix, sess, ok := h.Registry.Pick(p)
	if !ok && h.granted(p) {
		if time.Since(h.Started) < h.HoldWindow {
			if n := h.held.Add(1); n <= orDefaultInt64(int64(h.MaxHeld), 64) {
				prefix, sess, ok = h.wait(r.Context(), p)
			}
			h.held.Add(-1)
		}
		if !ok {
			h.Stats.Unavailable()
			w.Header().Set("Retry-After", h.retryAfter())
			http.Error(w, "503 the service of this path is not connected", http.StatusServiceUnavailable)
			return
		}
	}
	if !ok {
		h.Stats.NotFound()
		http.NotFound(w, r)
		return
	}
	// A service worker's scope is at most its script's directory. A script
	// at the prefix itself ("/b") has the directory "/", every claimant's
	// paths; so a browser's service worker script must lie below the prefix.
	// (Service-Worker-Allowed, which could widen the scope, is never sent.)
	if r.Header.Get("Service-Worker") != "" && !strings.HasPrefix(p, prefix+"/") {
		h.Stats.BadRequest()
		http.Error(w, "403 a service worker script must lie below the claimed prefix", http.StatusForbidden)
		return
	}
	// A session whose connection just ended fails to open a stream; try the
	// next one.
	var stream net.Conn
	var pl *place
	full := false
	sources := h.sources(r.RemoteAddr)
	// cancel ends the request if it is evicted for another (see take).
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	for range 3 {
		if pl, ok = h.take(r.Context(), sess, sources, cancel); !ok {
			full = true
			break
		}
		var err error
		if stream, err = sess.Open(); err == nil {
			break
		}
		h.give(pl)
		if errors.Is(err, routing.ErrStreamsFull) {
			h.streamsFull(sess)
			full = true
			break
		}
		h.Registry.Remove(sess)
		if prefix, sess, ok = h.Registry.Pick(p); !ok {
			break
		}
	}
	if stream == nil {
		w.Header().Set("Retry-After", h.retryAfter())
		if full {
			http.Error(w, "503 too many requests at once", http.StatusServiceUnavailable)
			return
		}
		h.Stats.Unavailable()
		http.Error(w, "503 the service of this path is not connected", http.StatusServiceUnavailable)
		return
	}
	// The place comes back when the request ends (see release); the
	// backstop gives it back even if this handler never returns.
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		pl.prog.acted.Store(true)
	}
	backstop := h.backstop(pl)
	defer func() {
		backstop.Stop()
		h.release(pl, stream)
	}()
	forwarded = true
	w.Header().Del("Connection")
	// Busy for eviction only now, while it holds a forwarding place.
	defer server.Forwarding(r.Context())()
	h.Stats.Served(prefix)
	// The whole request ends at MaxDuration.
	end := time.Now().Add(h.maxDuration())
	ctx, stop := context.WithDeadline(ctx, end)
	defer stop()
	// When the request ends (evicted, at MaxDuration, or the client left)
	// the stream's reads end too: closing a yamux stream only half-closes
	// it, and the answer's copy would go on while the service sends.
	rc := http.NewResponseController(w)
	// The function must not touch the response after the handler returned:
	// the handler waits for a running one and stops a later one.
	var endMu sync.Mutex
	returned := false
	stopEnd := context.AfterFunc(ctx, func() {
		endMu.Lock()
		defer endMu.Unlock()
		if returned {
			return
		}
		_ = stream.SetDeadline(time.Unix(1, 0))
		// A read of the request body or a write of the answer waiting for
		// the client ends too.
		_ = rc.SetReadDeadline(time.Unix(1, 0))
		_ = rc.SetWriteDeadline(time.Unix(1, 0))
	})
	defer func() {
		stopEnd()
		endMu.Lock()
		returned = true
		endMu.Unlock()
	}()
	r = r.WithContext(ctx)
	// The server's ReadTimeout is for requests that are not forwarded; a
	// forwarded one is bound by MaxDuration and the meters instead, so a
	// long upload or event stream is not cut by it.
	_ = rc.SetReadDeadline(time.Time{})
	if r.Body == nil || r.Body == http.NoBody {
		pl.prog.bodyDone.Store(true)
	} else {
		body := &meteredBody{ctx: ctx, ReadCloser: r.Body, rc: rc, m: h.meter(end), prog: &pl.prog, window: h.evictWindow()}
		defer body.end()
		r.Body = body
	}
	h.forward(&meteredWriter{ctx: ctx, ResponseWriter: w, rc: rc, m: h.meter(end), prog: &pl.prog, window: h.evictWindow()}, r, prefix, sess, stream, &pl.prog, keyed)
}

func (h *Handler) retryAfter() string {
	if h.RetryAfter != "" {
		return h.RetryAfter
	}
	return "5"
}

// granted tells whether the table gives some principal a prefix covering p.
func (h *Handler) granted(p string) bool {
	t := h.Table()
	if t == nil {
		return false
	}
	for _, c := range t.Claims {
		if routing.Covers(c.Prefix, p) {
			return true
		}
	}
	return false
}

// wait holds a request until a session claims its path, at most HoldMax.
func (h *Handler) wait(ctx context.Context, p string) (string, *routing.Session, bool) {
	deadline := time.NewTimer(h.HoldMax)
	defer deadline.Stop()
	for {
		changed := h.Registry.Changed()
		if prefix, sess, ok := h.Registry.Pick(p); ok {
			return prefix, sess, true
		}
		select {
		case <-changed:
		case <-deadline.C:
			return "", nil, false
		case <-ctx.Done():
			return "", nil, false
		}
	}
}

// canonical refuses every path the service could read as another path than
// the one matched: dot segments and empty segments, any `;` (a path
// parameter, as in `/a/..;/x`, which some servers strip before they resolve
// the dots; the claim grammar never holds one), a backslash, a control
// byte, and an encoded slash or backslash (%2F, %5C), which the service
// could decode into a segment boundary qits-public did not match on.
func canonical(u *url.URL) bool {
	p := u.Path
	if p == "" || p[0] != '/' {
		return false
	}
	// '%' in the decoded path was %25 in the request: a double encoding
	// (%252e) that a service decoding once more reads as another path.
	// Invalid UTF-8 includes overlong forms such as %c0%ae for '.'.
	if !utf8.ValidString(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == ';' || c == '\\' || c == '%' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	raw := strings.ToLower(u.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return false
	}
	trimmed := strings.TrimSuffix(p, "/")
	if trimmed == "" {
		return true
	}
	return path.Clean(trimmed) == trimmed
}

// plainQuery tells whether every byte of q is visible ASCII: no space, no
// control byte, nothing past 0x7e. Unlike the path, which is encoded
// anew, the bytes of a query go on as they came. HTTP/2 can carry a raw
// space, and a service may read a request line that holds one in another
// way; a client writes such bytes as %XX.
func plainQuery(q string) bool {
	for i := 0; i < len(q); i++ {
		if c := q[i]; c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// MaxResponseHeaderBytes caps the response headers of a service.
const MaxResponseHeaderBytes = 64 << 10

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, prefix string, sess *routing.Session, stream net.Conn, prog *progress, keyed bool) {
	var once sync.Once
	transport := &http.Transport{
		// One stream, one request (contract C3).
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = stream })
			if c == nil {
				return nil, net.ErrClosed
			}
			return c, nil
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
		// Go's default is 10 MiB of response headers, held in memory.
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		ResponseHeaderTimeout:  orDefault(h.ResponseHeaderTimeout, time.Minute),
	}
	defer transport.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "claim.invalid"
			// The public name, never the client's Host: a service must not
			// build links or decisions on a name the client chose.
			pr.Out.Host = h.PublicHost
			strip(pr.Out.Header)
			// No key reaches a service (keyed.go).
			stripKeys(pr.Out)
			// Only the claim's own cookies, renamed back (requestCookies).
			if c := h.requestCookies(pr.In.Header.Values("Cookie"), prefix, time.Now()); c != "" {
				pr.Out.Header["Cookie"] = []string{c}
			} else {
				pr.Out.Header.Del("Cookie")
			}
			// No protocol upgrades (WebSocket): an upgraded connection would
			// carry bytes past every rule here.
			pr.Out.Header.Del("Upgrade")
			pr.Out.Header.Del("Connection")
			// No request trailers: they would carry headers past strip.
			pr.Out.Trailer = nil
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", h.PublicHost)
			pr.Out.Header.Set(PrefixHeader, prefix)
			pr.Out.Header.Set("Forwarded", `for="_hidden";proto=https`)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			// An event stream may idle for long: the eviction's fallback
			// spares it.
			if strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
				prog.streaming.Store(true)
			}
			prog.headers.Store(true)
			if res.Body != nil {
				res.Body = &serviceBody{ReadCloser: res.Body, prog: prog}
			}
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errUpgrade
			}
			// The headers are built in answerWriter, at the final status.
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(context.Cause(r.Context()), errEvicted) {
				w.Header().Set("Retry-After", h.retryAfter())
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.failed(sess, prefix, err)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	browser, renew := h.browserSecret(r.Header.Values("Cookie"))
	rp.ServeHTTP(&answerWriter{ResponseWriter: w, h: h, sess: sess, keyed: keyed,
		a: answer{prefix: prefix, reqURL: r.URL, publicHost: h.PublicHost, browser: browser, renew: renew}}, r)
}

// errUpgrade ends an answer that switches protocols although the request
// asked for none (502).
var errUpgrade = errors.New("the service switched protocols; qits-public forwards no upgrades")

// strip removes what a public client may not tell the service: forwarding
// headers, the headers other proxies use to name the client, its address
// or another URL, host or method (strippedHeaders), the platform's own
// X-Qits-* headers (caller, user, roles, causation), and every name with
// "_". The request side stays a list of what goes, not of what passes:
// public clients of the claimed services send headers of their own
// (webhook signatures, API keys, conditional and range requests) that no
// short list would hold.
func strip(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		// A name with "_": some servers read it as "-", so X_Qits_User
		// would pass as X-Qits-User.
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-qits-") ||
			strings.Contains(lower, "_") || strippedHeaders[lower] {
			delete(h, name)
		}
	}
}

// strippedHeaders are names a framework or a proxy in front of it may
// trust as the client's address, the original URL or host, or the real
// method.
var strippedHeaders = map[string]bool{
	"x-real-ip": true, "true-client-ip": true, "x-client-ip": true, "x-cluster-client-ip": true,
	"client-ip": true, "cf-connecting-ip": true, "fastly-client-ip": true, "x-proxyuser-ip": true,
	"x-original-url": true, "x-rewrite-url": true, "x-original-uri": true, "x-original-host": true,
	"x-host": true, "x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	"via": true,
}

// cut shortens v, a value a client or service chose, to n bytes for a log.
func cut(v string, n int) string {
	if len(v) > n {
		return v[:n] + "..."
	}
	return v
}
