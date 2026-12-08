// Package proxy is the public listener's handler: it sends each request down
// a stream of the session that claimed its path, and answers 404 for a path
// nobody declared.
//
// qits-public dials nothing for a public request: every request goes down a
// socket a service opened.
package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/claims"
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
	// Started is when this task started; HoldWindow after it, a request for
	// a granted prefix with no session yet waits up to HoldMax for one.
	Started    time.Time
	HoldWindow time.Duration
	HoldMax    time.Duration
	// RetryAfter is the Retry-After of a 503, in seconds.
	RetryAfter string
	Log        *slog.Logger
	// Stats counts the answers for the summary line; nil counts nothing.
	Stats *stats.Stats
	// MaxStreams caps the requests forwarded at once, over all sessions
	// (default 64); MaxStreamsPerSession those on one session (default 16).
	// A request past a cap answers 503 at once. Each forwarded request can
	// hold a yamux receive window (256 KiB), so these bound the memory.
	MaxStreams           int
	MaxStreamsPerSession int
	// BodyTimeout is how long one read of a request body or one write of a
	// response may take (default 30 s). It bounds a stalled transfer, not
	// a long one: every read or write that makes progress starts it again.
	BodyTimeout time.Duration

	warned sync.Map

	mu        sync.Mutex
	running   int
	perStream map[*routing.Session]int
	lastWarn  time.Time
}

// take reserves a forwarding place on sess, or reports false when a cap is
// reached.
func (h *Handler) take(sess *routing.Session) bool {
	maxAll, maxOne := h.MaxStreams, h.MaxStreamsPerSession
	if maxAll <= 0 {
		maxAll = 64
	}
	if maxOne <= 0 {
		maxOne = 16
	}
	h.mu.Lock()
	if h.running >= maxAll || h.perStream[sess] >= maxOne {
		running, onSession := h.running, h.perStream[sess]
		warn := time.Since(h.lastWarn) >= 10*time.Second
		if warn {
			h.lastWarn = time.Now()
		}
		h.mu.Unlock()
		h.Stats.StreamRefused()
		if warn {
			h.log().Warn("too many forwarded requests; answered 503", "event", "refused", "reason", "too-many-requests",
				"running", running, "max", maxAll, "session", sess.ID, "onSession", onSession, "maxPerSession", maxOne)
		}
		return false
	}
	if h.perStream == nil {
		h.perStream = map[*routing.Session]int{}
	}
	h.running++
	h.perStream[sess]++
	h.mu.Unlock()
	return true
}

func (h *Handler) give(sess *routing.Session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running--
	if h.perStream[sess]--; h.perStream[sess] <= 0 {
		delete(h.perStream, sess)
	}
}

func (h *Handler) bodyTimeout() time.Duration {
	if h.BodyTimeout > 0 {
		return h.BodyTimeout
	}
	return 30 * time.Second
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	server.SecurityHeaders(w.Header())
	p := r.URL.Path
	if !canonical(r.URL) {
		h.Stats.BadRequest()
		http.Error(w, "400 bad request", http.StatusBadRequest)
		return
	}
	prefix, sess, ok := h.Registry.Pick(p)
	if !ok && h.granted(p) {
		if time.Since(h.Started) < h.HoldWindow {
			prefix, sess, ok = h.wait(r.Context(), p)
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
	// A session whose connection just ended fails to open a stream; try the
	// next one.
	var stream net.Conn
	full := false
	for range 3 {
		if !h.take(sess) {
			full = true
			break
		}
		var err error
		if stream, err = sess.Open(); err == nil {
			break
		}
		h.give(sess)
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
	defer h.give(sess)
	h.Stats.Served(prefix)
	rc := http.NewResponseController(w)
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &progressBody{ReadCloser: r.Body, rc: rc, timeout: h.bodyTimeout()}
	}
	h.forward(&progressWriter{ResponseWriter: w, rc: rc, timeout: h.bodyTimeout()}, r, prefix, sess, stream)
}

// progressBody gives each read of a request body BodyTimeout to make
// progress, then clears the deadline, so a stalled upload ends and a long
// one does not.
type progressBody struct {
	io.ReadCloser
	rc      *http.ResponseController
	timeout time.Duration
}

func (b *progressBody) Read(p []byte) (int, error) {
	_ = b.rc.SetReadDeadline(time.Now().Add(b.timeout))
	n, err := b.ReadCloser.Read(p)
	_ = b.rc.SetReadDeadline(time.Time{})
	return n, err
}

// progressWriter gives each write and flush of a response BodyTimeout, then
// clears the deadline: a client that stops reading is dropped, server-sent
// events that wait between events are not, and a hijacked (WebSocket)
// connection carries no deadline.
type progressWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

func (w *progressWriter) Write(p []byte) (int, error) {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.timeout))
	n, err := w.ResponseWriter.Write(p)
	_ = w.rc.SetWriteDeadline(time.Time{})
	return n, err
}

// FlushError is what http.ResponseController.Flush calls, so the flush,
// where an HTTP/1.1 write blocks, has the deadline too.
func (w *progressWriter) FlushError() error {
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.timeout))
	err := w.rc.Flush()
	_ = w.rc.SetWriteDeadline(time.Time{})
	return err
}

func (w *progressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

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
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == ';' || c == '\\' || c < 0x20 || c == 0x7f {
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

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, prefix string, sess *routing.Session, stream net.Conn) {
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
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", h.PublicHost)
			pr.Out.Header.Set(PrefixHeader, prefix)
			pr.Out.Header.Set("Forwarded", `for="_swarm-ingress";proto=https`)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			h.originHeaders(res.Header, prefix, sess)
			h.cookies(res.Header, prefix, sess)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			h.log().Info("a forwarded request failed", "session", sess.ID, "prefix", prefix, "error", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// strip removes what a public client may not tell the service: forwarding
// headers and the platform's own X-Qits-* headers (caller, user, roles,
// causation).
func strip(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-qits-") {
			delete(h, name)
		}
	}
}

// originHeaders drops the response headers that act on the whole origin.
// Every claimant shares the one origin public.qits.<domain>, so no claimant
// may clear another's storage, set the origin's HSTS (qits-public sets it),
// widen a service worker's scope beyond its prefix, or allow every origin
// with credentials.
func (h *Handler) originHeaders(header http.Header, prefix string, sess *routing.Session) {
	drop := func(name, why string) {
		if header.Get(name) == "" {
			return
		}
		header.Del(name)
		if _, seen := h.warned.LoadOrStore(sess.ID+"\x00header\x00"+name, true); !seen {
			h.log().Warn("dropped a response header that acts on the whole origin",
				"session", sess.ID, "prefix", prefix, "header", name, "why", why)
		}
	}
	drop("Clear-Site-Data", "it would clear every claimant's storage")
	// No warning: qits-public sets its own HSTS on every answer.
	header.Del("Strict-Transport-Security")
	if v := header.Get("Service-Worker-Allowed"); v != "" && !routing.Covers(prefix, strings.TrimSuffix(strings.TrimSpace(v), "/")) {
		drop("Service-Worker-Allowed", "its scope reaches outside the claimed prefix")
	}
	if strings.TrimSpace(header.Get("Access-Control-Allow-Origin")) == "*" &&
		strings.EqualFold(strings.TrimSpace(header.Get("Access-Control-Allow-Credentials")), "true") {
		drop("Access-Control-Allow-Origin", "a wildcard origin with credentials")
		header.Del("Access-Control-Allow-Credentials")
	}
}

// cookies keeps only the Set-Cookie headers that stay inside the prefix: a
// Path inside it and no Domain. It drops the others and warns once per
// session and cookie.
func (h *Handler) cookies(header http.Header, prefix string, sess *routing.Session) {
	all := header.Values("Set-Cookie")
	if len(all) == 0 {
		return
	}
	header.Del("Set-Cookie")
	for _, line := range all {
		c, err := http.ParseSetCookie(line)
		if err == nil && c.Domain == "" && c.Path != "" && routing.Covers(prefix, c.Path) {
			header.Add("Set-Cookie", line)
			continue
		}
		name := "?"
		if c != nil {
			name = c.Name
		}
		if _, seen := h.warned.LoadOrStore(sess.ID+"\x00"+name, true); !seen {
			h.log().Warn("dropped a Set-Cookie outside the claimed prefix; a cookie needs a Path inside the prefix and no Domain",
				"session", sess.ID, "prefix", prefix, "cookie", name)
		}
	}
}
