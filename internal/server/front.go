package server

import (
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/stats"
)

// Front is the one public listener (:8443, published as 443). A client that
// offers ALPN RegisterALPN is a claiming service: it must show a client
// certificate that chains to Anchors, and its connection goes to Register.
// Every other client is the public: no client certificate is asked for, and
// its connection goes to the public HTTP server (h2 and http/1.1). So the
// registration needs no port of its own and no network of its own: services
// reach it at the public name, as anyone does (qits-3523).
type Front struct {
	// Certs is the public certificate, for both kinds of client.
	Certs certsource.CertSource
	// Anchors are the platform's trust anchors, and only those.
	Anchors *x509.CertPool
	// RegisterALPN is the registration protocol, qits-public/1.
	RegisterALPN string
	// Register takes a registration connection, its handshake done, and
	// returns when the session ends.
	Register func(*tls.Conn)
	// MaxClientValidity is the longest validity window (NotAfter minus
	// NotBefore) a registering client certificate may have: the workload
	// certificate's lifetime plus a margin. A longer certificate under an
	// anchor (a 7-day leaf, a hand-made one) is refused. Required.
	MaxClientValidity time.Duration
	// LogLimiter limits the log lines of failed registration handshakes per
	// source address; nil logs every one. It never refuses a connection.
	LogLimiter *Limiter
	// MaxRegistering caps the registration certificate checks that run at
	// once (default 64). A slot is taken only once the client's certificate
	// has arrived, around its verification, so a client that stalls before
	// sending it holds none.
	MaxRegistering int
	// SlotWait is how long a registration whose certificate arrived waits
	// for a slot (default 5 s), apart from the other deadlines. Past it the
	// handshake ends and the client dials again; it is counted as busy.
	SlotWait time.Duration
	// CertTimeout is how long a registration may take from its ClientHello
	// to its certificate, and again for the rest of its handshake after the
	// check (default 3 s). Before its certificate a registration costs a
	// goroutine and a socket.
	CertTimeout time.Duration
	// MaxPending caps the registrations waiting for their client's
	// certificate (default 512). Past it the oldest is closed; a new one is
	// never refused.
	MaxPending int
	// Stats counts failed and limited registration handshakes; nil counts
	// nothing.
	Stats *stats.Stats
	// HandshakeTimeout bounds a public TLS handshake (default 10 s).
	HandshakeTimeout time.Duration
	// FirstByteTimeout is how long a new connection may stay silent
	// (default 2 s): an empty connection ends long before HandshakeTimeout.
	FirstByteTimeout time.Duration
	// MaxHandshakes caps the connections whose TLS handshake runs and that
	// are not a registration waiting for its certificate (default 256).
	// Past it a connection is closed, never the new one: the oldest that
	// has not sent its whole ClientHello, else the oldest that has. So a
	// flood of empty connections does not cut running handshakes, and a
	// flood of stalled handshakes (each ends at HandshakeTimeout anyway)
	// delays the others but locks none out.
	MaxHandshakes int
	// MaxConns caps the public connections after their handshake (default
	// 256), MaxConnsPerSource those from one source address (default 32).
	// Past a cap the connection idle the longest is closed; when none is
	// idle, the new one. Registrations are not counted here: their sessions
	// have caps of their own (package register).
	MaxConns          int
	MaxConnsPerSource int
	// SharedSources says every client shows one shared address, as behind
	// swarm's ingress mode (QITS_PUBLIC_CLIENT_ADDRESSES=shared-ingress);
	// then no per-source cap acts. False, the default, keeps them.
	SharedSources bool
	Log           *slog.Logger

	mu          sync.Mutex
	ln          net.Listener
	public      *chanListener
	closing     bool
	registering chan struct{}
	pending     *list.List
	silent      *list.List         // handshakes before their whole ClientHello
	handshaking *list.List         // public handshakes after it
	conns       map[net.Conn]*conn // public connections after their handshake
	perSource   map[string]int
	warned      map[string]time.Time
	hold        func() // tests: runs inside a verification slot
}

// warn logs a WARN line for key at most once every 10 s.
func (f *Front) warn(key, msg string, args ...any) {
	f.mu.Lock()
	if f.warned == nil {
		f.warned = map[string]time.Time{}
	}
	now := time.Now()
	if now.Sub(f.warned[key]) < 10*time.Second {
		f.mu.Unlock()
		return
	}
	f.warned[key] = now
	f.mu.Unlock()
	f.log().Warn(msg, args...)
}

// enter counts r among the running handshakes, as one that has not sent its
// ClientHello; past MaxHandshakes one is closed (see MaxHandshakes).
func (f *Front) enter(r *registration) {
	f.mu.Lock()
	if f.handshaking == nil {
		f.handshaking, f.silent = list.New(), list.New()
	}
	r.handshake, r.in = f.silent.PushBack(r), f.silent
	max := f.MaxHandshakes
	if max <= 0 {
		max = 256
	}
	var shed []*registration
	for f.silent.Len()+f.handshaking.Len() > max {
		// Never the connection just added: an attacker holding max
		// stalled handshakes would lock out every new client.
		from := f.silent
		if from.Front().Value.(*registration) == r {
			from = f.handshaking
		}
		if from.Len() == 0 {
			break
		}
		old := from.Remove(from.Front()).(*registration)
		old.handshake, old.in, old.shed = nil, nil, true
		shed = append(shed, old)
	}
	running := f.silent.Len() + f.handshaking.Len()
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.PublicHandshakeShed()
		_ = old.raw.Close()
	}
	if len(shed) > 0 {
		f.warn("handshakes", "too many TLS handshakes at once; closed the oldest", "event", "shed",
			"handshakes", running, "max", max)
	}
}

// leave takes r out of the running handshakes.
func (f *Front) leave(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.handshake != nil {
		r.in.Remove(r.handshake)
		r.handshake, r.in = nil, nil
	}
}

// helloArrived moves a public handshake among those that sent their
// ClientHello, which are closed last.
func (f *Front) helloArrived(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.handshake != nil && r.in == f.silent {
		f.silent.Remove(r.handshake)
		r.handshake, r.in = f.handshaking.PushBack(r), f.handshaking
	}
}

// conn is one public connection after its handshake.
type conn struct {
	tc     net.Conn // the *tls.Conn the HTTP server holds
	raw    net.Conn // its TCP connection: closing it never waits for the client
	source string   // SourceKey of its address; "" when sources are shared
	busy   int      // requests on it that hold a forwarding place
	since  time.Time
}

// admit counts a public connection after its handshake. When MaxConns are
// open, or MaxConnsPerSource from the same source, the connection idle the
// longest (of all, or of that source) is closed to make room; when none is
// idle the new one is closed. So one client cannot hold every place: an idle
// connection is the first to go, and a busy one ends by the request limits.
// A connection is busy only while one of its requests holds a forwarding
// place (Forwarding); anything else, a request for an unclaimed path or a
// slow body that is not forwarded, leaves it evictable. The count drops
// when the connection closes.
func (f *Front) admit(raw *trackedConn, tc net.Conn, addr string) bool {
	max, perSource := f.MaxConns, f.MaxConnsPerSource
	if max <= 0 {
		max = 256
	}
	if perSource <= 0 {
		perSource = 32
	}
	source := SourceKey(addr)
	if f.SharedSources {
		source = ""
	}
	for {
		f.mu.Lock()
		if f.conns == nil {
			f.conns = map[net.Conn]*conn{}
		}
		var victim *conn
		reason := ""
		switch {
		case source != "" && f.perSource[source] >= perSource:
			victim, reason = f.oldestIdle(source), "too-many-connections-from-source"
		case len(f.conns) >= max:
			victim, reason = f.oldestIdle(""), "too-many-connections"
		}
		if reason == "" {
			f.conns[tc] = &conn{tc: tc, raw: raw, source: source, since: time.Now()}
			if source != "" {
				f.perSource[source]++
			}
			f.mu.Unlock()
			return raw.track(func() { f.forget(tc) })
		}
		open := len(f.conns)
		if victim != nil {
			// Out of the count now, so a racing admit does not pick it too.
			f.forgetLocked(victim.tc)
		}
		f.mu.Unlock()
		if victim == nil {
			f.Stats.ConnectionRefused()
			f.warn(reason, "too many public connections and none idle; closed a new one", "event", "refused",
				"reason", reason, "connections", open, "max", max, "maxPerSource", perSource)
			return false
		}
		f.Stats.ConnectionEvicted()
		f.warn(reason+"-evicted", "too many public connections; closed the one idle the longest", "event", "shed",
			"reason", reason, "connections", open, "max", max, "maxPerSource", perSource)
		// The TCP connection, not the TLS one: a TLS close sends an alert
		// and waits up to 5 s for a client that reads nothing.
		_ = victim.raw.Close()
	}
}

// oldestIdle is the connection idle the longest, of source or of all when
// source is "". The caller holds mu.
func (f *Front) oldestIdle(source string) *conn {
	var best *conn
	for _, c := range f.conns {
		if c.busy > 0 || (source != "" && c.source != source) {
			continue
		}
		if best == nil || c.since.Before(best.since) {
			best = c
		}
	}
	return best
}

func (f *Front) forget(tc net.Conn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgetLocked(tc)
}

// forgetLocked drops tc from the count. The caller holds mu.
func (f *Front) forgetLocked(tc net.Conn) {
	c, ok := f.conns[tc]
	if !ok {
		return
	}
	delete(f.conns, tc)
	if c.source != "" {
		if f.perSource[c.source]--; f.perSource[c.source] <= 0 {
			delete(f.perSource, c.source)
		}
	}
}

type connKey struct{}

// connContext puts the connection into its requests' context, so
// Forwarding can find it.
func (f *Front) connContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, &connRef{f: f, tc: c})
}

type connRef struct {
	f  *Front
	tc net.Conn
}

// Forwarding marks the connection of the request ctx belongs to as busy
// until done is called: it holds a forwarding place and is not evicted. A
// context with no connection of a Front marks nothing.
func Forwarding(ctx context.Context) (done func()) {
	ref, _ := ctx.Value(connKey{}).(*connRef)
	if ref == nil {
		return func() {}
	}
	ref.f.mu.Lock()
	if c := ref.f.conns[ref.tc]; c != nil {
		c.busy++
	}
	ref.f.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			ref.f.mu.Lock()
			defer ref.f.mu.Unlock()
			if c := ref.f.conns[ref.tc]; c != nil {
				if c.busy--; c.busy == 0 {
					c.since = time.Now()
				}
			}
		})
	}
}

// SourceKey is the per-source key of a client address: an IPv4 address
// (also written IPv4-mapped in IPv6) as itself, an IPv6 address as its /64,
// which one client usually holds whole.
func SourceKey(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

func (f *Front) perSourceInit() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.perSource == nil {
		f.perSource = map[string]int{}
	}
}

// trackedConn runs a function once when it closes.
type trackedConn struct {
	net.Conn
	mu      sync.Mutex
	closed  bool
	onClose func()
}

func (c *trackedConn) Close() error {
	c.mu.Lock()
	fn := c.onClose
	c.onClose, c.closed = nil, true
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return c.Conn.Close()
}

// track sets fn to run at Close. If c is closed already it runs fn now and
// reports false.
func (c *trackedConn) track(fn func()) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		fn()
		return false
	}
	c.onClose = fn
	c.mu.Unlock()
	return true
}

// errBusy ends a registration whose certificate found no verification slot
// within SlotWait. It is no failure of the client's.
var errBusy = errors.New("no verification slot within the wait")

func (f *Front) slots() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registering == nil {
		n := f.MaxRegistering
		if n <= 0 {
			n = 64
		}
		f.registering = make(chan struct{}, n)
	}
	return f.registering
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// registration is one registration handshake's state.
type registration struct {
	raw       net.Conn
	limit     *handshakeConn
	handshake *list.Element // in f.silent or f.handshaking until it is known as a registration, or done
	in        *list.List    // the list handshake is in
	pending   *list.Element // in f.pending until the certificate arrives
	started   bool          // the client asked for the registration protocol
	arrived   bool          // its certificate arrived
	shed      bool          // closed to make room for a newer one
}

// await puts r among the registrations waiting for a certificate; past
// MaxPending the oldest is closed.
func (f *Front) await(r *registration) {
	f.mu.Lock()
	if f.pending == nil {
		f.pending = list.New()
	}
	r.pending = f.pending.PushBack(r)
	max := f.MaxPending
	if max <= 0 {
		max = 512
	}
	var shed []*registration
	for f.pending.Len() > max {
		old := f.pending.Remove(f.pending.Front()).(*registration)
		old.pending, old.shed = nil, true
		shed = append(shed, old)
	}
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.HandshakeShed()
		_ = old.raw.Close()
	}
}

// settle takes r out of the waiting registrations.
func (f *Front) settle(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.pending != nil {
		f.pending.Remove(r.pending)
		r.pending = nil
	}
}

// TLSConfig is the listener's TLS configuration for one connection, chosen by
// the protocols the client offers.
func (f *Front) TLSConfig(r *registration) *tls.Config {
	public := PublicTLS(f.Certs)
	certTimeout := orDefault(f.CertTimeout, 3*time.Second)
	register := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{f.RegisterALPN},
		// Any certificate is asked for; verifyWorkload checks it inside a
		// slot, so the chain check is what the slots bound.
		ClientAuth:     tls.RequireAnyClientCert,
		GetCertificate: f.Certs.GetCertificate,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			r.arrived = true
			f.settle(r)
			_ = r.raw.SetDeadline(time.Now().Add(orDefault(f.SlotWait, 5*time.Second) + certTimeout))
			wait := time.NewTimer(orDefault(f.SlotWait, 5*time.Second))
			defer wait.Stop()
			select {
			case f.slots() <- struct{}{}:
			case <-wait.C:
				f.Stats.HandshakeBusy()
				return errBusy
			}
			if f.hold != nil {
				f.hold()
			}
			err := f.verifyWorkload(raw)
			<-f.slots()
			_ = r.raw.SetDeadline(time.Now().Add(certTimeout))
			return err
		},
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// The whole ClientHello is in: the rest of the client's flight
			// gets its own byte limit.
			r.limit.allow(MaxClientFlight)
			if !slices.Contains(hello.SupportedProtos, f.RegisterALPN) {
				f.helloArrived(r)
				return public, nil
			}
			r.started = true
			_ = r.raw.SetDeadline(time.Now().Add(certTimeout))
			f.leave(r)
			f.await(r)
			return register, nil
		},
	}
}

// verifyWorkload checks a registering client certificate: it chains to an
// anchor directly (qits-certificates issues no intermediates, so none are
// taken from the client), is in its validity with clientAuth, and is valid
// for no longer than a workload certificate lives.
func (f *Front) verifyWorkload(raw [][]byte) error {
	if len(raw) == 0 {
		return errors.New("no client certificate")
	}
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return fmt.Errorf("the client certificate does not parse: %w", err)
	}
	if f.MaxClientValidity <= 0 {
		return errors.New("no limit on the client certificate's validity is set")
	}
	if window := leaf.NotAfter.Sub(leaf.NotBefore); window > f.MaxClientValidity {
		return fmt.Errorf("the client certificate is valid for %s, longer than a workload certificate (%s)", window, f.MaxClientValidity)
	}
	if f.Anchors == nil {
		return errors.New("no anchors")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: f.Anchors, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("the client certificate is not signed by an anchor itself: %w", err)
	}
	return nil
}

// Serve accepts on ln until Close, handing public connections to srv. srv
// must not be served elsewhere; its Shutdown ends the public side.
func (f *Front) Serve(ln net.Listener, srv *http.Server) error {
	f.mu.Lock()
	f.ln = ln
	f.public = newChanListener(ln.Addr())
	public := f.public
	f.mu.Unlock()
	srv.TLSConfig = PublicTLS(f.Certs)
	srv.ConnContext = f.connContext
	go func() { _ = srv.Serve(public) }()
	for {
		raw, err := ln.Accept()
		if err != nil {
			f.mu.Lock()
			closing := f.closing
			f.mu.Unlock()
			if closing {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go f.handle(raw, public)
	}
}

// Close stops accepting. Connections already handed on stay with their
// owner: the public server's Shutdown and the registration's Close end them.
func (f *Front) Close() {
	f.mu.Lock()
	f.closing = true
	ln := f.ln
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (f *Front) log() *slog.Logger {
	if f.Log != nil {
		return f.Log
	}
	return slog.Default()
}

func (f *Front) handle(accepted net.Conn, public *chanListener) {
	raw := &trackedConn{Conn: accepted}
	addr := raw.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	// The first byte must come within FirstByteTimeout; then the public's
	// whole handshake has HandshakeTimeout from the accept; a
	// registration's deadlines are set as it goes (TLSConfig). Deadlines,
	// not a context: a context would cut a registration waiting for its
	// slot.
	end := time.Now().Add(orDefault(f.HandshakeTimeout, 10*time.Second))
	_ = raw.SetDeadline(time.Now().Add(min(orDefault(f.FirstByteTimeout, 2*time.Second), time.Until(end))))
	limit := &handshakeConn{Conn: raw, left: MaxClientHello, onFirst: func() { _ = raw.SetDeadline(end) }}
	r := &registration{raw: raw, limit: limit}
	f.enter(r)
	tc := tls.Server(limit, f.TLSConfig(r))
	err := tc.HandshakeContext(context.Background())
	f.leave(r)
	f.settle(r)
	if err != nil {
		_ = raw.Close()
		switch {
		case limit.tooLarge():
			f.Stats.HandshakeTooLarge()
			f.warn("too-large", "a TLS client sent more than a handshake needs; closed", "event", "refused",
				"reason", "handshake-too-large", "remote", addr)
			return
		case !r.started:
			// Scanners and broken clients: not worth more than a debug line.
			f.log().Debug("a TLS handshake failed", "remote", addr, "error", err)
			return
		case !r.arrived:
			// Stalled before its certificate, or shed for a newer one:
			// counted in the summary, no failure of a certificate.
			f.mu.Lock()
			shed := r.shed
			f.mu.Unlock()
			if !shed {
				f.Stats.HandshakeStalled()
			}
			f.log().Debug("a registration ended before its certificate", "remote", addr, "error", err)
			return
		case errors.Is(err, errBusy):
			return
		}
		// A registration whose certificate was refused. Counted always;
		// logged at most Burst lines per address, then one per Refill.
		// Nothing is refused for it.
		f.Stats.HandshakeFailed()
		if f.LogLimiter.Allow(addr) {
			msg := err.Error()
			if len(msg) > 256 {
				msg = msg[:256] + "..."
			}
			f.log().Info("a registration handshake failed", "event", "refused",
				"reason", "handshake", "remote", addr, "error", msg)
		} else {
			f.Stats.HandshakeLogSuppressed()
		}
		return
	}
	_ = raw.SetDeadline(time.Time{})
	limit.allow(-1)
	if tc.ConnectionState().NegotiatedProtocol == f.RegisterALPN {
		f.Register(tc)
		_ = tc.Close()
		return
	}
	if f.perSourceInit(); !f.admit(raw, tc, addr) {
		_ = raw.Close()
		return
	}
	if !public.push(tc) {
		_ = raw.Close()
	}
}

// chanListener hands the front's public connections to http.Server.
type chanListener struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// The most a client may send in a TLS handshake: its ClientHello, and then
// the rest of its flight (for a registration its certificate, which is one
// leaf of about 1 KiB, as the anchors sign every leaf directly). Go alone
// takes a ClientHello of 64 KiB and a client certificate message of 256 KiB,
// and holds it in memory until it is complete.
const (
	MaxClientHello  = 16 << 10
	MaxClientFlight = 16 << 10
)

// errTooLarge ends a handshake whose client sent more than the limit.
var errTooLarge = errors.New("the client sent more than a TLS handshake needs")

// handshakeConn limits the bytes the client sends during the handshake and
// moves the deadline when its first byte arrives. A read never asks for more
// than the bytes left, so a handshake message past the limit is never held
// in memory.
type handshakeConn struct {
	net.Conn
	onFirst func()

	mu    sync.Mutex
	left  int // bytes the client may still send; -1: no limit
	first bool
	over  bool
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	left := c.left
	if left == 0 {
		c.over = true
		c.mu.Unlock()
		return 0, errTooLarge
	}
	c.mu.Unlock()
	if left > 0 && len(p) > left {
		p = p[:left]
	}
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	if c.left > 0 {
		c.left = max(c.left-n, 0)
	}
	first := !c.first && n > 0
	if first {
		c.first = true
	}
	c.mu.Unlock()
	if first && c.onFirst != nil {
		c.onFirst()
	}
	return n, err
}

// allow sets the bytes the client may still send; -1 lifts the limit.
func (c *handshakeConn) allow(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.left = n
}

func (c *handshakeConn) tooLarge() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.over
}
