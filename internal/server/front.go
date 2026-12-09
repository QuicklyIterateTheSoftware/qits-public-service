package server

import (
	"container/list"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/register"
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
	// PublicHost is the one name served (QITS_PUBLIC_HOST, lower case). A
	// ClientHello whose server name (lower-cased, one trailing dot dropped)
	// is absent or another is refused in the handshake with
	// unrecognized_name: the public and the claiming services alike. The
	// node's other names reach the same address, and the wildcard
	// certificate covers them. Required: empty refuses every client.
	PublicHost string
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
	// MaxPending caps the registrations waiting for their certificate
	// (default 512). Past it one of the source holding the most is closed
	// (globalVictimLocked). Half as many may hold a certificate and
	// wait for their handshake to end, half of MaxPendingPerSource per
	// source (certify).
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
	// MaxHandshakesPerSource caps the running public handshakes of one
	// source (default 16): an IPv4 address, or an IPv6 /64, with twice as
	// many per /56 and four times per /48. Past it that source's own oldest
	// handshake is closed, so one address sending ClientHellos fast cuts
	// only its own. MaxHandshakes stays as the backstop for many sources.
	MaxHandshakesPerSource int
	// MaxPendingPerSource caps one source's registrations waiting for their
	// certificate (default 64; /56 and /48 as above). Past it that source's
	// own oldest is closed.
	MaxPendingPerSource int
	// MaxConns caps the public connections after their handshake (default
	// 256), MaxConnsPerSource those from one source address (default 32).
	// Past a cap the connection idle the longest is closed; when none is
	// idle, the new one. Registrations are not counted here: their sessions
	// have caps of their own (package register).
	MaxConns          int
	MaxConnsPerSource int
	// SharedSources is for tests only (no setting reaches it): every client
	// shows one shared address, so no per-source cap acts.
	SharedSources bool
	Log           *slog.Logger

	mu          sync.Mutex
	ln          net.Listener
	public      *chanListener
	closing     bool
	registering chan struct{}
	pending     *list.List
	silent      *list.List            // handshakes before their whole ClientHello
	handshaking *list.List            // public handshakes after it
	hsSources   map[string]*list.List // the handshakes of silent and handshaking, per source key, oldest first
	pdSources   map[string]*list.List // the registrations of pending, per source key, oldest first
	certified   *list.List            // registrations whose certificate arrived, until their handshake ends
	ctSources   map[string]*list.List // the registrations of certified, per source key, oldest first
	conns       map[net.Conn]*conn    // public connections after their handshake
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
// ClientHello. Past MaxHandshakesPerSource the source's own oldest is
// closed, then past MaxHandshakes one of all (see MaxHandshakes).
func (f *Front) enter(r *registration) {
	f.mu.Lock()
	if f.handshaking == nil {
		f.handshaking, f.silent, f.hsSources = list.New(), list.New(), map[string]*list.List{}
	}
	r.handshake, r.in = f.silent.PushBack(r), f.silent
	r.hsEls = pushSources(f.hsSources, r.keys, r)
	max := f.MaxHandshakes
	if max <= 0 {
		max = 256
	}
	perSource := f.MaxHandshakesPerSource
	if perSource <= 0 {
		perSource = 16
	}
	var shed []*registration
	ownShed := 0
	for {
		old := oldestOver(f.hsSources, r.keys, perSource, r)
		if old == nil {
			break
		}
		f.dropHandshakeLocked(old)
		shed = append(shed, old)
		ownShed++
	}
	for f.silent.Len()+f.handshaking.Len() > max {
		// First, if the key with the highest load (as for the waiting
		// registrations) holds more than its fair share (the cap over the
		// sources running any, at least 2), its oldest still silent, else
		// its oldest: a flood from a few sources cuts only theirs. Else
		// the rule below: the oldest silent of all, then the oldest.
		if most := overShareLocked(f.hsSources, nil, max, 2); most != nil {
			var old, oldSilent *registration
			for el := most.Front(); el != nil; el = el.Next() {
				if e := el.Value.(*registration); e != r {
					if old == nil {
						old = e
					}
					if oldSilent == nil && e.in == f.silent {
						oldSilent = e
					}
				}
			}
			if oldSilent != nil {
				old = oldSilent
			}
			if old != nil {
				f.dropHandshakeLocked(old)
				shed = append(shed, old)
				continue
			}
		}
		// Never the connection just added: an attacker holding max
		// stalled handshakes would lock out every new client.
		from := f.silent
		if from.Front().Value.(*registration) == r {
			from = f.handshaking
		}
		if from.Len() == 0 {
			break
		}
		old := from.Front().Value.(*registration)
		f.dropHandshakeLocked(old)
		shed = append(shed, old)
	}
	running := f.silent.Len() + f.handshaking.Len()
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.PublicHandshakeShed()
		_ = old.raw.Close()
	}
	if ownShed > 0 {
		f.warn("handshakes-source", "too many TLS handshakes from one source; closed its oldest", "event", "shed",
			"reason", "too-many-handshakes-from-source", "handshakes", running, "maxPerSource", perSource)
	}
	if len(shed) > ownShed {
		f.warn("handshakes", "too many TLS handshakes at once; closed the oldest", "event", "shed",
			"handshakes", running, "max", max)
	}
}

// dropHandshakeLocked takes old out of the running handshakes as shed. The
// caller holds mu.
func (f *Front) dropHandshakeLocked(old *registration) {
	old.in.Remove(old.handshake)
	removeSources(f.hsSources, old.keys, old.hsEls)
	old.handshake, old.in, old.hsEls, old.shed = nil, nil, nil, true
}

// sourceKeys are the per-source keys of addr: an IPv4 address alone, an
// IPv6 address's /64, /56 and /48. None when sources are shared (tests).
func (f *Front) sourceKeys(addr string) []string {
	if f.SharedSources {
		return nil
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return []string{addr}
	}
	if ip = ip.Unmap(); ip.Is4() {
		return []string{ip.String()}
	}
	keys := make([]string, 0, 3)
	for _, bits := range []int{64, 56, 48} {
		p, _ := ip.Prefix(bits)
		keys = append(keys, p.String())
	}
	return keys
}

// pushSources adds r at the end of each of its keys' lists.
func pushSources(m map[string]*list.List, keys []string, r *registration) []*list.Element {
	els := make([]*list.Element, len(keys))
	for i, k := range keys {
		l := m[k]
		if l == nil {
			l = list.New()
			m[k] = l
		}
		els[i] = l.PushBack(r)
	}
	return els
}

func removeSources(m map[string]*list.List, keys []string, els []*list.Element) {
	for i, el := range els {
		if l := m[keys[i]]; l != nil {
			l.Remove(el)
			if l.Len() == 0 {
				delete(m, keys[i])
			}
		}
	}
}

// oldestOver is the oldest entry other than r of the first of keys that
// holds more than its cap (perSource for the first key, then twice, four
// times), or nil.
func oldestOver(m map[string]*list.List, keys []string, perSource int, r *registration) *registration {
	for i, k := range keys {
		l := m[k]
		if l == nil || l.Len() <= perSource<<i {
			continue
		}
		for el := l.Front(); el != nil; el = el.Next() {
			if old := el.Value.(*registration); old != r {
				return old
			}
		}
	}
	return nil
}

// leave takes r out of the running handshakes.
func (f *Front) leave(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.handshake != nil {
		r.in.Remove(r.handshake)
		removeSources(f.hsSources, r.keys, r.hsEls)
		r.handshake, r.in, r.hsEls = nil, nil, nil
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
	keys      []string        // its source keys (sourceKeys)
	hsEls     []*list.Element // in f.hsSources, beside handshake
	pdEls     []*list.Element // in f.pdSources, beside pending
	handshake *list.Element   // in f.silent or f.handshaking until it is known as a registration, or done
	in        *list.List      // the list handshake is in
	pending   *list.Element   // in f.pending until the certificate arrives
	certEl    *list.Element   // in f.certified from its certificate until the handshake ends
	ctEls     []*list.Element // in f.ctSources, beside certEl
	checkedAt time.Time       // when its certificate check returned; zero before
	flightMin int             // the least bytes of complete records the rest of its flight takes (restOfFlight)
	ctReserve bool            // it holds a place of its source's certified reserve
	started   bool            // the client asked for the registration protocol
	arrived   bool            // its certificate arrived
	waitSince time.Time       // when it began to wait for its certificate
	reserved  bool            // it holds a place of its source's reserve
	wrongName bool            // its server name is not PublicHost
	shed      bool            // closed to make room for a newer one
}

// await puts r among the registrations waiting for a certificate. Past
// MaxPendingPerSource the source's own oldest is closed, then past
// MaxPending the oldest of all.
func (f *Front) await(r *registration) (kept bool) {
	f.mu.Lock()
	if f.pending == nil {
		f.pending, f.pdSources = list.New(), map[string]*list.List{}
	}
	r.pending, r.waitSince = f.pending.PushBack(r), time.Now()
	r.pdEls = pushSources(f.pdSources, r.keys, r)
	max := f.MaxPending
	if max <= 0 {
		max = 512
	}
	perSource := f.MaxPendingPerSource
	if perSource <= 0 {
		perSource = 64
	}
	shed := f.sourceRoomLocked(r, perSource)
	ownShed := len(shed)
	for f.pending.Len() > max {
		old := f.globalVictimLocked(r)
		f.dropPendingLocked(old)
		shed = append(shed, old)
	}
	waiting := f.pending.Len()
	kept = !r.shed
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.HandshakeShed()
		_ = old.raw.Close()
	}
	if ownShed > 0 {
		f.warn("pending-source", "too many registrations from one source wait for their certificate; closed its oldest outside its reserve, or one of its reserve that waited 500 ms", "event", "shed",
			"reason", "too-many-registrations-from-source", "waiting", waiting, "maxPerSource", perSource)
	}
	return kept
}

// waitProtected is how long a place in a source's reserve is kept for
// the registration that holds it: longer than a client needs from its
// ClientHello to its certificate, one round trip and the server's own
// work (a client 100 ms each way needed about 230 ms under a flood).
const waitProtected = 500 * time.Millisecond

// sourceRoomLocked makes room for r among the waiting registrations of its
// source keys and returns the ones it closed. The caller holds mu.
//
// Every one waiting has sent no certificate yet: one whose certificate
// arrived is among the certified ones (certify), which no newcomer here
// closes. The rest cannot be told apart by what they sent, and all
// claiming services of one node share its address, so neither by source. What tells them apart
// is time: a client that answers sends its certificate within its round
// trip. So a source's places (perSource, twice per /56, four times per
// /48) are two parts:
//
//   - The reserve, half: a place there is kept for waitProtected, and
//     a new registration takes one only if one is free or its holder waited
//     that long. A flood gets these places only as fast as they turn over
//     (32 per 500 ms), so a slow client of the same address gets one with
//     about its share of the arrivals, and keeps it until its certificate
//     comes.
//   - The rest: the oldest goes at once for a new registration. A flood
//     turns these over fast (32 places at 6000 a second: 5 ms), so they
//     serve a near client, which answers within that.
func (f *Front) sourceRoomLocked(r *registration, perSource int) []*registration {
	reserve := max(perSource/2, 1)
	rest := perSource - reserve
	var shed []*registration
	drop := func(old *registration) {
		if old.pending != nil {
			f.dropPendingLocked(old)
			shed = append(shed, old)
		}
	}
	var stale []*registration
	inReserve := true
	for i, k := range r.keys {
		n, oldest := 0, (*registration)(nil)
		for el := f.pdSources[k].Front(); el != nil; el = el.Next() {
			if e := el.Value.(*registration); e.reserved {
				if n++; oldest == nil {
					oldest = e
				}
			}
		}
		if n < reserve<<i {
			continue
		}
		if time.Since(oldest.waitSince) < waitProtected {
			inReserve = false
			break
		}
		stale = append(stale, oldest)
	}
	if inReserve {
		for _, old := range stale {
			drop(old)
		}
		r.reserved = true
		return shed
	}
	for i, k := range r.keys {
		for {
			n, oldest := 0, (*registration)(nil)
			for el := f.pdSources[k].Front(); el != nil; el = el.Next() {
				if e := el.Value.(*registration); !e.reserved {
					if n++; oldest == nil && e != r {
						oldest = e
					}
				}
			}
			if n <= max(rest, 1)<<i || oldest == nil {
				break
			}
			drop(oldest)
		}
	}
	return shed
}

// globalVictimLocked is the waiting registration to close when all of
// them reach MaxPending. The load of a source key is its waiting
// registrations over its weight (an IPv4 address or IPv6 /64 1, a /56 2,
// a /48 4: the per-source caps scale the same), so a flood spread over
// the /64s of one /48 counts as that /48. If the key with the highest load
// holds more than its fair share (MaxPending over the sources waiting, at
// least 2), one of it goes: its oldest outside the reserve, else its
// oldest. So a source within its share loses nothing while another holds
// more. Otherwise (many sources holding about as many) the oldest of all
// goes if it waited waitProtected, else the newcomer r: no place is held
// for good, and one that a slow client got is kept for that long. The
// caller holds mu.
func (f *Front) globalVictimLocked(r *registration) *registration {
	max := f.MaxPending
	if max <= 0 {
		max = 512
	}
	if most := overShareLocked(f.pdSources, nil, max, 2); most != nil {
		var oldest, oldestOut *registration
		for el := most.Front(); el != nil; el = el.Next() {
			e := el.Value.(*registration)
			if e == r {
				continue
			}
			if oldest == nil {
				oldest = e
			}
			if oldestOut == nil && !e.reserved {
				oldestOut = e
			}
		}
		if oldestOut != nil {
			return oldestOut
		}
		if oldest != nil {
			return oldest
		}
	}
	old := f.pending.Front().Value.(*registration)
	if old == r {
		old = f.pending.Front().Next().Value.(*registration)
	}
	if time.Since(old.waitSince) >= waitProtected {
		return old
	}
	return r
}

// keyWeight is how many times a source's cap a key holds: 1 for an IPv4
// address or an IPv6 /64, 2 for a /56, 4 for a /48.
func keyWeight(k string) float64 {
	switch {
	case strings.HasSuffix(k, "/56"):
		return 2
	case strings.HasSuffix(k, "/48"):
		return 4
	}
	return 1
}

// mostLoaded is the list of m with the highest load (length over
// keyWeight) and that load.
func mostLoaded(m map[string]*list.List) (*list.List, float64) {
	var most *list.List
	load := 0.0
	for k, l := range m {
		if v := float64(l.Len()) / keyWeight(k); most == nil || v > load {
			most, load = l, v
		}
	}
	return most, load
}

// certify moves r, whose certificate arrived, from the waiting
// registrations into the certified ones, where no registration without a
// certificate can close it. A certificate proves nothing until
// CertificateVerify (certificate bytes are public), so this set is
// bounded too: half of MaxPending in all and half of MaxPendingPerSource
// per source (twice per /56, four times per /48). Room is made like this:
//
//   - First goes a registration whose flight stalled: flightGap after its
//     check, not enough complete records past the certificate's came for
//     CertificateVerify and Finished, or afterCheck passed whatever came
//     (flightStalledIn), of r's own source first, then the longest stalled
//     of all.
//   - At the per-source cap a source evicts only its own: half its places
//     are a reserve, kept until the holder waited checkedGrace after its
//     check; in the other half the oldest goes at once. (A /56 or /48 at
//     its cap: its longest-stalled of checkedGrace, else its oldest
//     outside the reserve, else r is refused.)
//   - At the cap of all, a source above its fair share (the cap over the
//     sources holding any, at least 1), or holding more than r's would
//     with r, loses its longest-stalled checked registration, of any age,
//     else its oldest outside its reserve, else its oldest.
//   - Else the longest-stalled checked registration of all goes if it
//     waited checkedGrace, else r is refused: it ends as busy and its
//     client dials again.
func (f *Front) certify(r *registration) bool {
	f.mu.Lock()
	if r.shed {
		f.mu.Unlock()
		return false
	}
	if r.pending != nil {
		f.pending.Remove(r.pending)
		removeSources(f.pdSources, r.keys, r.pdEls)
		r.pending, r.pdEls = nil, nil
	}
	if f.certified == nil {
		f.certified, f.ctSources = list.New(), map[string]*list.List{}
	}
	all, perSource := f.certifiedCaps()
	var shed []*registration
	// First a registration whose flight stopped after its certificate
	// (flightStalled), of r's own source first.
	for i, k := range r.keys {
		if l := f.ctSources[k]; l != nil && l.Len() >= perSource<<i {
			if v := flightStalledIn(l); v != nil {
				f.dropCertifiedLocked(v)
				shed = append(shed, v)
			}
		}
	}
	if f.certified.Len() >= all {
		var v *registration
		for _, k := range r.keys {
			if v = flightStalledIn(f.ctSources[k]); v != nil {
				break
			}
		}
		if v == nil {
			v = flightStalledIn(f.certified)
		}
		if v != nil {
			f.dropCertifiedLocked(v)
			shed = append(shed, v)
		}
	}
	ok := true
	for i, k := range r.keys {
		l := f.ctSources[k]
		if i == 0 {
			// The narrowest key: the reserve.
			reserve := max(perSource/2, 1)
			n := 0
			if l != nil {
				for el := l.Front(); el != nil; el = el.Next() {
					if el.Value.(*registration).ctReserve {
						n++
					}
				}
			}
			var v *registration
			switch {
			case n < reserve:
				r.ctReserve = true
			default:
				if v = longestStalledWhere(l, checkedGrace, func(e *registration) bool { return e.ctReserve }); v != nil {
					r.ctReserve = true
				}
			}
			if l != nil && l.Len() >= perSource && v == nil {
				v = oldestWhere(l, func(e *registration) bool { return !e.ctReserve })
				if v == nil {
					ok = false
					break
				}
			}
			if v != nil {
				f.dropCertifiedLocked(v)
				shed = append(shed, v)
			}
			continue
		}
		if l != nil && l.Len() >= perSource<<i {
			v := longestStalled(l, checkedGrace)
			if v == nil {
				v = oldestWhere(l, func(e *registration) bool { return !e.ctReserve })
			}
			if v == nil {
				ok = false
				break
			}
			f.dropCertifiedLocked(v)
			shed = append(shed, v)
		}
	}
	if ok && f.certified.Len() >= all {
		if v := f.certifiedVictimLocked(r, all); v != nil {
			f.dropCertifiedLocked(v)
			shed = append(shed, v)
		} else {
			ok = false
		}
	}
	if !ok {
		r.ctReserve = false
	}
	if ok {
		r.certEl = f.certified.PushBack(r)
		r.ctEls = pushSources(f.ctSources, r.keys, r)
	}
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.HandshakeShed()
		_ = old.raw.Close()
	}
	return ok
}

// certifiedCaps are the caps of the certified registrations, in all and
// per source.
func (f *Front) certifiedCaps() (all, perSource int) {
	pending, per := f.MaxPending, f.MaxPendingPerSource
	if pending <= 0 {
		pending = 512
	}
	if per <= 0 {
		per = 64
	}
	return max(pending/2, 1), max(per/2, 1)
}

// flightGap is how long after its certificate was checked a registration
// may go without the rest of its flight (below; read, or waiting in the
// socket) before its flight counts as stalled. A TLS 1.3 client
// sends Certificate, CertificateVerify and Finished in one flight, in one
// write: whatever its distance, the rest arrives with the certificate.
// Only a client that holds it back (or a lost segment: that client dials
// again) leaves a gap. The time counts from the check's end, so waiting
// for the server's own check slot never counts against the client; a
// client that packs the whole flight in one record has nothing past it,
// but its handshake ends at once after the check.
//
// "The rest" is complete records past the certificate's, totalling at
// least what CertificateVerify and Finished take for the certificate's key
// (restOfFlight): a byte, or a short record, is not the rest. And no flight
// is spared past afterCheck: a registration whose handshake has not ended
// then counts as stalled whatever arrived (its deadline closes it too).
const flightGap = 100 * time.Millisecond

// flightStalled tells whether e's flight stalled for at least gap after
// its check.
func flightStalled(e *registration, gap time.Duration) bool {
	if e.checkedAt.IsZero() {
		return false
	}
	age := time.Since(e.checkedAt)
	switch {
	case age < gap:
		return false
	case age >= afterCheck || e.limit == nil:
		return true
	}
	return e.limit.restArrived() < max(e.flightMin, minRestOfFlight)
}

// Sizes of the rest of a TLS 1.3 client's flight, in bytes on the wire.
const (
	// recordOverhead is a protected record's header (5), inner content
	// type (1) and AEAD tag (16).
	recordOverhead = 5 + 1 + 16
	// finishedMin is a Finished message: its header (4) and the verify
	// data, 32 bytes for SHA-256, the shortest hash TLS 1.3 uses.
	finishedMin = 4 + 32
	// verifyHeader is CertificateVerify without its signature: the
	// message header (4), the algorithm (2) and the signature length (2).
	verifyHeader = 4 + 2 + 2
	// minRestOfFlight is the least of all: an Ed25519 signature (64) in
	// one record with Finished.
	minRestOfFlight = recordOverhead + verifyHeader + 64 + finishedMin
)

// restOfFlight is the least the rest of the flight of the client whose
// certificate chain is raw takes: CertificateVerify, with the shortest
// signature its key makes, and Finished, in one record.
func restOfFlight(raw [][]byte) int {
	sig := 64
	if len(raw) > 0 {
		if leaf, err := x509.ParseCertificate(raw[0]); err == nil {
			switch k := leaf.PublicKey.(type) {
			case *rsa.PublicKey:
				sig = k.Size()
			case *ecdsa.PublicKey:
				// A DER sequence of two integers of the curve's size;
				// either may be a byte shorter (a leading zero), rarely
				// more: allow two bytes less than the usual shortest.
				n := (k.Curve.Params().BitSize + 7) / 8
				sig = 2 + 2*(2+n) - 2
			}
		}
	}
	return recordOverhead + verifyHeader + sig + finishedMin
}

// flightStalledIn is a registration of l whose flight stalled flightGap,
// the one certified first, or nil.
func flightStalledIn(l *list.List) *registration {
	// l is in the order of certify, about that of the checks: the first
	// match, so the scan costs one look at the socket in the common case.
	if l == nil {
		return nil
	}
	for el := l.Front(); el != nil; el = el.Next() {
		if e := el.Value.(*registration); flightStalled(e, flightGap) {
			return e
		}
	}
	return nil
}

// checkedGrace is how long a checked registration of a source within its
// share is kept for the rest of its flight: more than a round trip of a
// client far away.
const checkedGrace = 250 * time.Millisecond

// longestStalled is the registration of l whose check returned first
// among those whose flight stalled at least grace (flightStalled), or nil.
// One whose flight came whole is not taken for stalled before afterCheck.
func longestStalled(l *list.List, grace time.Duration) *registration {
	return longestStalledWhere(l, grace, func(*registration) bool { return true })
}

// longestStalledWhere is longestStalled among the registrations ok
// accepts.
func longestStalledWhere(l *list.List, grace time.Duration, ok func(*registration) bool) *registration {
	if l == nil {
		return nil
	}
	var v *registration
	for el := l.Front(); el != nil; el = el.Next() {
		e := el.Value.(*registration)
		if !ok(e) || !flightStalled(e, grace) {
			continue
		}
		if v == nil || e.checkedAt.Before(v.checkedAt) {
			v = e
		}
	}
	return v
}

// oldestWhere is the first registration of l that ok accepts, or nil.
func oldestWhere(l *list.List, ok func(*registration) bool) *registration {
	if l == nil {
		return nil
	}
	for el := l.Front(); el != nil; el = el.Next() {
		if e := el.Value.(*registration); ok(e) {
			return e
		}
	}
	return nil
}

// aggregateKey is the widest of a registration's source keys: its IPv4
// address or its IPv6 /48.
func aggregateKey(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	return keys[len(keys)-1]
}

// overShareLocked is, if one source holds more than its fair share, the
// list of its narrowest key that holds the most; else nil. A source is an
// aggregate key (an IPv4 address or an IPv6 /48); its fair share is cap
// over the sources in m and extra's, at least floor. extra, the keys of
// one not yet in m, counts as one more. Narrowing to the busiest /64 of a
// /48 spares the site's other /64s.
func overShareLocked(m map[string]*list.List, extra []string, cap int, floor float64) *list.List {
	counts := map[string]int{}
	for k, l := range m {
		if !strings.Contains(k, "/") || strings.HasSuffix(k, "/48") {
			counts[k] += l.Len()
		}
	}
	if len(extra) > 0 {
		counts[aggregateKey(extra)]++
	}
	top, n := "", 0
	for k, c := range counts {
		if c > n {
			top, n = k, c
		}
	}
	share := max(float64(cap)/float64(max(len(counts), 1)), floor)
	if top == "" || float64(n) <= share {
		return nil
	}
	l := m[top]
	if l == nil {
		return nil // only extra: the newcomer's own source
	}
	// The narrowest key with the most entries inside it.
	narrow := map[string]int{}
	for el := l.Front(); el != nil; el = el.Next() {
		if keys := el.Value.(*registration).keys; len(keys) > 0 {
			narrow[keys[0]]++
		}
	}
	best, bn := "", 0
	for k, c := range narrow {
		if c > bn {
			best, bn = k, c
		}
	}
	// Unless every narrow key holds one: then the source's oldest.
	if nl := m[best]; nl != nil && bn > 1 && best != top {
		return nl
	}
	return l
}

// certifiedVictimLocked is the certified registration to close for r at
// the cap of all, or nil (certify). The caller holds mu.
func (f *Front) certifiedVictimLocked(r *registration, all int) *registration {
	most := overShareLocked(f.ctSources, r.keys, all, 1)
	if most == nil {
		// No key above its share: one that holds more than r's would
		// after r came in still gives way, so a source within its share
		// loses a place only to one holding fewer.
		rLoad := 0.0
		for _, k := range r.keys {
			n := 1
			if l := f.ctSources[k]; l != nil {
				n += l.Len()
			}
			rLoad = max(rLoad, float64(n)/keyWeight(k))
		}
		if l, load := mostLoaded(f.ctSources); l != nil && load > rLoad {
			most = l
		}
	}
	if most != nil {
		if v := longestStalled(most, 0); v != nil {
			return v
		}
		if v := oldestWhere(most, func(e *registration) bool { return !e.ctReserve && e != r }); v != nil {
			return v
		}
		if v := oldestWhere(most, func(e *registration) bool { return e != r }); v != nil {
			return v
		}
	}
	return longestStalled(f.certified, checkedGrace)
}

// dropCertifiedLocked takes old out of the certified registrations as
// shed. The caller holds mu.
func (f *Front) dropCertifiedLocked(old *registration) {
	f.certified.Remove(old.certEl)
	removeSources(f.ctSources, old.keys, old.ctEls)
	old.certEl, old.ctEls, old.shed = nil, nil, true
}

// dropPendingLocked takes old out of the waiting registrations as shed.
// The caller holds mu.
func (f *Front) dropPendingLocked(old *registration) {
	f.pending.Remove(old.pending)
	removeSources(f.pdSources, old.keys, old.pdEls)
	old.pending, old.pdEls, old.shed = nil, nil, true
}

// settle takes r out of the waiting and the certified registrations.
func (f *Front) settle(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.pending != nil {
		f.pending.Remove(r.pending)
		removeSources(f.pdSources, r.keys, r.pdEls)
		r.pending, r.pdEls = nil, nil
	}
	if r.certEl != nil {
		f.certified.Remove(r.certEl)
		removeSources(f.ctSources, r.keys, r.ctEls)
		r.certEl, r.ctEls = nil, nil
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
		// From its certificate until its handshake ends the registration
		// is among the certified ones (certify): counted and bounded, as
		// the certificate is no proof (certificate bytes are public),
		// CertificateVerify is, but never closed for one without a
		// certificate.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			r.arrived = true
			if !f.certify(r) {
				f.Stats.HandshakeBusy()
				return errBusy
			}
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
			need := restOfFlight(raw)
			f.mu.Lock()
			r.checkedAt, r.flightMin = time.Now(), need
			f.mu.Unlock()
			// CertificateVerify and Finished come in the same flight as
			// the certificate.
			_ = r.raw.SetDeadline(time.Now().Add(min(certTimeout, afterCheck)))
			return err
		},
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// The whole ClientHello is in: the rest of the client's flight
			// gets its own byte limit.
			r.limit.allow(MaxClientFlight)
			if f.PublicHost == "" || NormalName(hello.ServerName) != f.PublicHost {
				r.wrongName = true
				// Go sends internal_error for a refused hello; the
				// alert a client can understand goes first, in plain
				// text as the handshake has no keys yet.
				_, _ = r.raw.Write(unrecognizedName)
				return nil, errWrongName
			}
			if !slices.Contains(hello.SupportedProtos, f.RegisterALPN) {
				f.helloArrived(r)
				return public, nil
			}
			r.started = true
			_ = r.raw.SetDeadline(time.Now().Add(certTimeout))
			f.leave(r)
			if !f.await(r) {
				return nil, errShed
			}
			return register, nil
		},
	}
}

// unrecognizedName is a TLS alert record: fatal (2), unrecognized_name (112).
// afterCheck is how long a registration has, after its certificate was
// checked, for the rest of its flight (CertificateVerify, Finished).
const afterCheck = time.Second

var unrecognizedName = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70}

var (
	errWrongName = errors.New("the server name is not the public host")
	errShed      = errors.New("too many registrations of this source wait for their certificate")
)

// NormalName is a DNS name lower-cased with one trailing dot dropped.
func NormalName(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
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
	// Only an application holds a claim: any other principal ends here,
	// before CertificateVerify.
	if _, err := register.Principal(leaf); err != nil {
		return err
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
	r := &registration{raw: raw, limit: limit, keys: f.sourceKeys(addr)}
	f.enter(r)
	tc := tls.Server(limit, f.TLSConfig(r))
	err := tc.HandshakeContext(context.Background())
	f.leave(r)
	f.settle(r)
	if err != nil {
		_ = raw.Close()
		f.mu.Lock()
		shed := r.shed
		f.mu.Unlock()
		switch {
		case limit.tooLarge():
			f.Stats.HandshakeTooLarge()
			f.warn("too-large", "a TLS client sent more than a handshake needs; closed", "event", "refused",
				"reason", "handshake-too-large", "remote", addr)
			return
		case r.wrongName:
			f.Stats.HandshakeWrongName()
			f.log().Debug("refused a TLS handshake for another server name", "remote", addr)
			return
		case !r.started:
			// Scanners and broken clients: not worth more than a debug line.
			f.log().Debug("a TLS handshake failed", "remote", addr, "error", err)
			return
		case shed && r.arrived:
			f.log().Debug("a registration was closed to make room after its certificate", "remote", addr, "error", err)
			return
		case !r.arrived:
			// Stalled before its certificate, or shed for a newer one:
			// counted in the summary, no failure of a certificate.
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
	frame framing
}

// framing follows the record framing of what the client sent, to tell
// how much of the rest of its flight came after its first encrypted record
// (the one with its certificate): off bytes so far, the next record's
// header at next, hdr the header read so far, firstEnd the end of the first
// record of type 23 (0 until known), rest the bytes of the complete records
// after it.
type framing struct {
	off, next, firstEnd, rest int64
	hdr                       [5]byte
	hn                        int
}

// track follows the record framing over b, the next bytes the client sent.
func (f *framing) track(b []byte) {
	for len(b) > 0 {
		if f.off < f.next {
			skip := min(f.next-f.off, int64(len(b)))
			f.off += skip
			b = b[skip:]
			if f.off == f.next {
				f.recordDone()
			}
			continue
		}
		take := copy(f.hdr[f.hn:], b)
		f.hn += take
		f.off += int64(take)
		b = b[take:]
		if f.hn == len(f.hdr) {
			f.next = f.off + (int64(f.hdr[3])<<8 | int64(f.hdr[4]))
			if f.hdr[0] == 23 && f.firstEnd == 0 {
				f.firstEnd = f.next
			}
			f.hn = 0
			if f.off == f.next {
				f.recordDone()
			}
		}
	}
}

// recordDone counts the record that ends at off.
func (f *framing) recordDone() {
	if f.firstEnd > 0 && f.next > f.firstEnd {
		f.rest += 5 + (int64(f.hdr[3])<<8 | int64(f.hdr[4]))
	}
}

// track follows the record framing over b. The caller holds mu.
func (c *handshakeConn) track(b []byte) { c.frame.track(b) }

// restArrived is the bytes of complete records after the client's first
// encrypted record: read already, or waiting in the socket.
func (c *handshakeConn) restArrived() int {
	var buf [4096]byte
	for range 3 {
		c.mu.Lock()
		f := c.frame
		c.mu.Unlock()
		if f.firstEnd == 0 {
			return 0
		}
		off := f.off
		f.track(buf[:peek(c.Conn, buf[:])])
		// A read between the copy and the peek would hide its bytes
		// from both: look again.
		c.mu.Lock()
		moved := c.frame.off != off
		c.mu.Unlock()
		if !moved {
			return int(f.rest)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return int(c.frame.rest)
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
	c.track(p[:n])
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
