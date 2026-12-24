package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/routing"
	"qits.wohlben.eu/qits-public-service/internal/server"
)

// Limits bound the forwarded requests. Zero means the default, never no
// limit.
type Limits struct {
	// MaxStreams caps the requests forwarded at once (default 64),
	// MaxStreamsPerSession those on one claiming session (default 16) and
	// MaxStreamsPerSource those from one client address (default 8; an
	// IPv6 address counts by its /64, and its /56 and /48 may hold twice
	// and four times as many). Each forwarded request can hold a yamux
	// receive window (256 KiB).
	//
	// 8 of 64: a browser rarely has more than 6 requests in flight to one
	// host, so 8 serves one user, and 8 addresses are needed to fill every
	// place. Inside each scope an address (an IPv4 address, an IPv6 /48)
	// holds at most a quarter of a session's places and a quarter of an
	// application's, at least 2 (scopeShare): 4 of a session's 16, 8 of an
	// application's 32 with the defaults.
	//
	// Past a cap a request waits for a place up to QueueWait (default 2 s),
	// with at most MaxStreams requests waiting, then answers 503. While it
	// waits it may end one older, slow request (see take). Every request
	// also ends by MaxDuration and by MinRate.
	MaxStreams           int
	MaxStreamsPerSession int
	MaxStreamsPerSource  int
	QueueWait            time.Duration
	// MaxDuration ends every forwarded request, server-sent events
	// included, this long after it started (default 5 min).
	MaxDuration time.Duration
	// BodyTimeout is the longest one read of a request body or one write of
	// a response may wait (default 30 s).
	BodyTimeout time.Duration
	// MinRate is the slowest a client may send a request body or read a
	// response, in bytes per second, counted over the time a transfer waits
	// for the client (default 1024). A client may fall behind it by at most
	// BodyTimeout. Time between transfers (server-sent events waiting for
	// the next event) does not count.
	MinRate int64
	// SharedSources is for tests only (no setting reaches it): every
	// client shows one shared address, as behind
	// swarm's ingress mode; then the per-source cap does not act. False, the
	// default, keeps it.
	SharedSources bool
	// ResponseHeaderTimeout is how long a service may take to start its
	// answer after the request was sent (default 60 s); then 504.
	ResponseHeaderTimeout time.Duration
	// MaxStreamsPerPrincipal caps the requests of one application (default
	// half of MaxStreams); it is below MaxStreams.
	MaxStreamsPerPrincipal int
	// EvictAfter is both the age from which a stalled request may be ended
	// for a waiting one and the window its stall is measured over (default
	// 10 s). See stalled.
	EvictAfter time.Duration
	// StreamLinger is added to the backstop that gives a place back after
	// the longest a request can run (default 5 s, register's
	// StreamCloseTimeout).
	StreamLinger time.Duration
}

func (l *Limits) evictWindow() time.Duration { return orDefault(l.EvictAfter, 10*time.Second) }

func (l *Limits) maxDuration() time.Duration { return orDefault(l.MaxDuration, 5*time.Minute) }

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func orDefaultInt64(n, def int64) int64 {
	if n > 0 {
		return n
	}
	return def
}

func orDefaultInt(n, def int) int {
	if n > 0 {
		return n
	}
	return def
}

// sources are the keys a request's address counts under, narrowest
// first: an IPv4 address; an IPv6 address's /64, /56 and /48. The last is
// its unit for the caps inside a scope. None when sources are shared.
func (h *Handler) sources(remote string) []string {
	if h.SharedSources {
		return nil
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Unmap().Is4() {
		return []string{server.SourceKey(host)}
	}
	keys := make([]string, 0, 3)
	for _, bits := range []int{64, 56, 48} {
		p, _ := ip.Prefix(bits)
		keys = append(keys, p.String())
	}
	return keys
}

// unit is the key of sources for the caps inside a scope, or "".
func unit(sources []string) string {
	if len(sources) == 0 {
		return ""
	}
	return sources[len(sources)-1]
}

// slots counts the forwarded requests.
type slots struct {
	mu           sync.Mutex
	running      int
	waiting      int
	perSess      map[*routing.Session]int
	perPrincipal map[string]int
	perSource    map[string]int // every key of every place's sources
	perScope     map[string]int // per session and unit, per application and unit (scopeKeys)
	places       map[*place]bool
	freed        chan struct{} // closed and replaced when a place frees
	lastWarn     time.Time
	lastEvict    time.Time            // the last evicted line
	lastEvicted  time.Time            // the last eviction
	evictedFor   map[string]time.Time // the last eviction per waiter address
}

// place is one forwarded request's hold on a forwarding place.
type place struct {
	sess     *routing.Session
	sources  []string
	start    time.Time
	prog     progress
	cancel   context.CancelCauseFunc
	evicting bool // guarded by slots.mu
	done     bool // the request ended; the place waits for its stream (guarded by slots.mu)
	given    bool // the counts no longer hold it (guarded by slots.mu)
}

// errEvicted ends a stalled request to make room for another (see take).
var errEvicted = errors.New("ended to make room: the request stalled on its client")

// The eviction's rate limits: at most one request ended per evictEvery in
// all, and per evictEveryPerSource for the waiters of one client address.
const (
	evictEvery          = 100 * time.Millisecond
	evictEveryPerSource = time.Second
)

// take reserves a forwarding place on sess for source, waiting up to
// QueueWait, or reports false. cancel ends the request if it is evicted.
//
// When no place is free, the waiting request may end ONE running request
// that is stalled on its own client (see stalled) and takes its place at
// once; nothing healthy is ever ended for a waiter. A request that moves
// its bytes, a long poll, and an idle server-sent events stream
// are not stalled, nor is a POST or PATCH whose body the service
// has in full while it waits for the service's answer. The ended request must hold a place that the waiter
// can then take, so it must be in every scope that blocks the waiter: the
// same session when the session is full, the same application when that
// is full; when only the total is full, it is in the waiter's own
// application, or in an application above its share while the waiter's is
// below its share (the share is all places over the applications holding
// any).
//
// Every cap is checked when a request takes its place, and only then: in
// all, per session, per application, per address (an IPv4 address; an
// IPv6 /64, /56 and /48 at once), and per address inside a session and
// inside an application (scopeShare).
//
// A waiter blocked by its own address's cap ends nothing. Evictions are
// rate limited in all and per waiter address.
func (h *Handler) take(ctx context.Context, sess *routing.Session, sources []string, cancel context.CancelCauseFunc) (*place, bool) {
	maxAll := orDefaultInt(h.MaxStreams, 64)
	maxSess := orDefaultInt(h.MaxStreamsPerSession, 16)
	maxSource := orDefaultInt(h.MaxStreamsPerSource, 8)
	source := unit(sources)
	maxPrincipal := orDefaultInt(h.MaxStreamsPerPrincipal, max(1, maxAll/2))
	scopeSess, scopePrincipal := scopeShare(maxSess), scopeShare(maxPrincipal)
	keySess, keyPrincipal := scopeKeys(sess, source)
	window := h.evictWindow()
	floor := 8 * orDefaultInt64(h.MinRate, 1024)
	s := &h.slots
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	waited := false
	// fits tells whether a place is free for this waiter. The caller
	// holds mu.
	fits := func() bool {
		for i, k := range sources {
			if s.perSource[k] >= maxSource<<i {
				return false
			}
		}
		if source != "" && (s.perScope[keySess] >= scopeSess || s.perScope[keyPrincipal] >= scopePrincipal) {
			return false
		}
		return s.running < maxAll && s.perSess[sess] < maxSess && s.perPrincipal[sess.Principal] < maxPrincipal
	}
	// ownFull tells whether the waiter's own address is at a cap: then it
	// ends nothing. The caller holds mu.
	ownFull := func() bool {
		return !s.sourcesFree(sources, maxSource) ||
			source != "" && (s.perScope[keySess] >= scopeSess || s.perScope[keyPrincipal] >= scopePrincipal)
	}
	// taken books a place for this waiter. The caller holds mu.
	taken := func() *place {
		pl := &place{sess: sess, sources: sources, start: time.Now(), cancel: cancel}
		pl.prog.last = pl.start
		s.places[pl] = true
		s.running++
		s.perSess[sess]++
		s.perPrincipal[sess.Principal]++
		for _, k := range sources {
			s.perSource[k]++
		}
		if source != "" {
			s.perScope[keySess]++
			s.perScope[keyPrincipal]++
		}
		if waited {
			s.waiting--
		}
		return pl
	}
	// steal ends a victim, if one may be ended now, and takes its place.
	// The caller holds mu.
	steal := func() (*place, *place) {
		if ownFull() || !s.mayEvict(source, time.Now()) {
			return nil, nil
		}
		victim := s.victim(sess, maxAll, maxPrincipal, maxSess, window, floor)
		if victim == nil {
			return nil, nil
		}
		victim.evicting = true
		now := time.Now()
		s.lastEvicted = now
		if source != "" {
			s.evictedFor[source] = now
		}
		s.giveLocked(victim)
		if !fits() { // cannot be: the victim was in every full scope
			s.broadcast()
			return nil, victim
		}
		return taken(), victim
	}
	for {
		s.mu.Lock()
		if s.perSess == nil {
			s.perSess, s.perSource = map[*routing.Session]int{}, map[string]int{}
			s.perPrincipal, s.places = map[string]int{}, map[*place]bool{}
			s.evictedFor, s.perScope = map[string]time.Time{}, map[string]int{}
		}
		if fits() {
			pl := taken()
			s.mu.Unlock()
			return pl, true
		}
		pl, victim := steal()
		if pl != nil {
			s.mu.Unlock()
			h.evict(victim, sess)
			return pl, true
		}
		if !waited {
			// A full queue answers 503 at once.
			if s.waiting >= maxAll {
				s.mu.Unlock()
				if victim != nil {
					h.evict(victim, sess)
				}
				h.refused(sess, maxAll, maxSess, maxSource)
				return nil, false
			}
			s.waiting++
			waited = true
			timer = time.NewTimer(orDefault(h.QueueWait, 2*time.Second))
		}
		if s.freed == nil {
			s.freed = make(chan struct{})
		}
		freed := s.freed
		s.mu.Unlock()
		if victim != nil {
			h.evict(victim, sess)
		}
		// Woken by a freed place, or by the eviction rate limit passing.
		retry := time.NewTimer(evictEvery)
		select {
		case <-retry.C:
			continue
		case <-freed:
			retry.Stop()
		case <-timer.C:
			retry.Stop()
			s.mu.Lock()
			s.waiting--
			s.mu.Unlock()
			h.refused(sess, maxAll, maxSess, maxSource)
			return nil, false
		case <-ctx.Done():
			retry.Stop()
			s.mu.Lock()
			s.waiting--
			s.mu.Unlock()
			return nil, false
		}
	}
}

// mayEvict tells whether the rate limits allow an eviction now for a
// waiter from source. The caller holds mu.
func (s *slots) mayEvict(source string, now time.Time) bool {
	if now.Sub(s.lastEvicted) < evictEvery {
		return false
	}
	if source != "" && now.Sub(s.evictedFor[source]) < evictEveryPerSource {
		return false
	}
	if len(s.evictedFor) > 4096 {
		for k, t := range s.evictedFor {
			if now.Sub(t) >= evictEveryPerSource {
				delete(s.evictedFor, k)
			}
		}
	}
	return true
}

// sourcesFree tells whether none of sources is at its cap. The caller
// holds mu.
func (s *slots) sourcesFree(sources []string, maxSource int) bool {
	for i, k := range sources {
		if s.perSource[k] >= maxSource<<i {
			return false
		}
	}
	return true
}

// scopeShare is the most places one address holds inside a scope of max
// places: a quarter, at least 2.
func scopeShare(max int) int { return maxInt(2, max/4) }

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// scopeKeys are the perScope keys of unit in sess and in its application.
func scopeKeys(sess *routing.Session, unit string) (string, string) {
	return fmt.Sprintf("s\x00%p\x00%s", sess, unit), "p\x00" + sess.Principal + "\x00" + unit
}

// stalledVictim picks the stalled request whose place the waiter of sess
// can take (see take), or nil. The caller holds mu.
func (s *slots) victim(sess *routing.Session, maxAll, maxPrincipal, maxSess int, window time.Duration, floor int64) *place {
	principal := sess.Principal
	sessFull := s.perSess[sess] >= maxSess
	principalFull := s.perPrincipal[principal] >= maxPrincipal
	allFull := s.running >= maxAll
	share := 0
	if allFull {
		holders := len(s.perPrincipal)
		if s.perPrincipal[principal] == 0 {
			holders++
		}
		share = max(1, maxAll/holders)
	}
	now := time.Now()
	var pick *place
	pickKind, pickOver := notStalled, 0
	for p := range s.places {
		switch {
		case p.evicting, p.done, now.Sub(p.start) < window:
			continue
		case sessFull && p.sess != sess:
			continue
		case principalFull && p.sess.Principal != principal:
			continue
		case allFull && p.sess.Principal != principal &&
			(s.perPrincipal[principal] >= share || s.perPrincipal[p.sess.Principal] <= share):
			continue
		}
		kind := p.prog.stalled(now, now.Sub(p.start), window, floor, floor/8)
		if kind == notStalled {
			continue
		}
		// Preferred: stalled on its client over the fallback; then one of
		// an application above its share; then the oldest.
		over := 0
		if s.perPrincipal[p.sess.Principal] > max(1, maxAll/max(1, len(s.perPrincipal))) {
			over++
		}
		switch {
		case pick == nil, kind < pickKind,
			kind == pickKind && over > pickOver,
			kind == pickKind && over == pickOver && p.start.Before(pick.start):
			pick, pickKind, pickOver = p, kind, over
		}
	}
	return pick
}

// evict ends victim, whose place the waiter already took, and logs it, at
// most once per 10 s.
func (h *Handler) evict(victim *place, waiting *routing.Session) {
	victim.cancel(errEvicted)
	h.Stats.RequestEvicted()
	s := &h.slots
	s.mu.Lock()
	warn := time.Since(s.lastEvict) >= 10*time.Second
	if warn {
		s.lastEvict = time.Now()
	}
	running := s.running
	s.mu.Unlock()
	if warn {
		h.log().Warn("ended a request stalled on its client to make room", "event", "evicted", "reason", "stalled",
			"principal", victim.sess.Principal, "session", victim.sess.ID, "age", time.Since(victim.start).Round(time.Millisecond).String(),
			"for", waiting.Principal, "running", running)
	}
}

// The two directions of a request's transfers with its client.
const (
	reading = 0 // the request body
	writing = 1 // the answer
)

// progress follows how a request's transfers with its client go, over a
// sliding window (exponential decay with the window as time constant): the
// time spent waiting for the client inside a read of the request body or a
// write of the answer, each direction on its own, and the bytes moved. Time
// between transfers (a service that has nothing to send yet, an idle event
// stream) is no waiting.
type progress struct {
	mu        sync.Mutex
	last      time.Time
	wait      [2]float64 // seconds per direction, decayed
	bytes     float64    // decayed
	blocked   [2]time.Time
	streaming atomic.Bool // an event stream
	// acted: a POST or PATCH, which the service may have acted on once it
	// has the whole body.
	acted atomic.Bool
	// What the request waits for the service: its answer's headers once
	// the request body is sent (bodyDone, headers), or a read of the
	// answer's body (onService, guarded by mu).
	bodyDone  atomic.Bool
	headers   atomic.Bool
	onService bool
}

// forService tells whether the request now waits for the service rather
// than for its client. The caller holds mu.
func (p *progress) forService() bool {
	return p.onService || (p.bodyDone.Load() && !p.headers.Load())
}

// serviceBody marks the reads of the answer's body from the service: while
// one waits, the request waits for the service.
type serviceBody struct {
	io.ReadCloser
	prog *progress
}

func (b *serviceBody) Read(p []byte) (int, error) {
	b.prog.mu.Lock()
	b.prog.onService = true
	b.prog.mu.Unlock()
	n, err := b.ReadCloser.Read(p)
	b.prog.mu.Lock()
	b.prog.onService = false
	b.prog.mu.Unlock()
	return n, err
}

func (p *progress) decay(now time.Time, window time.Duration) {
	if dt := now.Sub(p.last); dt > 0 {
		f := math.Exp(-dt.Seconds() / window.Seconds())
		p.wait[reading] *= f
		p.wait[writing] *= f
		p.bytes *= f
		p.last = now
	}
}

// begin marks a transfer in direction dir that waits for the client.
func (p *progress) begin(dir int, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blocked[dir] = now
}

// end books the transfer in direction dir: its wait and its bytes. The
// other direction's mark stays.
func (p *progress) end(dir int, now time.Time, n int, window time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decay(now, window)
	if !p.blocked[dir].IsZero() {
		p.wait[dir] += now.Sub(p.blocked[dir]).Seconds()
		p.blocked[dir] = time.Time{}
	}
	p.bytes += float64(n)
}

// The kinds of an evictable request, the first preferred.
const (
	notStalled  = iota
	onClient    // spent half the window waiting for its client
	movesLittle // the fallback
)

// stalled tells whether the request may be ended for a waiter, and how.
// It may when it spent at least half the window waiting for its client and
// moved less than floor bytes per second meanwhile (onClient); or, the
// fallback (movesLittle), when it is older than three windows, moved less
// than minRate bytes per second over the window, is no event stream, and does not now wait for the service (a long poll).
// A request that moves its bytes, and an idle event stream, may not.
func (p *progress) stalled(now time.Time, age, window time.Duration, floor, minRate int64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decay(now, window)
	// A POST or PATCH whose body the service has in full may have been
	// acted on: while it waits for the service's answer, its upload's past
	// waits do not count. Once the answer's headers came, the usual rules
	// apply (a client that does not read the answer stalls), and a POST
	// still uploading is like any request.
	acted := p.acted.Load() && p.bodyDone.Load() && !p.headers.Load()
	wait := 0.0
	for dir, b := range p.blocked {
		if acted && dir == reading {
			continue
		}
		wait += p.wait[dir]
		if !b.IsZero() {
			wait += now.Sub(b).Seconds()
		}
	}
	rate := p.bytes / window.Seconds()
	switch {
	case wait >= window.Seconds()/2 && rate < float64(floor):
		return onClient
	case !acted && age >= 3*window && rate < float64(minRate) && !p.streaming.Load() && !p.forService():
		return movesLittle
	}
	return notStalled
}

func (h *Handler) refused(sess *routing.Session, maxAll, maxSess, maxSource int) {
	s := &h.slots
	s.mu.Lock()
	running, onSession := s.running, s.perSess[sess]
	warn := time.Since(s.lastWarn) >= 10*time.Second
	if warn {
		s.lastWarn = time.Now()
	}
	s.mu.Unlock()
	h.Stats.StreamRefused()
	if warn {
		h.log().Warn("too many forwarded requests; answered 503", "event", "refused", "reason", "too-many-requests",
			"running", running, "max", maxAll, "session", sess.ID, "onSession", onSession,
			"maxPerSession", maxSess, "maxPerSource", maxSource)
	}
}

// streamsFull logs, at most once per 10 s, a request refused because the
// session holds as many yamux streams as it may: streams its service left
// open count until they time out.
func (h *Handler) streamsFull(sess *routing.Session) {
	s := &h.slots
	s.mu.Lock()
	warn := time.Since(s.lastWarn) >= 10*time.Second
	if warn {
		s.lastWarn = time.Now()
	}
	s.mu.Unlock()
	h.Stats.StreamRefused()
	if warn {
		h.log().Warn("too many open streams; answered 503", "event", "refused", "reason", "too-many-open-streams",
			"session", sess.ID, "serial", sess.Serial)
	}
}

// release ends the stream of an ended request and gives its place back.
// It never reads the stream: the http.Transport may still be inside a read
// of it, and two reads of one yamux stream at once deadlock inside yamux
// (v0.1.2: Read takes stateLock then recvLock, its window update recvLock
// then stateLock). It only moves the stream's deadlines into the past,
// which wakes such a read and never extends one, and closes the stream.
// What the service still sends is no reader's: yamux holds it within the
// stream's receive window (256 KiB, never updated now) until the service's
// FIN or StreamCloseTimeout drops the stream. Such a stream still counts
// against register's stream caps (twice the request caps), which bound
// the memory; the budget counts them as "left open".
func (h *Handler) release(p *place, stream net.Conn) {
	_ = stream.SetDeadline(time.Unix(1, 0))
	_ = stream.Close()
	h.give(p)
}

// backstop gives p back after the longest a request can run, whatever
// happens to it: a request that never returns loses no place for good.
// give is idempotent.
func (h *Handler) backstop(p *place) *time.Timer {
	most := h.maxDuration() + orDefault(h.BodyTimeout, 30*time.Second) + orDefault(h.StreamLinger, 5*time.Second)
	return time.AfterFunc(most, func() { h.give(p) })
}

func (h *Handler) give(p *place) {
	s := &h.slots
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.giveLocked(p) {
		s.broadcast()
	}
}

// broadcast wakes every waiter. The caller holds mu.
func (s *slots) broadcast() {
	if s.freed != nil {
		close(s.freed)
		s.freed = nil
	}
}

// giveLocked takes p out of the counts, once, and tells whether it did.
// The caller holds mu.
func (s *slots) giveLocked(p *place) bool {
	if p.given {
		return false
	}
	p.given = true
	delete(s.places, p)
	s.running--
	if s.perSess[p.sess]--; s.perSess[p.sess] <= 0 {
		delete(s.perSess, p.sess)
	}
	if s.perPrincipal[p.sess.Principal]--; s.perPrincipal[p.sess.Principal] <= 0 {
		delete(s.perPrincipal, p.sess.Principal)
	}
	for _, k := range p.sources {
		if s.perSource[k]--; s.perSource[k] <= 0 {
			delete(s.perSource, k)
		}
	}
	if u := unit(p.sources); u != "" {
		ks, kp := scopeKeys(p.sess, u)
		for _, k := range []string{ks, kp} {
			if s.perScope[k]--; s.perScope[k] <= 0 {
				delete(s.perScope, k)
			}
		}
	}
	return true
}

// errTooSlow ends a transfer slower than MinRate or past MaxDuration.
var errTooSlow = errors.New("the client transfers too slowly")

// meter is one direction of one request: a budget of waiting time that
// starts at BodyTimeout, grows by one second per MinRate bytes moved (up
// to BodyTimeout) and shrinks by the time each read or write waits.
type meter struct {
	mu     sync.Mutex
	budget time.Duration
	most   time.Duration
	rate   int64
	end    time.Time
}

func (h *Handler) meter(end time.Time) *meter {
	most := orDefault(h.BodyTimeout, 30*time.Second)
	rate := h.MinRate
	if rate <= 0 {
		rate = 1024
	}
	return &meter{budget: most, most: most, rate: rate, end: end}
}

// deadline is when the next read or write must be done, or errTooSlow.
func (m *meter) deadline(now time.Time) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.budget <= 0 || !now.Before(m.end) {
		return time.Time{}, errTooSlow
	}
	d := now.Add(m.budget)
	if d.After(m.end) {
		d = m.end
	}
	return d, nil
}

// moved books a transfer of n bytes that waited took.
func (m *meter) moved(n int, took time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.budget += time.Duration(int64(n) * int64(time.Second) / m.rate)
	m.budget -= took
	if m.budget > m.most {
		m.budget = m.most
	}
}

// meteredBody holds a request body's reads to the meter.
//
// A service may answer before it has read the whole body. Then the handler
// returns while the transport's goroutine still reads here, and from then on
// nothing may touch the response: over HTTP/2 that is a nil pointer in a
// goroutine nobody recovers, which ends the process, and over HTTP/1.1 it
// changes the deadline of the connection's next request.
type meteredBody struct {
	ctx context.Context // when it ends, no read waits again
	io.ReadCloser
	rc     *http.ResponseController
	m      *meter
	prog   *progress
	window time.Duration

	mu       sync.Mutex
	returned bool // the handler has
}

// end is called when the handler returns. It waits for a deadline that is
// being set, never for a read.
func (b *meteredBody) end() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.returned = true
}

// setDeadline sets the read deadline, or reports false when the handler has
// returned.
func (b *meteredBody) setDeadline(d time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.returned {
		return false
	}
	_ = b.rc.SetReadDeadline(d)
	return true
}

func (b *meteredBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	d, err := b.m.deadline(now)
	if err != nil {
		return 0, err
	}
	if !b.setDeadline(d) {
		return 0, http.ErrBodyReadAfterClose
	}
	b.prog.begin(reading, now)
	n, err := b.ReadCloser.Read(p)
	b.prog.end(reading, time.Now(), n, b.window)
	if err != nil {
		b.prog.bodyDone.Store(true)
	}
	b.setDeadline(time.Time{})
	b.m.moved(n, time.Since(now))
	return n, err
}

// meteredWriter holds a response's writes and flushes to the meter. Only the
// handler's own goroutine uses it: the reverse proxy flushes after each write
// (FlushInterval -1), without a timer.
type meteredWriter struct {
	ctx context.Context // when it ends, no write waits again
	http.ResponseWriter
	rc     *http.ResponseController
	m      *meter
	prog   *progress
	window time.Duration
}

// armed sets the write deadline d unless the request has ended; the
// request's end sets a deadline in the past, and this order never covers
// it with d.
func (w *meteredWriter) armed(d time.Time) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	_ = w.rc.SetWriteDeadline(d)
	if err := w.ctx.Err(); err != nil {
		_ = w.rc.SetWriteDeadline(time.Unix(1, 0))
		return err
	}
	return nil
}

func (w *meteredWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	d, err := w.m.deadline(now)
	if err != nil {
		return 0, err
	}
	if err := w.armed(d); err != nil {
		return 0, err
	}
	w.prog.begin(writing, now)
	n, err := w.ResponseWriter.Write(p)
	w.prog.end(writing, time.Now(), n, w.window)
	_ = w.rc.SetWriteDeadline(time.Time{})
	w.m.moved(n, time.Since(now))
	return n, err
}

// FlushError is what http.ResponseController.Flush calls, so the flush,
// where an HTTP/1.1 write blocks, is metered too.
func (w *meteredWriter) FlushError() error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	d, err := w.m.deadline(now)
	if err != nil {
		return err
	}
	if err := w.armed(d); err != nil {
		return err
	}
	w.prog.begin(writing, now)
	err = w.rc.Flush()
	w.prog.end(writing, time.Now(), 0, w.window)
	_ = w.rc.SetWriteDeadline(time.Time{})
	w.m.moved(0, time.Since(now))
	return err
}

func (w *meteredWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// InUse is the number of forwarding places taken now.
func (h *Handler) InUse() int {
	h.slots.mu.Lock()
	defer h.slots.mu.Unlock()
	return h.slots.running
}
