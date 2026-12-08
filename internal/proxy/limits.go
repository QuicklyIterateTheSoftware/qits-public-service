package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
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
	// MaxStreamsPerSource those from one client address (default 16). Each
	// forwarded request can hold a yamux receive window (256 KiB).
	//
	// Past a cap a request waits for a place up to QueueWait (default 2 s),
	// with at most MaxStreams requests waiting, then answers 503. While it
	// waits it may end one older, slow request (see take). Every request
	// also ends by MaxDuration and by MinRate.
	MaxStreams           int
	MaxStreamsPerSession int
	MaxStreamsPerSource  int
	QueueWait            time.Duration
	// MaxDuration ends every forwarded request, a WebSocket or server-sent
	// events included, this long after it started (default 5 min).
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
	// SharedSources says every client shows one shared address, as behind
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
	// StreamLinger is how long a request keeps its place after it ended,
	// waiting for the service to close its side of the stream (default
	// 5 s, register's StreamCloseTimeout).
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

// source is the per-source key of a request's address, or "" when
// sources are shared.
func (h *Handler) source(remote string) string {
	if h.SharedSources {
		return ""
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	return server.SourceKey(host)
}

// slots counts the forwarded requests.
type slots struct {
	mu           sync.Mutex
	running      int
	waiting      int
	perSess      map[*routing.Session]int
	perPrincipal map[string]int
	perSource    map[string]int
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
	source   string
	start    time.Time
	prog     progress
	cancel   context.CancelCauseFunc
	evicting bool // guarded by slots.mu
	done     bool // the request ended; the place waits for its stream (guarded by slots.mu)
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
// When no place is free, the waiting request may end ONE running request,
// and only one that is stalled on its own client (see stalled): a request
// that moves its bytes, an idle server-sent events stream or a WebSocket is
// never ended. The stalled request must hold a place that the waiter can
// then take, so it must be in every scope that blocks the waiter: the same
// session when the session is full, the same application when that is full;
// when only the total is full, it is in the waiter's own application, or in
// an application above its share while the waiter's is below its share
// (the share is all places over the applications holding any). A waiter
// blocked by its own client address's cap ends nothing. Evictions are rate
// limited in all and per waiter address.
func (h *Handler) take(ctx context.Context, sess *routing.Session, source string, cancel context.CancelCauseFunc) (*place, bool) {
	maxAll := orDefaultInt(h.MaxStreams, 64)
	maxSess := orDefaultInt(h.MaxStreamsPerSession, 16)
	maxSource := orDefaultInt(h.MaxStreamsPerSource, 16)
	maxPrincipal := orDefaultInt(h.MaxStreamsPerPrincipal, max(1, maxAll/2))
	window := h.evictWindow()
	floor := 8 * orDefaultInt64(h.MinRate, 1024)
	s := &h.slots
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	waited, evicted := false, false
	// pick takes a victim for this waiter if one may be ended now. The
	// caller holds mu.
	pick := func(sourceFull bool) *place {
		if evicted || sourceFull || !s.mayEvict(source, time.Now()) {
			return nil
		}
		victim := s.victim(sess, maxAll, maxPrincipal, maxSess, window, floor)
		if victim != nil {
			victim.evicting, evicted = true, true
			now := time.Now()
			s.lastEvicted = now
			if source != "" {
				s.evictedFor[source] = now
			}
		}
		return victim
	}
	for {
		s.mu.Lock()
		if s.perSess == nil {
			s.perSess, s.perSource = map[*routing.Session]int{}, map[string]int{}
			s.perPrincipal, s.places = map[string]int{}, map[*place]bool{}
			s.evictedFor = map[string]time.Time{}
		}
		sourceFull := source != "" && s.perSource[source] >= maxSource
		if s.running < maxAll && s.perSess[sess] < maxSess && s.perPrincipal[sess.Principal] < maxPrincipal && !sourceFull {
			pl := &place{sess: sess, source: source, start: time.Now(), cancel: cancel}
			pl.prog.last = pl.start
			s.places[pl] = true
			s.running++
			s.perSess[sess]++
			s.perPrincipal[sess.Principal]++
			if source != "" {
				s.perSource[source]++
			}
			if waited {
				s.waiting--
			}
			s.mu.Unlock()
			return pl, true
		}
		var victim *place
		if !waited {
			// A full queue answers 503 at once, unless this waiter can end
			// a stalled request: then it waits for that place.
			if s.waiting >= maxAll {
				if victim = pick(sourceFull); victim == nil {
					s.mu.Unlock()
					h.refused(sess, maxAll, maxSess, maxSource)
					return nil, false
				}
			}
			s.waiting++
			waited = true
			timer = time.NewTimer(orDefault(h.QueueWait, 2*time.Second))
		}
		if victim == nil {
			victim = pick(sourceFull)
		}
		if s.freed == nil {
			s.freed = make(chan struct{})
		}
		freed := s.freed
		s.mu.Unlock()
		if victim != nil {
			h.evict(victim, sess)
		}
		select {
		case <-freed:
		case <-timer.C:
			s.mu.Lock()
			s.waiting--
			s.mu.Unlock()
			h.refused(sess, maxAll, maxSess, maxSource)
			return nil, false
		case <-ctx.Done():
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

// victim picks the stalled request whose place the waiter of sess can take
// (see take), or nil. The caller holds mu.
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
		// an application, and of a client address, above its share; then
		// the oldest.
		over := 0
		if s.perPrincipal[p.sess.Principal] > max(1, maxAll/max(1, len(s.perPrincipal))) {
			over++
		}
		if p.source != "" && s.perSource[p.source] > max(1, maxAll/max(1, len(s.perSource))) {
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

// evict ends victim and logs it, at most once per 10 s.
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
	wait      float64 // seconds, decayed
	bytes     float64 // decayed
	blocked   [2]time.Time
	streaming atomic.Bool // an event stream or an upgraded connection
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
		p.wait *= f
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
		p.wait += now.Sub(p.blocked[dir]).Seconds()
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
// than minRate bytes per second over the window, is no event stream or
// upgraded connection, and does not now wait for the service (a long poll).
// A request that moves its bytes, and an idle event stream, may not.
func (p *progress) stalled(now time.Time, age, window time.Duration, floor, minRate int64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decay(now, window)
	wait := p.wait
	for _, b := range p.blocked {
		if !b.IsZero() {
			wait += now.Sub(b).Seconds()
		}
	}
	rate := p.bytes / window.Seconds()
	switch {
	case wait >= window.Seconds()/2 && rate < float64(floor):
		return onClient
	case age >= 3*window && rate < float64(minRate) && !p.streaming.Load() && !p.forService():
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

// release frees the place of an ended request once its stream is fully
// closed: the service closed its side, or StreamLinger passed (when yamux
// drops the stream too). Until then the stream holds memory in yamux, so
// it holds the place. What the service still sends is read and dropped.
func (h *Handler) release(p *place, stream net.Conn) {
	defer h.give(p)
	h.slots.mu.Lock()
	p.done = true
	h.slots.mu.Unlock()
	_ = stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(orDefault(h.StreamLinger, 5*time.Second)))
	_, _ = io.Copy(io.Discard, stream)
}

func (h *Handler) give(p *place) {
	s := &h.slots
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.places, p)
	s.running--
	if s.perSess[p.sess]--; s.perSess[p.sess] <= 0 {
		delete(s.perSess, p.sess)
	}
	if s.perPrincipal[p.sess.Principal]--; s.perPrincipal[p.sess.Principal] <= 0 {
		delete(s.perPrincipal, p.sess.Principal)
	}
	if p.source != "" {
		if s.perSource[p.source]--; s.perSource[p.source] <= 0 {
			delete(s.perSource, p.source)
		}
	}
	if s.freed != nil {
		close(s.freed)
		s.freed = nil
	}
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
type meteredBody struct {
	ctx context.Context // when it ends, no read waits again
	io.ReadCloser
	rc     *http.ResponseController
	m      *meter
	prog   *progress
	window time.Duration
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
	_ = b.rc.SetReadDeadline(d)
	b.prog.begin(reading, now)
	n, err := b.ReadCloser.Read(p)
	b.prog.end(reading, time.Now(), n, b.window)
	if err != nil {
		b.prog.bodyDone.Store(true)
	}
	_ = b.rc.SetReadDeadline(time.Time{})
	b.m.moved(n, time.Since(now))
	return n, err
}

// meteredWriter holds a response's writes and flushes to the meter. A
// hijacked (WebSocket) connection carries no deadline afterwards; the
// request's context ends it at MaxDuration.
type meteredWriter struct {
	http.ResponseWriter
	rc     *http.ResponseController
	m      *meter
	prog   *progress
	window time.Duration
}

func (w *meteredWriter) Write(p []byte) (int, error) {
	now := time.Now()
	d, err := w.m.deadline(now)
	if err != nil {
		return 0, err
	}
	_ = w.rc.SetWriteDeadline(d)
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
	now := time.Now()
	d, err := w.m.deadline(now)
	if err != nil {
		return err
	}
	_ = w.rc.SetWriteDeadline(d)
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
