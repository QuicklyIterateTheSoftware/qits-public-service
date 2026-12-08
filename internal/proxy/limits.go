package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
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
	// EvictAfter is the age from which a running request may be ended for
	// a new one (default 10 s).
	EvictAfter time.Duration
}

func (l *Limits) maxDuration() time.Duration { return orDefault(l.MaxDuration, 5*time.Minute) }

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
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
	lastEvict    time.Time
}

// place is one forwarded request's hold on a forwarding place.
type place struct {
	sess     *routing.Session
	source   string
	start    time.Time
	moved    atomic.Int64 // body bytes, both ways
	cancel   context.CancelCauseFunc
	evicting bool // guarded by slots.mu
}

// errEvicted ends a request to make room for another (see take).
var errEvicted = errors.New("ended to make room: the slowest request of an application past its share")

// take reserves a forwarding place on sess for source, waiting up to
// QueueWait, or reports false. cancel ends the request if it is evicted.
//
// When a place is not free, the waiting request ends at most one running
// request, older than EvictAfter, the one that moved the fewest bytes per
// second:
//   - of its own session, when the session is full;
//   - of its own application, when the application is full;
//   - of the application holding the most places, when all places are
//     taken, the requesting application holds less than its share (all
//     places over the applications holding any) and the other more.
//
// So slow clients cannot hold a service's places, and no application holds
// more than its share while another waits. A new request cuts only one
// older request, so a flood cannot cut fresh ones.
func (h *Handler) take(ctx context.Context, sess *routing.Session, source string, cancel context.CancelCauseFunc) (*place, bool) {
	maxAll := orDefaultInt(h.MaxStreams, 64)
	maxSess := orDefaultInt(h.MaxStreamsPerSession, 16)
	maxSource := orDefaultInt(h.MaxStreamsPerSource, 16)
	maxPrincipal := orDefaultInt(h.MaxStreamsPerPrincipal, max(1, maxAll/2))
	s := &h.slots
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	waited, evicted := false, false
	for {
		s.mu.Lock()
		if s.perSess == nil {
			s.perSess, s.perSource = map[*routing.Session]int{}, map[string]int{}
			s.perPrincipal, s.places = map[string]int{}, map[*place]bool{}
		}
		if s.running < maxAll && s.perSess[sess] < maxSess && s.perPrincipal[sess.Principal] < maxPrincipal &&
			(source == "" || s.perSource[source] < maxSource) {
			pl := &place{sess: sess, source: source, start: time.Now(), cancel: cancel}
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
		if !waited {
			if s.waiting >= maxAll {
				s.mu.Unlock()
				h.refused(sess, maxAll, maxSess, maxSource)
				return nil, false
			}
			s.waiting++
			waited = true
			timer = time.NewTimer(orDefault(h.QueueWait, 2*time.Second))
		}
		var victim *place
		if !evicted {
			if victim = s.victim(sess, maxAll, maxPrincipal, maxSess, orDefault(h.EvictAfter, 10*time.Second)); victim != nil {
				victim.evicting, evicted = true, true
			}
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

// victim picks the request to end for a request of sess (see take), or
// nil. The caller holds mu.
func (s *slots) victim(sess *routing.Session, maxAll, maxPrincipal, maxSess int, evictAfter time.Duration) *place {
	var in func(*place) bool
	switch principal := sess.Principal; {
	case s.perSess[sess] >= maxSess:
		in = func(p *place) bool { return p.sess == sess }
	case s.perPrincipal[principal] >= maxPrincipal:
		in = func(p *place) bool { return p.sess.Principal == principal }
	case s.running >= maxAll:
		holders := len(s.perPrincipal)
		if s.perPrincipal[principal] == 0 {
			holders++
		}
		share := max(1, maxAll/holders)
		if s.perPrincipal[principal] >= share {
			return nil
		}
		most, top := 0, ""
		for q, n := range s.perPrincipal {
			if n > most {
				most, top = n, q
			}
		}
		if most <= share {
			return nil
		}
		in = func(p *place) bool { return p.sess.Principal == top }
	default:
		return nil // a per-source cap: no request of another client is ended for it
	}
	now := time.Now()
	var pick *place
	var slowest float64
	for p := range s.places {
		age := now.Sub(p.start)
		if p.evicting || age < evictAfter || !in(p) {
			continue
		}
		if rate := float64(p.moved.Load()) / age.Seconds(); pick == nil || rate < slowest {
			pick, slowest = p, rate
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
		h.log().Warn("ended the slowest request to make room", "event", "evicted", "reason", "slowest-request",
			"principal", victim.sess.Principal, "session", victim.sess.ID, "age", time.Since(victim.start).Round(time.Millisecond).String(),
			"bytes", victim.moved.Load(), "for", waiting.Principal, "running", running)
	}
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
	io.ReadCloser
	rc    *http.ResponseController
	m     *meter
	moved *atomic.Int64
}

func (b *meteredBody) Read(p []byte) (int, error) {
	now := time.Now()
	d, err := b.m.deadline(now)
	if err != nil {
		return 0, err
	}
	_ = b.rc.SetReadDeadline(d)
	n, err := b.ReadCloser.Read(p)
	_ = b.rc.SetReadDeadline(time.Time{})
	b.m.moved(n, time.Since(now))
	b.moved.Add(int64(n))
	return n, err
}

// meteredWriter holds a response's writes and flushes to the meter. A
// hijacked (WebSocket) connection carries no deadline afterwards; the
// request's context ends it at MaxDuration.
type meteredWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	m     *meter
	moved *atomic.Int64
}

func (w *meteredWriter) Write(p []byte) (int, error) {
	now := time.Now()
	d, err := w.m.deadline(now)
	if err != nil {
		return 0, err
	}
	_ = w.rc.SetWriteDeadline(d)
	n, err := w.ResponseWriter.Write(p)
	_ = w.rc.SetWriteDeadline(time.Time{})
	w.m.moved(n, time.Since(now))
	w.moved.Add(int64(n))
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
	err = w.rc.Flush()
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
