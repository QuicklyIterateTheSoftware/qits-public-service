package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/routing"
)

// fill adds a place of sess, started ago, to s; waits marks it waiting on
// its client in a read since then.
func fill(s *slots, sess *routing.Session, ago time.Duration, waits bool) *place {
	now := time.Now()
	p := &place{sess: sess, start: now.Add(-ago)}
	p.prog.last = p.start
	if waits {
		p.prog.blocked[reading] = p.start
	}
	s.places[p] = true
	s.running++
	s.perSess[sess]++
	s.perPrincipal[sess.Principal]++
	return p
}

func newSlots() *slots {
	return &slots{perSess: map[*routing.Session]int{}, perPrincipal: map[string]int{}, perSource: map[string]int{}, perScope: map[string]int{},
		places: map[*place]bool{}}
}

// Of the requests that may be ended, one stalled on its client goes before
// one of the fallback, whatever their ages.
func TestAVictimStalledOnItsClientGoesFirst(t *testing.T) {
	const window = time.Second
	for range 20 {
		s := newSlots()
		a := &routing.Session{Principal: "application:a"}
		fill(s, a, 10*window, false) // the fallback: old, moves nothing
		onClient := fill(s, a, 2*window, true)
		if got := s.victim(a, 2, 2, 2, window, 8192); got != onClient {
			t.Fatal("the fallback request went before the one stalled on its client")
		}
	}
}

// Among requests of one kind, one of an application above its share goes
// first, then the oldest.
func TestAVictimOfAnApplicationOverItsShareGoesFirst(t *testing.T) {
	const window = time.Second
	for range 20 {
		s := newSlots()
		a := &routing.Session{Principal: "application:a"}
		b := &routing.Session{Principal: "application:b"}
		c := &routing.Session{Principal: "application:c"}
		fill(s, b, 9*window, true) // b holds 1 of 6: below its share of 3
		fill(s, a, 3*window, true)
		oldestOfA := fill(s, a, 5*window, true)
		fill(s, a, 4*window, true)
		fill(s, a, 2*window, true)
		fill(s, a, 2*window, true) // a holds 5 of 6
		if got := s.victim(c, 6, 6, 6, window, 8192); got != oldestOfA {
			t.Fatalf("picked a place of %s started %v ago, want a's oldest", got.sess.Principal, time.Since(got.start).Round(window))
		}
	}
}

// A waiter that finds the queue full does not answer 503 at once when it
// can end a stalled request: it ends it and takes the place.
func TestAFullQueueStillEndsAStalledRequest(t *testing.T) {
	const window = time.Second
	h := &Handler{Limits: Limits{MaxStreams: 2, MaxStreamsPerSession: 2, MaxStreamsPerPrincipal: 1,
		EvictAfter: window, QueueWait: 2 * time.Second, SharedSources: true}}
	s := &h.slots
	*s = *newSlots()
	s.evictedFor = map[string]time.Time{}
	a := &routing.Session{Principal: "application:a"}
	b := &routing.Session{Principal: "application:b"}
	stalled := fill(s, a, 2*window, true)
	stalled.cancel = func(error) { go h.give(stalled) }
	fill(s, b, 2*window, false)
	s.waiting = 2 // the queue is full
	began := time.Now()
	pl, ok := h.take(context.Background(), &routing.Session{Principal: "application:a"}, nil, func(error) {})
	if !ok {
		t.Fatalf("answered 503 after %v with a stalled request to end", time.Since(began))
	}
	if pl.sess.Principal != "application:a" {
		t.Fatal("took a place of another application")
	}
}

// An IPv6 address counts by its /64; its /56 and /48 hold at most twice
// and four times the cap.
func TestIPv6SourcesAggregateAt56And48(t *testing.T) {
	h := &Handler{Limits: Limits{MaxStreams: 64, MaxStreamsPerSession: 64, MaxStreamsPerPrincipal: 64, MaxStreamsPerSource: 2,
		QueueWait: 10 * time.Millisecond}}
	a := &routing.Session{Principal: "application:a"}
	took := func(addr string) bool {
		_, ok := h.take(context.Background(), a, h.sources("["+addr+"]:443"), func(error) {})
		return ok
	}
	// One /64: 2.
	if !took("2001:db8:0:1::1") || !took("2001:db8:0:1::2") || took("2001:db8:0:1::3") {
		t.Fatal("one /64 is not capped at 2")
	}
	// Another /64 of the same /56: 2 more, then the /56 (4) is full.
	if !took("2001:db8:0:2::1") || !took("2001:db8:0:2::2") || took("2001:db8:0:3::1") {
		t.Fatal("one /56 is not capped at 4")
	}
	// Another /56 of the same /48: 4 more, then the /48 (8) is full.
	if !took("2001:db8:0:100::1") || !took("2001:db8:0:100::2") || !took("2001:db8:0:101::1") || !took("2001:db8:0:101::2") {
		t.Fatal("a second /56 of the /48 was refused")
	}
	if took("2001:db8:0:200::1") {
		t.Fatal("one /48 is not capped at 8")
	}
	if !took("2001:db8:1::1") {
		t.Fatal("another /48 was refused")
	}
	if got := h.sources("192.0.2.1:443"); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Fatalf("IPv4 keys: %v", got)
	}
}

type countingWriter struct {
	http.ResponseWriter
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) { w.writes++; return len(p), nil }

// A write or flush after the request ended does not wait: it fails at once.
func TestAWriteAfterTheEndFailsAtOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	inner := &countingWriter{ResponseWriter: httptest.NewRecorder()}
	h := &Handler{}
	w := &meteredWriter{ctx: ctx, ResponseWriter: inner, rc: http.NewResponseController(inner), m: h.meter(time.Now().Add(time.Minute)), prog: &progress{}, window: time.Second}
	if _, err := w.Write([]byte("x")); err == nil || inner.writes != 0 {
		t.Fatalf("a write after the end: err %v, %d writes", err, inner.writes)
	}
	if err := w.FlushError(); err == nil {
		t.Fatal("a flush after the end succeeded")
	}
}

// The backstop gives a place back after the longest a request can run,
// even when the request never ends; a later give does nothing.
func TestTheBackstopGivesThePlaceBack(t *testing.T) {
	h := &Handler{Limits: Limits{MaxDuration: 50 * time.Millisecond, BodyTimeout: 10 * time.Millisecond, StreamLinger: 10 * time.Millisecond}}
	pl, ok := h.take(context.Background(), &routing.Session{Principal: "application:a"}, nil, func(error) {})
	if !ok {
		t.Fatal("no place")
	}
	h.backstop(pl)
	time.Sleep(150 * time.Millisecond)
	if n := h.InUse(); n != 0 {
		t.Fatalf("%d places in use after the backstop", n)
	}
	h.give(pl)
	if n := h.InUse(); n != 0 {
		t.Fatalf("a second give changed the count to %d", n)
	}
}

// A POST or PATCH whose body the service has in full is not ended while it
// waits for its service, whatever its upload waited before; once the
// service answered, the usual rules apply: a client that stops reading the
// answer makes it stalled.
func TestAReceivedPostIsProtectedOnlyWhileItWaitsForItsService(t *testing.T) {
	const window = time.Second
	now := time.Now()
	start := now.Add(-5 * window)
	p := &progress{last: start}
	p.acted.Store(true)
	// It waited the whole window for its upload, then the body was done.
	p.begin(reading, start)
	p.end(reading, now.Add(-time.Millisecond), 0, window)
	p.bodyDone.Store(true)
	if k := p.stalled(now, 5*window, window, 8192, 1024); k != notStalled {
		t.Fatalf("a received POST waiting for its service counts as %d", k)
	}
	// The service answers; the client stops reading the answer.
	p.headers.Store(true)
	p.begin(writing, now.Add(-window))
	if k := p.stalled(now, 5*window, window, 8192, 1024); k != onClient {
		t.Fatalf("a POST whose client stops reading counts as %d, want onClient", k)
	}
}

// A POST still uploading is like any request: stalled on its client.
func TestAPostStillUploadingCanStall(t *testing.T) {
	const window = time.Second
	now := time.Now()
	p := &progress{last: now.Add(-5 * window)}
	p.acted.Store(true)
	p.begin(reading, now.Add(-window))
	if k := p.stalled(now, 5*window, window, 8192, 1024); k != onClient {
		t.Fatalf("a POST stalled in its upload counts as %d, want onClient", k)
	}
}

// One address (an IPv4 address, an IPv6 /48) holds at most a quarter of a
// session's places and a quarter of an application's, at least 2.
func TestAnAddressHoldsAQuarterOfEachScope(t *testing.T) {
	h := &Handler{Limits: Limits{QueueWait: 20 * time.Millisecond}}
	a1 := &routing.Session{Principal: "application:a"}
	a2 := &routing.Session{Principal: "application:a"}
	held := 0
	for i := range 4 { // four /64s of one /48, 8 tries each, on two sessions
		src := h.sources(fmt.Sprintf("[2001:db8:1:%x00::1]:1234", i))
		for j := range 8 {
			sess := a1
			if j%2 == 1 {
				sess = a2
			}
			if _, ok := h.take(context.Background(), sess, src, func(error) {}); ok {
				held++
			}
		}
	}
	if held != 8 {
		t.Fatalf("one /48 holds %d places of a two-session application, want 4 per session", held)
	}
	if _, ok := h.take(context.Background(), a1, h.sources("198.51.100.7:1"), func(error) {}); !ok {
		t.Fatal("another address got no place")
	}
	b := &routing.Session{Principal: "application:b"}
	n := 0
	for range 8 {
		if _, ok := h.take(context.Background(), b, h.sources("198.51.100.8:1"), func(error) {}); ok {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("one IPv4 address holds %d places of a one-session application, want 4", n)
	}
}
