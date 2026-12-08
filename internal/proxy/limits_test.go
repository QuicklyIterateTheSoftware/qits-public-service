package proxy

import (
	"context"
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
	return &slots{perSess: map[*routing.Session]int{}, perPrincipal: map[string]int{}, perSource: map[string]int{},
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
	pl, ok := h.take(context.Background(), &routing.Session{Principal: "application:a"}, "", func(error) {})
	if !ok {
		t.Fatalf("answered 503 after %v with a stalled request to end", time.Since(began))
	}
	if pl.sess.Principal != "application:a" {
		t.Fatal("took a place of another application")
	}
}
