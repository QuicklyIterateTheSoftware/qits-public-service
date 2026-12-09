package server

import (
	"net"
	"testing"
	"time"
)

// Ninth review, finding 2: half of a source's waiting places is a
// reserve, kept for waitProtected; the rest close their oldest at once.
func TestASourcesReserveKeepsItsPlaces(t *testing.T) {
	f := &Front{MaxPendingPerSource: 8, MaxPending: 512}
	keys := []string{"192.0.2.1"}
	add := func(age time.Duration) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: keys, raw: a}
		f.await(r)
		r.waitSince = time.Now().Add(-age)
		return r
	}
	// The reserve is 4: the first four take it.
	r1, r2, r3, r4 := add(0), add(0), add(0), add(0)
	if !r1.reserved || !r2.reserved || !r3.reserved || !r4.reserved {
		t.Fatal("the first four did not take the reserve")
	}
	// The rest is 4; the fifth past the reserve closes the oldest of them.
	var rest []*registration
	for range 4 {
		rest = append(rest, add(0))
	}
	newer := add(0)
	if !rest[0].shed || newer.shed || newer.reserved || r1.shed || r2.shed {
		t.Errorf("past the rest: shed %v %v, reserve %v %v", rest[0].shed, newer.shed, r1.shed, r2.shed)
	}
	// A reserve place whose holder waited waitProtected goes to a newcomer.
	r1.waitSince = time.Now().Add(-waitProtected)
	taker := add(0)
	if !r1.shed || !taker.reserved || r2.shed {
		t.Errorf("a stale reserve place: r1 shed %v, taker reserved %v, r2 shed %v", r1.shed, taker.reserved, r2.shed)
	}
}
