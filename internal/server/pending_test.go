package server

import (
	"fmt"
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

// Tenth review, finding 2: past MaxPending the key with the highest load
// loses one, and a /48's load counts all its /64s. (MaxPending below the
// /48's own cap, 4 × 64, so the cap of all acts.)
func TestTheGlobalCapShedsTheMostLoadedPrefix(t *testing.T) {
	f := &Front{MaxPendingPerSource: 64, MaxPending: 128}
	add := func(addr string) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.await(r)
		return r
	}
	honest := add("192.0.2.1")
	var flood []*registration
	for i := range 2000 {
		flood = append(flood, add(fmt.Sprintf("2001:db8:1:%x::1", i)))
	}
	if honest.shed {
		t.Error("2000 /64s of one /48 closed a registration of another source")
	}
	if n := f.pending.Len(); n != 128 {
		t.Errorf("%d waiting, want 128", n)
	}
	if last := flood[len(flood)-1]; last.shed {
		t.Error("the newest of the flood was closed, not an older one")
	}
}

// When every source holds one, the oldest of all goes once it waited
// waitProtected, else the newcomer: a flood of single registrations from
// many addresses cannot hold every place for good.
func TestTheGlobalCapShedsTheOldestWhenEverySourceHoldsOne(t *testing.T) {
	f := &Front{MaxPendingPerSource: 64, MaxPending: 512}
	var all []*registration
	add := func(i int) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)), raw: a}
		f.await(r)
		all = append(all, r)
		return r
	}
	for i := range 512 {
		add(i).waitSince = time.Now().Add(-waitProtected)
	}
	for i := range 512 {
		add(512 + i)
	}
	for i, r := range all {
		if want := i < 512; r.shed != want {
			t.Fatalf("registration %d of 1024: shed %v, want %v", i, r.shed, want)
		}
	}
	// The places are all fresh now: the next newcomer is refused for
	// waitProtected, not one of them.
	if r := add(1024); !r.shed || all[512].shed {
		t.Errorf("all fresh: newcomer shed %v, oldest shed %v", r.shed, all[512].shed)
	}
}

// Review note on finding 1: a registration whose certificate arrived is
// in its own bounded set. Past its caps only one whose check returned
// waitProtected ago is closed for room, else the newcomer is refused.
func TestTheCertifiedSetIsBounded(t *testing.T) {
	f := &Front{MaxPendingPerSource: 8, MaxPending: 32} // certified: 4 per source, 8 in all
	add := func(addr string) (*registration, bool) {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.await(r)
		return r, f.certify(r)
	}
	var own []*registration
	for range 4 {
		r, ok := add("192.0.2.1")
		if !ok {
			t.Fatal("refused below the cap")
		}
		own = append(own, r)
	}
	// All four are fresh: a fifth of the source is refused.
	if _, ok := add("192.0.2.1"); ok {
		t.Error("past the per-source cap with no stale one, the newcomer was let in")
	}
	// One checked long ago goes for the newcomer.
	own[1].checkedAt = time.Now().Add(-waitProtected)
	if _, ok := add("192.0.2.1"); !ok || !own[1].shed || own[0].shed {
		t.Errorf("a stale one: newcomer in %v, stale shed %v, fresh shed %v", ok, own[1].shed, own[0].shed)
	}
	// Fill the cap of all from other sources, freshly checked.
	for i := range 4 {
		r, ok := add(fmt.Sprintf("192.0.2.%d", 10+i))
		if !ok {
			t.Fatal("refused below the cap of all")
		}
		r.checkedAt = time.Now()
	}
	for _, r := range own {
		if !r.shed {
			r.checkedAt = time.Now()
		}
	}
	// At the cap of all, a newcomer of a fresh source closes a checked one
	// of the source with the highest load (192.0.2.1, 4).
	r, ok := add("192.0.2.99")
	if !ok {
		t.Fatal("a newcomer of a less loaded source was refused")
	}
	shedOwn := 0
	for _, o := range own {
		if o.shed {
			shedOwn++
		}
	}
	if shedOwn != 2 {
		t.Errorf("%d of the loaded source shed, want 2", shedOwn)
	}
	// Waiting registrations without a certificate never close a certified
	// one.
	for i := range 100 {
		a, _ := net.Pipe()
		f.await(&registration{keys: f.sourceKeys(fmt.Sprintf("192.0.2.%d", 100+i%50)), raw: a})
	}
	if r.shed || f.certified.Len() != 8 {
		t.Errorf("waiting registrations closed a certified one: shed %v, %d certified", r.shed, f.certified.Len())
	}
}

// The same for the running handshakes: past MaxHandshakes one of the key
// with the highest load goes, not the oldest of all. Found while sizing the
// tenth review's flood tests: a burst from a few addresses closed another
// address's handshake before its ClientHello was read.
func TestTheHandshakeCapShedsTheMostLoadedSource(t *testing.T) {
	f := &Front{MaxHandshakes: 8, MaxHandshakesPerSource: 16}
	add := func(addr string) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.enter(r)
		return r
	}
	honest := add("192.0.2.1")
	for i := range 40 {
		add(fmt.Sprintf("198.51.100.%d", 1+i%2))
	}
	if honest.shed {
		t.Error("a burst from two addresses closed another address's handshake")
	}
	if n := f.silent.Len() + f.handshaking.Len(); n != 8 {
		t.Errorf("%d handshakes, want 8", n)
	}
}
