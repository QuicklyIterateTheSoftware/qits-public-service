package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"strings"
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
// in its own bounded set (half of MaxPending, half of MaxPendingPerSource
// per source), which waiting registrations never close. At the per-source
// cap a source evicts only its own: half its places are a reserve kept
// checkedGrace after the check, in the rest the oldest goes.
func TestTheCertifiedSetIsBounded(t *testing.T) {
	f := &Front{MaxPendingPerSource: 8, MaxPending: 16} // certified: 4 per source, 8 in all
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
	if !own[0].ctReserve || !own[1].ctReserve || own[2].ctReserve || own[3].ctReserve {
		t.Fatal("the first two did not take the reserve")
	}
	// A fifth of the source: the reserve holds, the oldest of the rest goes.
	fifth, ok := add("192.0.2.1")
	if !ok || !own[2].shed || own[0].shed || own[1].shed || fifth.ctReserve {
		t.Errorf("past the per-source cap: in %v, rest shed %v, reserve shed %v %v", ok, own[2].shed, own[0].shed, own[1].shed)
	}
	// A reserve place whose holder stalled checkedGrace goes to a newcomer.
	own[0].checkedAt = time.Now().Add(-checkedGrace)
	own[1].checkedAt = time.Now().Add(-50 * time.Millisecond)
	taker, ok := add("192.0.2.1")
	if !ok || !own[0].shed || !taker.ctReserve || own[1].shed {
		t.Errorf("a stalled reserve place: in %v, stalled shed %v, taker reserve %v, fresh shed %v", ok, own[0].shed, taker.ctReserve, own[1].shed)
	}
	// Fill the cap of all from other sources.
	for i := range 4 {
		if _, ok := add(fmt.Sprintf("192.0.2.%d", 10+i)); !ok {
			t.Fatal("refused below the cap of all")
		}
	}
	// At the cap of all, a newcomer of a source holding none closes one of
	// the source with the highest load (192.0.2.1 with 4).
	r, ok := add("192.0.2.99")
	if !ok {
		t.Fatal("a newcomer of a less loaded source was refused")
	}
	n := 0
	for el := f.ctSources["192.0.2.1"].Front(); el != nil; el = el.Next() {
		n++
	}
	if n != 3 {
		t.Errorf("the loaded source holds %d, want 3", n)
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

// Review note on 65f2fd9: a checked registration of a source within its
// share is kept checkedGrace (250 ms, more than a round trip) for the rest
// of its flight; a newcomer holding as many is refused rather than close
// it. A source holding more than the newcomer's loses one, of any age.
func TestACheckedRegistrationWithinItsShareIsKept(t *testing.T) {
	f := &Front{MaxPendingPerSource: 8, MaxPending: 16}
	all, _ := f.certifiedCaps()
	add := func(addr string) (*registration, bool) {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.await(r)
		return r, f.certify(r)
	}
	// A far client: checked 50 ms ago, its CertificateVerify a round trip
	// away.
	far, _ := add("192.0.2.1")
	far.checkedAt = time.Now().Add(-50 * time.Millisecond)
	for i := range all - 1 {
		r, ok := add(fmt.Sprintf("198.51.100.%d", 1+i))
		if !ok {
			t.Fatal("refused below the cap of all")
		}
		r.checkedAt = time.Now()
	}
	if _, ok := add("198.51.100.99"); ok || far.shed {
		t.Errorf("every source holding one: newcomer in %v, the far client closed %v", ok, far.shed)
	}
	// Past checkedGrace it may go.
	far.checkedAt = time.Now().Add(-checkedGrace)
	if _, ok := add("198.51.100.99"); !ok || !far.shed {
		t.Errorf("past the grace: newcomer in %v, the stalled one closed %v", ok, far.shed)
	}
	// A source holding two loses its longest-stalled to a newcomer of a
	// source holding none, even a fresh one.
	g := &Front{MaxPendingPerSource: 8, MaxPending: 16}
	addG := func(addr string) (*registration, bool) {
		a, _ := net.Pipe()
		r := &registration{keys: g.sourceKeys(addr), raw: a}
		g.await(r)
		return r, g.certify(r)
	}
	two, _ := addG("203.0.113.1")
	addG("203.0.113.1")
	two.checkedAt = time.Now().Add(-5 * time.Millisecond)
	for i := range all - 2 {
		addG(fmt.Sprintf("198.51.100.%d", 1+i))
	}
	if _, ok := addG("198.51.100.99"); !ok || !two.shed {
		t.Errorf("a source holding two: newcomer in %v, its longest-stalled closed %v", ok, two.shed)
	}
}

// Review note on 65f2fd9: at the handshake cap the most loaded key loses
// one only when it holds more than its fair share (the cap over the
// sources, at least 2); else a silent handshake of any source goes before
// a running one.
func TestTheHandshakeCapSparesASourceWithinItsShare(t *testing.T) {
	f := &Front{MaxHandshakes: 7, MaxHandshakesPerSource: 16}
	add := func(addr string, hello bool) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.enter(r)
		if hello {
			f.helloArrived(r)
		}
		return r
	}
	h1, h2 := add("192.0.2.1", true), add("192.0.2.1", true)
	silent := add("198.51.100.1", false)
	for i := range 3 {
		add(fmt.Sprintf("198.51.100.%d", 2+i), true)
	}
	add("198.51.100.9", true) // 7: the cap
	add("198.51.100.10", false)
	if h1.shed || h2.shed || !silent.shed {
		t.Errorf("a source with 2 of a share of 2: shed %v %v; the silent one shed %v", h1.shed, h2.shed, silent.shed)
	}
}

// record is a TLS record of type typ with n bytes of body.
func record(typ byte, n int) []byte {
	return append([]byte{typ, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...)
}

// flightTo is a handshakeConn over c that read a client's flight up to its
// certificate's record, then rest.
func flightTo(c net.Conn, rest []byte) *handshakeConn {
	h := &handshakeConn{Conn: c}
	var flight []byte
	flight = append(flight, record(22, 300)...) // ClientHello
	flight = append(flight, record(20, 1)...)   // ChangeCipherSpec
	flight = append(flight, record(23, 900)...) // Certificate
	flight = append(flight, rest...)
	// In pieces that split a header and a body.
	for _, piece := range [][]byte{flight[:3], flight[3:310], flight[310:1215], flight[1215:]} {
		h.mu.Lock()
		h.track(piece)
		h.mu.Unlock()
	}
	return h
}

// The record framing: only complete records past the first encrypted one
// (the one with the certificate) count as the rest of the flight, read or
// waiting in the socket.
func TestTheFlightIsTracked(t *testing.T) {
	a, _ := net.Pipe()
	if n := flightTo(a, nil).restArrived(); n != 0 {
		t.Errorf("nothing after the certificate's record, but %d bytes of the rest", n)
	}
	if n := flightTo(a, record(23, 80)[:40]).restArrived(); n != 0 {
		t.Errorf("half a record after the certificate's, but %d bytes of the rest", n)
	}
	if n := flightTo(a, append(record(23, 80), record(23, 10)...)).restArrived(); n != 85+15 {
		t.Errorf("two records of 85 and 15 bytes, but %d bytes of the rest", n)
	}
	// Bytes in the socket, not read yet.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	h := flightTo(server, nil)
	_, _ = client.Write(append(record(23, 80), record(23, 10)[:7]...))
	deadline := time.Now().Add(2 * time.Second)
	for h.restArrived() != 85 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := h.restArrived(); n != 85 {
		t.Errorf("a record of 85 bytes and part of one in the socket, but %d bytes of the rest", n)
	}
}

// Review note on fa38f2d: a byte, or a complete record too short for
// CertificateVerify and Finished, is not the rest of the flight; nor is
// any flight spared once afterCheck passed.
func TestAByteOrAShortRecordIsNotTheRestOfTheFlight(t *testing.T) {
	a, _ := net.Pipe()
	stalled := func(rest []byte, ago time.Duration) bool {
		r := &registration{limit: flightTo(a, rest), flightMin: minRestOfFlight, checkedAt: time.Now().Add(-ago)}
		return flightStalled(r, flightGap)
	}
	whole := record(23, minRestOfFlight-5)
	for _, c := range []struct {
		name string
		rest []byte
		ago  time.Duration
		want bool
	}{
		{"the certificate and one byte", []byte{23}, 150 * time.Millisecond, true},
		{"the certificate and a complete short record", record(23, 20), 150 * time.Millisecond, true},
		{"the certificate and many short records", append(append(record(23, 20), record(23, 20)...), record(23, 20)[:10]...), 150 * time.Millisecond, true},
		{"the whole flight", whole, 150 * time.Millisecond, false},
		{"the whole flight, too young to tell", nil, 50 * time.Millisecond, false},
		{"the whole flight, past afterCheck", whole, afterCheck, true},
	} {
		if got := stalled(c.rest, c.ago); got != c.want {
			t.Errorf("%s: stalled %v, want %v", c.name, got, c.want)
		}
	}
}

// restOfFlight is never more than a real TLS 1.3 client sends after its
// certificate, for each key type (ECDSA signatures vary in length: many
// tries).
func TestRestOfFlightIsWhatARealClientSends(t *testing.T) {
	keys := map[string]func() (any, any){
		"ed25519": func() (any, any) { pub, priv, _ := ed25519.GenerateKey(rand.Reader); return pub, priv },
		"ecdsa p256": func() (any, any) {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			return &k.PublicKey, k
		},
		"ecdsa p384": func() (any, any) {
			k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			return &k.PublicKey, k
		},
		"rsa 2048": func() (any, any) { k, _ := rsa.GenerateKey(rand.Reader, 2048); return &k.PublicKey, k },
	}
	for name, gen := range keys {
		pub, priv := gen()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
		need := restOfFlight(cert.Certificate)
		tries := 1
		if strings.HasPrefix(name, "ecdsa") {
			tries = 200
		}
		least := int64(1 << 30)
		for range tries {
			cc, sc := net.Pipe()
			h := &handshakeConn{Conn: sc, left: -1}
			srv := tls.Server(h, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
			cli := tls.Client(cc, &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
			done := make(chan error, 1)
			go func() { done <- cli.Handshake() }()
			if err := srv.Handshake(); err != nil {
				t.Fatal(name, err)
			}
			<-done
			h.mu.Lock()
			least = min(least, h.frame.rest)
			h.mu.Unlock()
			cc.Close() // not cli.Close: its close_notify would block on the pipe
			sc.Close()
		}
		if least < int64(need) {
			t.Errorf("%s: a real client sent %d bytes after its certificate's record, restOfFlight wants %d", name, least, need)
		}
		t.Logf("%s: real client at least %d bytes, restOfFlight %d", name, least, need)
	}
}

// Review note on 6ad1c7b: past MaxPending the most loaded source loses
// one only above its fair share (MaxPending over the sources, at least
// 2); a source with 2 among many with 1 keeps both.
func TestTheGlobalCapSparesASourceWithinItsShare(t *testing.T) {
	f := &Front{MaxPendingPerSource: 64, MaxPending: 8}
	add := func(addr string) *registration {
		a, _ := net.Pipe()
		r := &registration{keys: f.sourceKeys(addr), raw: a}
		f.await(r)
		return r
	}
	h1, h2 := add("192.0.2.1"), add("192.0.2.1")
	for i := range 6 {
		add(fmt.Sprintf("198.51.100.%d", 1+i))
	}
	add("198.51.100.99")
	if h1.shed || h2.shed {
		t.Errorf("a source with 2 of a share of 2 lost one: %v %v", h1.shed, h2.shed)
	}
}
