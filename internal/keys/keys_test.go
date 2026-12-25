package keys

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

const testIssuer = "application:qits-onboarding-service"

// vector is the shared test vector of qits-5197: seed 0x00..0x1f, key id
// 0x10..0x1f, expiry 2100-01-01T00:00:00Z.
func vector() (ed25519.PrivateKey, [16]byte, time.Time) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	var id [16]byte
	for i := range id {
		id[i] = byte(0x10 + i)
	}
	return ed25519.NewKeyFromSeed(seed), id, time.Unix(4102444800, 0)
}

// vectorKey is what Sign makes of the vector; the other implementations
// (qits-integrations-golib, public-ingress-goservice) assert the same
// literal.
const vectorKey = "qk1.Vkdap1RjR0w.EBESExQVFhcYGRobHB0eHwAAAAD0hlcA.rQxUIeKSfWHnV5EdOndl3tPK56c-JHTjosP6_OrKCJaWSN26bNCamJEr9E_nBGXgIj3Lhb7uLhW1Yzzpe8Z2Bw"

func storeWith(priv ed25519.PrivateKey) *Store {
	s := &Store{}
	s.SetKeys(testIssuer, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)})
	return s
}

func TestTheVector(t *testing.T) {
	priv, id, expiry := vector()
	key := Sign(priv, id, expiry)
	if key != vectorKey {
		t.Fatalf("the vector's key is\n%s\nnot\n%s", key, vectorKey)
	}
	if len(key) != Length {
		t.Fatalf("length %d", len(key))
	}
	s := storeWith(priv)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	if !s.Valid(key, now) {
		t.Fatal("the vector's key does not verify")
	}
	if !s.Valid(key, expiry.Add(-time.Second)) {
		t.Fatal("a second before its expiry the key does not verify")
	}
	if s.Valid(key, expiry) {
		t.Fatal("the key verifies at its expiry")
	}
	// One changed character in each part.
	parts := strings.Split(key, ".")
	for i := range parts {
		for _, at := range []int{0, len(parts[i]) - 1} {
			p := append([]string(nil), parts...)
			b := []byte(p[i])
			if b[at] == 'A' {
				b[at] = 'B'
			} else {
				b[at] = 'A'
			}
			p[i] = string(b)
			if bad := strings.Join(p, "."); s.Valid(bad, now) {
				t.Errorf("part %d char %d changed: %s verifies", i, at, bad)
			}
		}
	}
}

func TestMalformedKeysRefuse(t *testing.T) {
	priv, id, expiry := vector()
	s := storeWith(priv)
	now := time.Now()
	key := Sign(priv, id, expiry)
	for _, bad := range []string{"", "qk1.", key[:Length-1], key + "A", "qk2" + key[3:],
		strings.Replace(key, ".", "=", 1), key[:Length-2] + "==",
		strings.Replace(key, ".", "", 1) + "A"} {
		if s.Valid(bad, now) {
			t.Errorf("%q verifies", bad)
		}
	}
}

func TestAnUnknownKidRefuses(t *testing.T) {
	priv, id, expiry := vector()
	if (&Store{}).Valid(Sign(priv, id, expiry), time.Now()) {
		t.Fatal("a key verifies with no testIssuer key")
	}
	other := ed25519.NewKeyFromSeed(make([]byte, 32))
	if storeWith(other).Valid(Sign(priv, id, expiry), time.Now()) {
		t.Fatal("a key verifies under another testIssuer key")
	}
}

func TestAnEndedKeyRefusesUntilItsUntil(t *testing.T) {
	priv, id, _ := vector()
	now := time.Now()
	s := storeWith(priv)
	key := Sign(priv, id, now.Add(time.Hour))
	var other [16]byte
	otherKey := Sign(priv, other, now.Add(time.Hour))
	s.End(testIssuer, []Ended{{ID: enc.EncodeToString(id[:]), Until: now.Add(time.Hour)}}, now)
	if s.Valid(key, now) {
		t.Fatal("an ended key verifies")
	}
	if !s.Valid(otherKey, now) {
		t.Fatal("another key of the testIssuer refuses")
	}
	// An until in the past is ignored.
	s.End(testIssuer, []Ended{{ID: enc.EncodeToString(other[:]), Until: now.Add(-time.Second)}}, now)
	if !s.Valid(otherKey, now) {
		t.Fatal("an ended line with a past until ended a key")
	}
	if _, n := s.Held(testIssuer); n != 1 {
		t.Fatalf("%d ended ids held, want 1", n)
	}
	// Dropped once until has passed.
	s.End(testIssuer, nil, now.Add(2*time.Hour))
	if _, n := s.Held(testIssuer); n != 0 {
		t.Fatalf("%d ended ids held after their until, want 0", n)
	}
}

// After an entry restart the store is empty: the testIssuer sends its ended
// backlog first, then testIssuer-keys, so a used key never verifies.
func TestARestartedStoreRefusesAnEndedKeyFromTheBacklog(t *testing.T) {
	priv, id, _ := vector()
	now := time.Now()
	used := Sign(priv, id, now.Add(time.Hour))
	var fresh [16]byte
	fresh[0] = 1
	unused := Sign(priv, fresh, now.Add(time.Hour))

	s := &Store{}
	if s.Valid(unused, now) {
		t.Fatal("a fresh store verifies a key before testIssuer-keys")
	}
	s.End(testIssuer, []Ended{{ID: enc.EncodeToString(id[:]), Until: now.Add(time.Hour)}}, now)
	if s.Valid(unused, now) || s.Valid(used, now) {
		t.Fatal("a key verifies before testIssuer-keys")
	}
	s.SetKeys(testIssuer, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)})
	if s.Valid(used, now) {
		t.Fatal("the ended key of the backlog verifies")
	}
	if !s.Valid(unused, now) {
		t.Fatal("another key refuses")
	}
}

func TestIssuerKeysReplaceTheSetAndADroppedKeyStopsVerifying(t *testing.T) {
	s := &Store{}
	priv := func(i byte) ed25519.PrivateKey {
		seed := make([]byte, 32)
		seed[0] = i
		return ed25519.NewKeyFromSeed(seed)
	}
	a, b, c := priv(1), priv(2), priv(3)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	var id [16]byte
	now := time.Now()
	exp := now.Add(time.Hour)
	check := func(step string, want ...bool) {
		t.Helper()
		for i, k := range []ed25519.PrivateKey{a, b, c} {
			if got := s.Valid(Sign(k, id, exp), now); got != want[i] {
				t.Errorf("%s: key %d valid %v, want %v", step, i, got, want[i])
			}
		}
	}
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(a)})
	check("first", true, false, false)
	// Rotation: old and new together.
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(a), pub(b)})
	check("rotating", true, true, false)
	// The old key is withdrawn: it stops at once, the set is exactly the line.
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(b), pub(c)})
	check("withdrawn", false, true, true)
	if n, _ := s.Held(testIssuer); n != 2 {
		t.Fatalf("%d keys held, want 2", n)
	}
}

func TestTheSetOfKeysSurvivesTheEndOfTheSessionAndEndedListsAreUnaffected(t *testing.T) {
	s := &Store{}
	seed := make([]byte, 32)
	seed[0] = 9
	priv := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	var id, other [16]byte
	other[0] = 1
	s.SetKeys(testIssuer, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)})
	s.End(testIssuer, []Ended{{ID: enc.EncodeToString(id[:]), Until: now.Add(time.Hour)}}, now)
	// Nothing is called when a session ends: the store is all there is.
	if !s.Valid(Sign(priv, other, now.Add(time.Hour)), now) {
		t.Error("key stopped verifying")
	}
	if s.Valid(Sign(priv, id, now.Add(time.Hour)), now) {
		t.Error("ended key verifies")
	}
	// A replacing line leaves the ended ids alone.
	s.SetKeys(testIssuer, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)})
	if s.Valid(Sign(priv, id, now.Add(time.Hour)), now) {
		t.Error("ended key verifies after a replacing line")
	}
}

func TestAnIssuerHoldsAtMost4096EndedIDsDroppingTheNearestUntil(t *testing.T) {
	priv, _, _ := vector()
	s := storeWith(priv)
	now := time.Now()
	var batch []Ended
	for i := range MaxEnded + 1 {
		var id [16]byte
		id[0], id[1] = byte(i>>8), byte(i)
		batch = append(batch, Ended{ID: enc.EncodeToString(id[:]), Until: now.Add(time.Duration(i+1) * time.Minute)})
	}
	s.End(testIssuer, batch, now)
	if _, n := s.Held(testIssuer); n != MaxEnded {
		t.Fatalf("%d ended ids held", n)
	}
	var first, last [16]byte
	last[0], last[1] = byte(MaxEnded>>8), byte(MaxEnded&0xff)
	exp := now.Add(24 * time.Hour)
	if !s.Valid(Sign(priv, first, exp), now) {
		t.Fatal("the ended id with the nearest until was kept")
	}
	if s.Valid(Sign(priv, last, exp), now) {
		t.Fatal("the ended id with the farthest until was dropped")
	}
}

func TestPublicKeysAndIDsParseStrictly(t *testing.T) {
	priv, id, _ := vector()
	pub := enc.EncodeToString(priv.Public().(ed25519.PublicKey))
	if _, ok := PublicKey(pub); !ok {
		t.Fatal("a public key refuses")
	}
	for _, bad := range []string{"", pub[:42], pub + "A", pub + "=", "!" + pub[1:]} {
		if _, ok := PublicKey(bad); ok {
			t.Errorf("%q parses", bad)
		}
	}
	if !ValidID(enc.EncodeToString(id[:])) {
		t.Fatal("a key id refuses")
	}
	for _, bad := range []string{"", "AAAA", enc.EncodeToString(id[:]) + "A", fmt.Sprintf("%022d", 0)[:21] + "B"} {
		if ValidID(bad) {
			t.Errorf("%q is a key id", bad)
		}
	}
}
