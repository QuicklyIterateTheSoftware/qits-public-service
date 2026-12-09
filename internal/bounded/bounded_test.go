package bounded

import "testing"

// A full map keeps entries that carry information: a new key is refused
// instead, and an idle oldest entry makes room.
func TestAFullMapForgetsOnlyIdleEntries(t *testing.T) {
	m := &Map[string, int]{Max: 2, Idle: func(v int) bool { return v == 0 }}
	if !m.Put("a", 1) || !m.Put("b", 1) {
		t.Fatal("room refused")
	}
	if m.Put("c", 1) {
		t.Fatal("a full map took a new key over an entry with information")
	}
	if v, ok := m.Get("a"); !ok || v != 1 {
		t.Fatal("an entry was forgotten")
	}
	m.Put("b", 0) // b is idle now
	m.Get("a")    // and a was used later: b is the least recently used
	if !m.Put("c", 1) {
		t.Fatal("an idle entry did not make room")
	}
	if _, ok := m.Get("b"); ok {
		t.Fatal("the idle entry stayed")
	}
	if m.Len() != 2 {
		t.Fatalf("len %d", m.Len())
	}
}
