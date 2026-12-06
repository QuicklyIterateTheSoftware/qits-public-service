package routing

import (
	"net"
	"slices"
	"testing"
)

func TestPrefixRules(t *testing.T) {
	for p, want := range map[string]bool{"/a": true, "/a/b-c/d.e_f": true, "/0x": true, "/": false, "/a/": false, "/A": false, "/a//b": false, "/.x": false, "a": false, "": false} {
		if ValidPrefix(p) != want {
			t.Errorf("ValidPrefix(%q) = %v", p, !want)
		}
	}
	for p, want := range map[string]bool{"/": true, "/q": true, "/q/health": true, "/.well-known": true, "/.well-known/acme": true, "/qq": false, "/a/q": false} {
		if IsReserved(p) != want {
			t.Errorf("IsReserved(%q) = %v", p, !want)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"/a", "/a", true}, {"/a", "/a/b", true}, {"/a/b", "/a", true}, {"/a", "/ab", false}, {"/a/b", "/a/c", false}} {
		if Overlaps(c.a, c.b) != c.want {
			t.Errorf("Overlaps(%q, %q) = %v", c.a, c.b, !c.want)
		}
	}
	if got := Candidates("/a/b/c/"); !slices.Equal(got, []string{"/a/b/c", "/a/b", "/a"}) {
		t.Errorf("Candidates: %v", got)
	}
	if got := Candidates("/"); len(got) != 0 {
		t.Errorf("Candidates(/): %v", got)
	}
}

func session(principal string) *Session {
	return &Session{ID: principal, Principal: principal, Open: func() (net.Conn, error) { return nil, net.ErrClosed }}
}

func TestClaimReleaseRevoke(t *testing.T) {
	r := NewRegistry()
	a1, a2, b := session("application:a"), session("application:a"), session("application:b")
	if _, ok := r.Claim(a1, []string{"/a"}); !ok {
		t.Fatal("first claim refused")
	}
	if _, ok := r.Claim(a2, []string{"/a"}); !ok {
		t.Fatal("a second session of the same principal was refused")
	}
	if p, ok := r.Claim(b, []string{"/b", "/a/x"}); ok || p != "/a/x" {
		t.Fatalf("an overlapping claim of another principal: %q %v", p, ok)
	}
	if _, _, ok := r.Pick("/b"); ok {
		t.Fatal("a refused claim routed a prefix")
	}
	changed := r.Changed()
	r.Release(a1)
	select {
	case <-changed:
	default:
		t.Fatal("release signalled no change")
	}
	for range 3 {
		if _, s, _ := r.Pick("/a/y"); s != a2 {
			t.Fatal("a released session still takes requests")
		}
	}
	if _, ok := r.Claim(a1, []string{"/a"}); ok {
		t.Fatal("a draining session claimed again")
	}
	lost := r.Revoke(func(principal, prefix string) bool { return false })
	if len(lost[a2]) != 1 {
		t.Fatalf("revoke: %v", lost)
	}
	if _, _, ok := r.Pick("/a"); ok {
		t.Fatal("a revoked prefix routes")
	}
	r.Remove(a2)
	if _, ok := r.Claim(b, []string{"/a"}); !ok {
		t.Fatal("a free prefix was refused")
	}
}
