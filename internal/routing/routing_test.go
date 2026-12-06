package routing

import (
	"net"
	"slices"
	"sync"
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

func all(string, string) bool { return true }

func TestClaimReleaseRevoke(t *testing.T) {
	r := NewRegistry()
	a1, a2, b := session("application:a"), session("application:a"), session("application:b")
	if _, reason, ok := r.Claim(a1, []string{"/a"}); ok || reason != NotDeclared {
		t.Fatal("a claim before any table was installed")
	}
	r.SetTable(1, all)
	if _, _, ok := r.Claim(a1, []string{"/a"}); !ok {
		t.Fatal("first claim refused")
	}
	if _, _, ok := r.Claim(a2, []string{"/a"}); !ok {
		t.Fatal("a second session of the same principal was refused")
	}
	if p, reason, ok := r.Claim(b, []string{"/b", "/a/x"}); ok || p != "/a/x" || reason != HeldByOther {
		t.Fatalf("an overlapping claim of another principal: %q %q %v", p, reason, ok)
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
	if _, _, ok := r.Claim(a1, []string{"/a"}); ok {
		t.Fatal("a draining session claimed again")
	}
	lost, applied := r.SetTable(2, func(string, string) bool { return false })
	if !applied || len(lost[a2]) != 1 {
		t.Fatalf("revoke: %v", lost)
	}
	if _, _, ok := r.Pick("/a"); ok {
		t.Fatal("a revoked prefix routes")
	}
	if _, applied := r.SetTable(1, all); applied || r.Version() != 2 {
		t.Fatal("an older table replaced a newer one")
	}
	if _, _, ok := r.Claim(b, []string{"/a"}); ok {
		t.Fatal("a claim against an older table was installed")
	}
	r.Remove(a2)
	r.SetTable(3, all)
	if _, _, ok := r.Claim(b, []string{"/a"}); !ok {
		t.Fatal("a free prefix was refused")
	}
}

// Claims racing table changes: once a table without the grant is in force,
// the prefix is never installed, whatever the order.
func TestAClaimNeverOutlivesItsGrant(t *testing.T) {
	for round := range 200 {
		r := NewRegistry()
		r.SetTable(1, all)
		var wg sync.WaitGroup
		sessions := make([]*Session, 8)
		for i := range sessions {
			sessions[i] = session("application:a")
			wg.Add(1)
			go func(s *Session) {
				defer wg.Done()
				for range 20 {
					r.Claim(s, []string{"/a"})
				}
			}(sessions[i])
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.SetTable(2, func(string, string) bool { return false })
		}()
		wg.Wait()
		if _, s, ok := r.Pick("/a"); ok {
			t.Fatalf("round %d: %s still holds /a after its grant was withdrawn", round, s.ID)
		}
	}
}
