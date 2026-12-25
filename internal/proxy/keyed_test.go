package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Ten refused keys per address at once, then one per 6 s; another address
// keeps its own.
func TestRefusedKeysAreTenAMinutePerAddress(t *testing.T) {
	var a refusedRates
	now := time.Now()
	for i := range refusedBurst {
		if !a.allow("192.0.2.1", now) {
			t.Fatalf("refusal %d had no room", i+1)
		}
	}
	if a.allow("192.0.2.1", now) {
		t.Fatal("the 11th refusal had room")
	}
	if !a.allow("192.0.2.2", now) {
		t.Fatal("another address is limited")
	}
	if a.allow("192.0.2.1", now.Add(5*time.Second)) {
		t.Fatal("room again within 6 s")
	}
	if !a.allow("192.0.2.1", now.Add(6*time.Second+time.Millisecond)) {
		t.Fatal("no room after 6 s")
	}
	if !a.allow("", now) {
		t.Fatal("no source (shared addresses) is limited")
	}
}

// The map is bounded: past it new addresses share one overflow bucket, and
// a limited address is never forgotten to make room.
func TestTheRefusedKeyMapIsBounded(t *testing.T) {
	a := refusedRates{max: 4}
	now := time.Now()
	for i := range 4 {
		for range refusedBurst {
			a.allow(fmt.Sprintf("192.0.2.%d", i), now)
		}
	}
	if a.buckets.Len() != 4 {
		t.Fatalf("%d buckets", a.buckets.Len())
	}
	for i := range refusedBurst {
		if !a.allow(fmt.Sprintf("198.51.100.%d", i), now) {
			t.Fatalf("new address %d had no room in the overflow", i)
		}
	}
	if a.allow("198.51.100.200", now) {
		t.Fatal("the overflow bucket is not shared")
	}
	if a.buckets.Len() != 4 || a.allow("192.0.2.0", now) {
		t.Fatal("a limited address was forgotten")
	}
}

func TestTheKeyIsReadFromTheHeaderThenBasicThenTheQuery(t *testing.T) {
	for _, c := range []struct {
		target, header, basic, want string
		found                       bool
	}{
		{"/a", "", "", "", false},
		{"/a?k=q", "h", "b", "h", true},
		{"/a?k=q", "", "b", "b", true},
		{"/a?x=1&k=q&k=r", "", "", "q", true},
		{"/a?%6B=q", "", "", "q", true},
		{"/a?kk=q", "", "", "", false},
		{"/a?k=%zz", "", "", "", true},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://public.example"+c.target, nil)
		if c.header != "" {
			r.Header.Set(KeyHeader, c.header)
		}
		if c.basic != "" {
			r.SetBasicAuth("any", c.basic)
		}
		if got, found := credential(r); got != c.want || found != c.found {
			t.Errorf("%+v: %q %v", c, got, found)
		}
	}
}

func TestNoKeyIsForwarded(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://public.example/a?x=1&k=q&%6B=r&y=a%20b&kk=2", nil)
	r.Header.Set(KeyHeader, "h")
	r.Header.Add("Authorization", "Basic YTpi")
	r.Header.Add("Authorization", "Bearer t")
	stripKeys(r)
	if r.URL.RawQuery != "x=1&y=a%20b&kk=2" {
		t.Errorf("query %q", r.URL.RawQuery)
	}
	if _, ok := r.Header[KeyHeader]; ok {
		t.Error("Qits-Key kept")
	}
	if got := r.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer t" {
		t.Errorf("Authorization %q", got)
	}
	only := httptest.NewRequest(http.MethodGet, "https://public.example/a?k=q", nil)
	only.Header.Set("Authorization", "basic YTpi")
	stripKeys(only)
	if only.URL.RawQuery != "" || len(only.Header.Values("Authorization")) != 0 {
		t.Errorf("query %q Authorization %q", only.URL.RawQuery, only.Header.Values("Authorization"))
	}
}

// Without a table every path needs a key, and no store makes none valid.
func TestWithoutATableOrStoreEveryPathRefuses(t *testing.T) {
	h := &Handler{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://public.example/a", nil)
	r.Header.Set(KeyHeader, "qk1.x")
	if _, answered := h.checkKey(w, r, "/a", time.Now()); !answered || w.Code != http.StatusUnauthorized {
		t.Fatalf("%v %d", answered, w.Code)
	}
	if w.Body.String() != "401 a valid key is required\n" || w.Header().Get("WWW-Authenticate") != `Basic realm="qits"` {
		t.Fatalf("%q %q", w.Body.String(), w.Header().Get("WWW-Authenticate"))
	}
}
