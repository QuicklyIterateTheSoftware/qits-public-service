package claims

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchUsesTheETag(t *testing.T) {
	var gets atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if r.Header.Get("If-None-Match") == `"3"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"3"`)
		_, _ = w.Write([]byte(`{"version":3,"claims":[{"principal":"application:a","prefix":"/a","extra":1}],"refused":[{"principal":"application:b","reason":"overlap"}]}`))
	}))
	defer srv.Close()
	var changes atomic.Int64
	k := &Keeper{Client: &Client{URL: srv.URL}, MinGap: time.Hour, OnChange: func(uint64, *Table, *Table) { changes.Add(1) }}
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !k.Table().Granted("application:a", "/a") || k.Table().Granted("application:b", "/a") || k.Table().Holder("/b") != "" {
		t.Fatalf("table: %+v", k.Table())
	}
	// Within MinGap, Refresh fetches nothing.
	_ = k.Refresh(context.Background())
	if gets.Load() != 1 {
		t.Fatalf("%d fetches within the gap", gets.Load())
	}
	k.MinGap = time.Nanosecond
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gets.Load() != 2 || changes.Load() != 1 || k.Table().Version != 3 {
		t.Fatalf("after a 304: %d fetches, %d changes", gets.Load(), changes.Load())
	}
}

func TestAFailedFetchKeepsTheTable(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"version":1,"claims":[]}`))
	}))
	defer srv.Close()
	k := &Keeper{Client: &Client{URL: srv.URL}, MinGap: time.Nanosecond}
	if k.Ready() == nil {
		t.Fatal("ready before a table")
	}
	if err := k.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := k.Refresh(context.Background()); err == nil {
		t.Fatal("a 500 was no error")
	}
	if k.Ready() != nil || k.Table().Version != 1 {
		t.Fatal("the table was lost")
	}
}

// The newest fetch wins whatever version it carries: a version that goes down
// (a restored deployer) and claims that change under an equal version are
// both handed over, in fetch order.
func TestTheNewestFetchWinsWhateverItsVersion(t *testing.T) {
	var body atomic.Value
	body.Store(`{"version":5,"claims":[{"principal":"application:a","prefix":"/a"}]}`)
	var version atomic.Int64
	version.Store(5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := `"` + strconv.FormatInt(version.Load(), 10) + `"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
	type delivery struct {
		seq     uint64
		version int64
		granted bool
	}
	var got []delivery
	k := &Keeper{Client: &Client{URL: srv.URL}, MinGap: time.Nanosecond, FullEvery: time.Hour,
		OnChange: func(seq uint64, _, t *Table) {
			got = append(got, delivery{seq, t.Version, t.Granted("application:a", "/a")})
		}}
	refresh := func() {
		t.Helper()
		if err := k.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	body.Store(`{"version":2,"claims":[]}`)
	version.Store(2)
	refresh()
	// Same version, other claims: the ETag hides it until a full fetch.
	body.Store(`{"version":2,"claims":[{"principal":"application:a","prefix":"/a"}]}`)
	refresh()
	if len(got) != 2 {
		t.Fatalf("an If-None-Match fetch saw the equal-version change: %+v", got)
	}
	k.FullEvery = time.Nanosecond
	refresh()
	want := []delivery{{1, 5, true}, {2, 2, false}, {3, 2, true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("deliveries %+v, want %+v", got, want)
	}
	if k.Table().Version != 2 || !k.Table().Granted("application:a", "/a") {
		t.Fatalf("held %+v", k.Table())
	}
}
