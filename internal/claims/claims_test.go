package claims

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	k := &Keeper{Client: &Client{URL: srv.URL}, MinGap: time.Hour, OnChange: func(_, _ *Table) { changes.Add(1) }}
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
