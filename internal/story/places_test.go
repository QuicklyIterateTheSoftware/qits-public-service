package story_test

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"qits.wohlben.eu/qits-public-service/internal/claims"
)

type builderWriter struct{ b *strings.Builder }

func (w *builderWriter) Write(p []byte) (int, error) { return w.b.Write(p) }

// zeroWindowClient opens an HTTP/2 connection from the address from that
// grants no flow-control window and sends n GET requests for path. It
// reads every frame (so TCP never backs up) and reports the stream ids
// that the server ended (RST_STREAM or END_STREAM) on ended.
func zeroWindowClient(t *testing.T, e *env, from, path string, n int, ended chan<- uint32) {
	t.Helper()
	zeroWindowMethod(t, e, from, "GET", path, n, ended)
}

// zeroWindowMethod is zeroWindowClient with another method.
func zeroWindowMethod(t *testing.T, e *env, from, method, path string, n int, ended chan<- uint32) {
	t.Helper()
	raw, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	tc := tls.Client(raw, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"h2"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	_, _ = tc.Write([]byte(http2.ClientPreface))
	fr := http2.NewFramer(tc, tc)
	_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	for i := range n {
		var buf strings.Builder
		enc := hpack.NewEncoder(&builderWriter{&buf})
		for _, f := range []hpack.HeaderField{{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: publicHost}, {Name: ":path", Value: path}} {
			_ = enc.WriteField(f)
		}
		mu.Lock()
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: []byte(buf.String()), EndStream: true, EndHeaders: true})
		mu.Unlock()
	}
	go func() {
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					mu.Lock()
					_ = fr.WriteSettingsAck()
					mu.Unlock()
				}
			case *http2.RSTStreamFrame:
				if ended != nil {
					ended <- f.StreamID
				}
			case *http2.DataFrame:
				if f.StreamEnded() && ended != nil {
					ended <- f.StreamID
				}
			}
		}
	}()
}

// An evicted request ends at once, even when its answer's write waits on a
// client that grants no window: the write's deadline moves into the past.
// And the waiter gets the place at the eviction, not when the evicted
// request's stream closes.
func TestAnEvictedRequestBlockedOnAZeroWindowEndsAtOnce(t *testing.T) {
	e := start(t, options{maxRequests: 2, maxPerSession: 1, maxRequestsPerPrincipal: 1, queueWait: 2 * time.Second,
		evictAfter: time.Second, sharedSources: true})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onboarding/api/redeem/big" {
			chunk := make([]byte, 32<<10)
			for range 4096 { // ignores the context, as io.Copy of a file does
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	ended := make(chan uint32, 4)
	zeroWindowClient(t, e, "127.0.0.2", "/onboarding/api/redeem/big", 1, ended)
	time.Sleep(3 * time.Second) // stalled on its client for the eviction window
	began := time.Now()
	if code := e.getFrom("127.0.0.3", "/onboarding/api/redeem/x"); code != http.StatusNoContent {
		t.Fatalf("the waiter got %d after %s", code, time.Since(began).Round(time.Millisecond))
	}
	if took := time.Since(began); took > 1500*time.Millisecond {
		t.Fatalf("the waiter took %s", took)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the evicted request's stream was not ended within 1 s of the eviction")
	}
}

// The same over HTTP/1.1: a client that reads one byte and stops.
func TestAnEvictedPlaceFreesAtOnceOverHTTP1(t *testing.T) {
	e := start(t, options{maxRequests: 2, maxPerSession: 1, maxRequestsPerPrincipal: 1, queueWait: 2 * time.Second,
		evictAfter: time.Second, sharedSources: true})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onboarding/api/redeem/big" {
			chunk := make([]byte, 32<<10)
			for range 4096 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	go func() {
		h1 := &http.Client{Transport: &http.Transport{DialContext: e.dialFrom(""), TLSClientConfig: &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost},
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}}
		res, err := h1.Get(e.publicURL + "/onboarding/api/redeem/big")
		if err == nil {
			_, _ = res.Body.Read(make([]byte, 1))
			time.Sleep(20 * time.Second)
			res.Body.Close()
		}
	}()
	// The socket buffers took megabytes at first; the moved bytes decay
	// with the 1 s window until the request counts as stalled.
	time.Sleep(8 * time.Second)
	for i := range 2 {
		began := time.Now()
		if code := e.getFrom("127.0.0.3", "/onboarding/api/redeem/x"); code != http.StatusNoContent {
			t.Fatalf("waiter %d got %d after %s", i, code, time.Since(began).Round(time.Millisecond))
		}
		if took := time.Since(began); took > 1500*time.Millisecond {
			t.Fatalf("waiter %d took %s", i, took)
		}
	}
}

// pollService answers .../poll after 60 s (or when the request ends) and
// everything else at once.
var pollService = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/poll") {
		select {
		case <-time.After(60 * time.Second):
		case <-r.Context().Done():
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
})

func threeApps(t *testing.T, h http.Handler) *env {
	e := start(t, options{claims: []claims.Claim{
		{Principal: onboarding, Prefix: "/onboarding/api/redeem"},
		{Principal: githost, Prefix: "/githost/public"},
		{Principal: "application:third", Prefix: "/third"},
	}})
	for _, app := range []struct{ name, prefix string }{{"qits-onboarding-service", "/onboarding/api/redeem"}, {"qits-onboarding-service", "/onboarding/api/redeem"},
		{"qits-githost-goservice", "/githost/public"}, {"qits-githost-goservice", "/githost/public"}, {"third", "/third"}} {
		c := e.dial(t, app.name)
		c.Serve(h)
		mustClaim(t, c, app.prefix)
	}
	return e
}

// honestServed asks each of the three applications once from a source
// that holds nothing and tells what it got.
func honestServed(e *env, from string, want int) (string, bool) {
	ok := true
	var got []string
	for _, p := range []string{"/onboarding/api/redeem/x", "/githost/public/x", "/third/x"} {
		began := time.Now()
		code := e.getFrom(from, p)
		got = append(got, fmt.Sprintf("%s %d after %s", p, code, time.Since(began).Round(time.Millisecond)))
		ok = ok && code == want
	}
	return strings.Join(got, "; "), ok
}

// A client cannot switch off eviction by its method: a POST whose answer
// it never reads (no window) is ended for a waiter like a GET.
func TestAPostWhoseAnswerIsNeverReadIsEnded(t *testing.T) {
	e := start(t, options{maxRequests: 2, maxPerSession: 1, maxRequestsPerPrincipal: 1, queueWait: 2 * time.Second,
		evictAfter: time.Second, sharedSources: true})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onboarding/api/redeem/big" {
			chunk := make([]byte, 32<<10)
			for range 4096 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	ended := make(chan uint32, 4)
	zeroWindowMethod(t, e, "127.0.0.2", "POST", "/onboarding/api/redeem/big", 1, ended)
	time.Sleep(3 * time.Second)
	if code := e.getFrom("127.0.0.3", "/onboarding/api/redeem/x"); code != http.StatusNoContent {
		t.Fatalf("the waiter got %d", code)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the POST was not ended")
	}
}

// Methods other than GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE are
// answered 405 at the front, forwarded nowhere.
func TestOtherMethodsAreRefused(t *testing.T) {
	e := start(t, options{})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("x"))
	mustClaim(t, c, "/onboarding/api/redeem")
	for _, m := range []string{"TRACE", "PROPFIND", "FOO"} {
		req, _ := http.NewRequest(m, e.publicURL+"/onboarding/api/redeem", nil)
		res, err := e.public.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s: %d, want 405", m, res.StatusCode)
		}
	}
}
