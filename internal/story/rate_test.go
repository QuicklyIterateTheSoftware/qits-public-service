package story_test

import (
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

// One address sends requests faster than 50 per second past a burst of
// 100: the rest answer 429, forwarded nowhere. Another address is served.
func TestOneAddressIsRateLimited(t *testing.T) {
	e := start(t, options{})
	var served atomic.Int64
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	cl := fromClient(e, "127.0.0.20")
	codes := map[int]int{}
	for range 200 {
		res, err := cl.Get(e.publicURL + "/onboarding/api/redeem/x")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		codes[res.StatusCode]++
	}
	if codes[http.StatusTooManyRequests] < 50 || int(served.Load()) != codes[http.StatusNoContent] {
		t.Fatalf("200 fast requests of one address: %v, %d served", codes, served.Load())
	}
	if code := e.getFrom("127.0.0.21", "/onboarding/api/redeem/x"); code != http.StatusNoContent {
		t.Fatalf("another address got %d", code)
	}
}
