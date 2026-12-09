package story_test

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

// A session forwards at most 100 requests per second past a burst of 100;
// more wait for their turn (up to the queue wait) instead of failing.
func TestASessionsForwardingRateQueues(t *testing.T) {
	e := start(t, options{queueWait: 2 * time.Second})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	mustClaim(t, c, "/onboarding/api/redeem")
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	began := time.Now()
	for i := range 4 {
		cl := fromClient(e, fmt.Sprintf("127.0.0.%d", 30+i))
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 11 { // 4 × 4 × 11 = 176 requests, 44 per address
					res, err := cl.Get(e.publicURL + "/onboarding/api/redeem/x")
					code := 0
					if err == nil {
						_, _ = io.Copy(io.Discard, res.Body)
						res.Body.Close()
						code = res.StatusCode
					}
					mu.Lock()
					codes[code]++
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	took := time.Since(began)
	if codes[http.StatusNoContent] != 176 {
		t.Fatalf("codes %v", codes)
	}
	if took < 600*time.Millisecond {
		t.Fatalf("176 requests on one session took %s: no forwarding rate", took)
	}
}
