package story_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/claims"
)

// counting wraps h and counts the requests running in it.
func counting(h http.Handler, running *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		running.Add(1)
		defer running.Add(-1)
		h.ServeHTTP(w, r)
	})
}

// oneReplica starts a host with one application of one replica (one
// session, 16 places) serving pollService.
func oneReplica(t *testing.T, running *atomic.Int32) *env {
	e := start(t, options{claims: []claims.Claim{{Principal: "application:third", Prefix: "/third"}}, queueWait: 500 * time.Millisecond})
	c := e.dial(t, "third")
	c.Serve(counting(pollService, running))
	mustClaim(t, c, "/third")
	return e
}

// One address holds at most a quarter of a session's places (4 of 16):
// two addresses with 8 long polls each hold 8, and others get in. Nothing
// running is ended for them.
func TestTwoAddressesCannotHoldAOneReplicaApplication(t *testing.T) {
	var running atomic.Int32
	e := oneReplica(t, &running)
	for i := range 2 {
		for range 8 {
			go e.getFrom(fmt.Sprintf("127.0.0.%d", 10+i), "/third/poll")
		}
	}
	time.Sleep(1500 * time.Millisecond)
	if n := running.Load(); n != 8 {
		t.Fatalf("two addresses hold %d places of the session, want 2 × 4", n)
	}
	for k := range 3 {
		if code := e.getFrom(fmt.Sprintf("127.0.0.%d", 50+k), "/third/x"); code != http.StatusNoContent {
			t.Fatalf("honest address %d got %d", k, code)
		}
	}
	if n := running.Load(); n != 8 {
		t.Fatalf("%d long polls run after the honest requests, want all 8", n)
	}
}

// The proportionality that stays: four addresses hold a one-replica
// application (4 × 4 = 16 places), and a fifth waits, then gets 503. No
// healthy request is ended for it. Beyond this the answer is upstream
// DDoS protection.
func TestFourAddressesHoldAOneReplicaApplication(t *testing.T) {
	var running atomic.Int32
	e := oneReplica(t, &running)
	for i := range 4 {
		for range 8 {
			go e.getFrom(fmt.Sprintf("127.0.0.%d", 10+i), "/third/poll")
		}
	}
	time.Sleep(1500 * time.Millisecond)
	if code := e.getFrom("127.0.0.50", "/third/x"); code != http.StatusServiceUnavailable {
		t.Fatalf("a fifth address got %d, want 503", code)
	}
	if n := running.Load(); n != 16 {
		t.Fatalf("%d long polls run, want 16", n)
	}
}

// A POST the service has received in full is never ended for a waiting
// request while it waits for its service: here an office (one address) has
// six running under ordinary load, and a new visitor arrives at a full host.
func TestAPostTheServiceReceivedIsNeverEndedForAWaiter(t *testing.T) {
	e := start(t, options{claims: []claims.Claim{
		{Principal: onboarding, Prefix: "/onboarding/api/redeem"},
		{Principal: githost, Prefix: "/githost/public"},
		{Principal: "application:third", Prefix: "/third"},
	}, queueWait: 500 * time.Millisecond, evictAfter: 300 * time.Millisecond})
	var acted atomic.Int64
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			acted.Add(1)
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		pollService(w, r)
	})
	for _, app := range []struct{ name, prefix string }{
		{"qits-onboarding-service", "/onboarding/api/redeem"}, {"qits-onboarding-service", "/onboarding/api/redeem"},
		{"qits-githost-goservice", "/githost/public"}, {"qits-githost-goservice", "/githost/public"},
		{"third", "/third"}, {"third", "/third"},
	} {
		c := e.dial(t, app.name)
		c.Serve(h)
		mustClaim(t, c, app.prefix)
	}
	office := fromClient(e, "127.0.0.9")
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := office.Post(e.publicURL+"/onboarding/api/redeem/pay", "text/plain", strings.NewReader("pay"))
			code := 0
			if err == nil {
				code = res.StatusCode
				res.Body.Close()
			}
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}()
	}
	time.Sleep(300 * time.Millisecond)
	for i := range 29 {
		p := "/githost/public/poll"
		if i%2 == 1 {
			p = "/third/poll"
		}
		for range 2 {
			go e.getFrom(fmt.Sprintf("127.0.1.%d", 1+i), p)
		}
	}
	time.Sleep(time.Second)
	for k := range 3 {
		_ = e.getFrom(fmt.Sprintf("127.0.3.%d", 1+k), "/onboarding/api/redeem/x")
	}
	wg.Wait()
	if codes[http.StatusCreated] != 6 {
		t.Fatalf("office POSTs: %v; the service acted on %d", codes, acted.Load())
	}
}
