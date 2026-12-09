package story_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func fromClient(e *env, from string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext:     (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}).DialContext,
		TLSClientConfig: &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost},
	}}
}

// After any mix of cancelled, evicted, timed-out and normal requests, every
// forwarding place comes back and the goroutines return to their count
// before. A place that the end of a request does not give back is lost for
// good: its address, session and application hold one place less.
func TestEveryPlaceAndGoroutineComesBack(t *testing.T) {
	rounds := 3
	if testing.Short() {
		rounds = 1
	}
	for round := range rounds {
		e := start(t, options{maxRequests: 24, maxPerSession: 12, maxRequestsPerPrincipal: 12, maxPerSource: 8,
			evictAfter: 300 * time.Millisecond, responseHeaderTimeout: 400 * time.Millisecond, queueWait: 200 * time.Millisecond})
		svc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/slow"): // the answer's headers time out
				select {
				case <-time.After(time.Second):
				case <-r.Context().Done():
				}
				return
			case strings.HasSuffix(r.URL.Path, "/stream"):
				chunk := bytes.Repeat([]byte("y"), 16<<10)
				for range 64 {
					if _, err := w.Write(chunk); err != nil {
						return
					}
					w.(http.Flusher).Flush()
					time.Sleep(2 * time.Millisecond)
				}
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			time.Sleep(time.Duration(rand.Intn(20)) * time.Millisecond)
			_, _ = w.Write(bytes.Repeat([]byte("y"), rand.Intn(600<<10)))
		})
		for _, app := range []struct{ name, prefix string }{{"qits-onboarding-service", "/onboarding/api/redeem"}, {"qits-githost-goservice", "/githost/public"}} {
			c := e.dial(t, app.name)
			c.Serve(svc)
			mustClaim(t, c, app.prefix)
		}
		time.Sleep(200 * time.Millisecond)
		runtime.GC()
		before := runtime.NumGoroutine()
		ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
		var wg sync.WaitGroup
		var clients []*http.Client
		paths := []string{"/onboarding/api/redeem/x", "/githost/public/x", "/githost/public/stream", "/onboarding/api/redeem/slow"}
		for i := range 12 {
			cl := fromClient(e, fmt.Sprintf("127.0.6.%d", 1+i%6))
			clients = append(clients, cl)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; ctx.Err() == nil; n++ {
					rctx, cancel := context.WithTimeout(ctx, time.Duration(1+rand.Intn(80))*time.Millisecond)
					if n%5 == 0 {
						cancel()
						rctx, cancel = context.WithCancel(ctx) // a normal request
					}
					req, _ := http.NewRequestWithContext(rctx, "POST", e.publicURL+paths[(i+n)%len(paths)], bytes.NewReader(make([]byte, rand.Intn(64<<10))))
					if res, err := cl.Do(req); err == nil {
						if n%7 == 0 {
							time.Sleep(400 * time.Millisecond) // stalls on the answer: evictable
						}
						_, _ = io.CopyN(io.Discard, res.Body, int64(rand.Intn(300<<10)))
						res.Body.Close()
					}
					cancel()
				}
			}()
		}
		wg.Wait()
		stop()
		for _, cl := range clients {
			cl.CloseIdleConnections()
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			runtime.GC()
			inUse, now := e.handler.InUse(), runtime.NumGoroutine()
			if inUse == 0 && now <= before+4 {
				break
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				n := runtime.Stack(buf, true)
				t.Fatalf("round %d: %d places still in use; goroutines %d, before %d\n%s", round, inUse, now, before, buf[:min(n, 20000)])
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}
