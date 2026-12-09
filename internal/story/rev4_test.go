package story_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/testclient"
)

// countWriter counts the log's lines and bytes.
type countWriter struct{ lines, bytes atomic.Int64 }

func (c *countWriter) Write(p []byte) (int, error) {
	c.lines.Add(int64(strings.Count(string(p), "\n")))
	c.bytes.Add(int64(len(p)))
	return len(p), nil
}

func heapBytes() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// A service that answers with Set-Cookie headers of ever new names outside
// its prefix: nothing is kept per name, and the log gets one line per
// session, not one per name.
func TestFreshCookieNamesKeepNothingAndLogOnce(t *testing.T) {
	cw := &countWriter{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(cw, nil))})
	c := e.dial(t, "qits-onboarding-service")
	var seq atomic.Int64
	pad := strings.Repeat("x", 240)
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		base := seq.Add(1)
		for i := range 200 {
			w.Header().Add("Set-Cookie", fmt.Sprintf("%s%d_%d=1; Path=/", pad, base, i))
		}
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	before := heapBytes()
	l0 := cw.lines.Load()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 60 {
				res, err := e.public.Get(e.publicURL + "/onboarding/api/redeem")
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
		}()
	}
	wg.Wait()
	grew := heapBytes() - before
	lines := cw.lines.Load() - l0
	if lines > 5 {
		t.Errorf("480 answers with 96000 dropped cookies wrote %d log lines", lines)
	}
	if grew > 8<<20 {
		t.Errorf("96000 dropped cookie names grew the heap by %d MiB", grew>>20)
	}
}

// failingBody sends one byte, then breaks off.
type failingBody struct{ sent bool }

func (b *failingBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		p[0] = 'x'
		return 1, nil
	}
	return 0, fmt.Errorf("client gives up")
}

// An anonymous client whose request bodies break off writes at most one
// log line per 10 s about it; the summary counts every one.
func TestBrokenOffRequestsAreCountedNotLoggedEach(t *testing.T) {
	cw := &countWriter{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(cw, nil))})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	mustClaim(t, c, "/onboarding/api/redeem")
	l0 := cw.lines.Load()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				req, _ := http.NewRequest(http.MethodPost, e.publicURL+"/onboarding/api/redeem", &failingBody{})
				req.ContentLength = 1000
				if res, err := e.public.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					res.Body.Close()
				}
			}
		}()
	}
	wg.Wait()
	if lines := cw.lines.Load() - l0; lines > 3 {
		t.Fatalf("400 broken-off requests wrote %d log lines", lines)
	}
}

// A registered service that reconnects in a loop: registrations of one
// application are limited per time, sessions shorter than 10 s are
// summarised, and an unchanged claim is not logged again. A changed claim
// still is.
func TestAReconnectLoopDoesNotFloodTheLog(t *testing.T) {
	cw := &countWriter{}
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(io.MultiWriter(cw, lines), nil))})
	cert := e.anchors.Application(t, envName, "qits-onboarding-service")
	l0 := cw.lines.Load()
	began := time.Now()
	var wg sync.WaitGroup
	var n atomic.Int64
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Since(began) < 2*time.Second {
				c, err := testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: cert, Roots: e.publicCA.Pool(),
					ServerName: publicHost, Instance: "task-1"})
				if err != nil {
					continue
				}
				_, _ = c.Claim("/onboarding/api/redeem")
				c.Session.Close()
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	if got := cw.lines.Load() - l0; got > 40 {
		t.Fatalf("%d reconnects in 2 s wrote %d log lines", n.Load(), got)
	}
	// A changed claim (another task) is logged even now.
	before := len(lines.events("registered"))
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		other, err := testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: cert, Roots: e.publicCA.Pool(),
			ServerName: publicHost, Instance: "task-2"})
		if err == nil {
			if m, err := other.Claim("/onboarding/api/redeem"); err == nil && m.Op == "claimed" {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatal("a registration after the loop was never taken")
		}
	}
	if len(lines.events("registered")) == before {
		t.Fatal("the changed claim of another task was not logged")
	}
}
