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

// A reconnect flood with no grant (each session claims a prefix the table
// does not give) stays bounded in log volume: registrations of one
// application are limited per time, and short sessions with no grant are
// summarised.
func TestAReconnectFloodWithoutGrantsIsBounded(t *testing.T) {
	cw := &countWriter{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(cw, nil))})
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
				_, _ = c.Claim("/githost/public")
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
}

// A reconnect loop that is granted each time: the registration limit
// bounds it, and every session that held a grant leaves its own record.
func TestAReconnectLoopWithGrantsIsBoundedAndRecorded(t *testing.T) {
	cw := &countWriter{}
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(io.MultiWriter(cw, lines), nil))})
	cert := e.anchors.Application(t, envName, "qits-onboarding-service")
	l0 := cw.lines.Load()
	began := time.Now()
	var wg sync.WaitGroup
	var granted atomic.Int64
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
				if m, err := c.Claim("/onboarding/api/redeem"); err == nil && m.Op == "claimed" {
					granted.Add(1)
				}
				c.Session.Close()
			}
		}()
	}
	wg.Wait()
	deadline := time.Now().Add(3 * time.Second)
	for int64(len(lines.events("session-end"))) < granted.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	ends := lines.events("session-end")
	if int64(len(ends)) != granted.Load() {
		t.Fatalf("%d granted sessions left %d session-end lines", granted.Load(), len(ends))
	}
	for _, l := range ends {
		if l["session"] == nil || l["serial"] == nil || l["instance"] != "task-1" || l["service"] == nil {
			t.Fatalf("a short granted session's record lacks a field: %v", l)
		}
	}
	// 32 at once, then one per second: about 35 sessions, two lines each at
	// most, plus refusals logged once per 10 s.
	if got := cw.lines.Load() - l0; got > 80 {
		t.Fatalf("%d granted reconnects in 2 s wrote %d log lines", granted.Load(), got)
	}
}

// A second task of the same application that takes a prefix right after
// an identical claim is logged as registered and as a hand-over.
func TestATakeOverRightAfterAnIdenticalClaimIsLogged(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	a := e.dialAs(t, "qits-githost-goservice", "task-a")
	a.Serve(echo("a"))
	mustClaim(t, a, "/githost/public")
	// The same claim from another task, same instance word: another
	// certificate, so another serial.
	b := e.dialAs(t, "qits-githost-goservice", "task-a")
	b.Serve(echo("b"))
	mustClaim(t, b, "/githost/public")
	reg := lines.events("registered")
	if len(reg) != 2 || reg[0]["serial"] == reg[1]["serial"] {
		t.Fatalf("the second task's identical claim was not recorded: %v", reg)
	}
	c := e.dialAs(t, "qits-githost-goservice", "task-c")
	c.Serve(echo("c"))
	mustClaim(t, c, "/githost/public")
	if h := lines.events("handover"); len(h) != 1 || h[0]["to"] != "task-c" {
		t.Fatalf("hand-over lines: %v", h)
	}
}

// A task that churns its claim's instance label and redials, while another
// task holds the prefix: only a change of the prefixes or of the
// certificate is logged as a claim or a hand-over; label changes go under
// the session's limiter. The steady rate stays low.
func TestLabelChurnDoesNotFloodTheLog(t *testing.T) {
	cw := &countWriter{}
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(io.MultiWriter(cw, lines), nil))})
	keep := e.dialAs(t, "qits-onboarding-service", "honest")
	mustClaim(t, keep, "/onboarding/api/redeem")
	cert := e.anchors.Application(t, envName, "qits-onboarding-service")
	began := time.Now()
	var mark int64
	for n := 0; time.Since(began) < 6*time.Second; n++ {
		if mark == 0 && time.Since(began) >= 2*time.Second {
			mark = cw.lines.Load()
		}
		c, err := testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: cert, Roots: e.publicCA.Pool(), ServerName: publicHost, Instance: fmt.Sprintf("x%d", n)})
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		for k := range 12 {
			if m, err := c.ClaimAs(fmt.Sprintf("i%d-%d", n, k), "/onboarding/api/redeem"); err != nil || m.Op != "claimed" {
				break
			}
		}
		_ = c.Session.Close()
	}
	steady := cw.lines.Load() - mark
	if steady > 16 {
		t.Fatalf("label churn wrote %d lines in 4 s of steady state", steady)
	}
	if n := len(lines.events("handover")); n != 1 {
		t.Fatalf("%d hand-over lines for one pair of certificates", n)
	}
}
