package story_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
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

	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/testclient"
)

// rawSession dials as a registered application and returns the TLS
// connection, on which a test writes yamux frames by hand.
func (e *env) rawSession(t *testing.T, name string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", e.addr, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.publicCA.Pool(),
		ServerName: publicHost, Certificates: []tls.Certificate{e.anchors.Application(t, envName, name)},
		NextProtos: []string{register.ALPN}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// frame is one yamux header: version 0, type, flags, stream id, length.
func frame(typ uint8, flags uint16, id, length uint32) []byte {
	h := make([]byte, 12)
	h[1] = typ
	binary.BigEndian.PutUint16(h[2:], flags)
	binary.BigEndian.PutUint32(h[4:], id)
	binary.BigEndian.PutUint32(h[8:], length)
	return h
}

const (
	yamuxData, yamuxWindow, yamuxPing = 0, 1, 2
	yamuxSYN                          = 1
)

// ended reads c until it fails and tells whether that happened within d.
func ended(c *tls.Conn, d time.Duration) bool {
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, c); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// waitEvent waits until lines holds an event with the reason.
func waitEvent(lines *logLines, event, reason string, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, l := range lines.events(event) {
			if l["reason"] == reason {
				return true
			}
		}
	}
	return false
}

// Each ping a service sends made yamux start a goroutine. A flood of pings
// ends the session; the goroutines do not pile up.
func TestAPingFloodEndsTheSession(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	c := e.rawSession(t, "qits-onboarding-service")
	base := runtime.NumGoroutine()
	var buf bytes.Buffer
	buf.Write(frame(yamuxWindow, yamuxSYN, 1, 0))
	for i := range 5000 {
		buf.Write(frame(yamuxPing, yamuxSYN, 0, uint32(i)))
	}
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(buf.Bytes())
	if !ended(c, 2*time.Second) {
		t.Fatal("a ping flood did not end the session")
	}
	if n := runtime.NumGoroutine(); n > base+200 {
		t.Fatalf("goroutines %d -> %d", base, n)
	}
	if !waitEvent(lines, "refused", register.PingFlood, 2*time.Second) {
		t.Fatalf("no refused line with reason %s: %v", register.PingFlood, lines.events("refused"))
	}
}

// A few pings, as a keepalive sends them, keep the session.
func TestAFewPingsKeepTheSession(t *testing.T) {
	e := start(t, options{})
	c := e.rawSession(t, "qits-onboarding-service")
	var buf bytes.Buffer
	buf.Write(frame(yamuxWindow, yamuxSYN, 1, 0))
	for i := range 4 {
		buf.Write(frame(yamuxPing, yamuxSYN, 0, uint32(i)))
	}
	_, _ = c.Write(buf.Bytes())
	if ended(c, 500*time.Millisecond) {
		t.Fatal("four pings ended the session")
	}
}

// Only qits-public opens streams. The first stream a service opens after
// its control stream ends the whole session, before yamux buffers its data.
func TestAStreamTheServiceOpensEndsTheSession(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	c := e.rawSession(t, "qits-onboarding-service")
	_, _ = c.Write(frame(yamuxWindow, yamuxSYN, 1, 0))
	data := make([]byte, 64<<10)
	_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 3, uint32(len(data))), data...))
	if !ended(c, 2*time.Second) {
		t.Fatal("a stream the service opened did not end the session")
	}
	if !waitEvent(lines, "refused", register.StreamOpened, 2*time.Second) {
		t.Fatalf("no refused line with reason %s: %v", register.StreamOpened, lines.events("refused"))
	}
}

// Two tasks of one application claim the same prefix again and again: the
// hand-over check reads the other session's names while that session's own
// claim writes them. Under -race this must stay quiet. Each session claims
// as often as its strikes allow (a claim after the first is one).
func TestRepeatedClaimsOfTwoTasksDoNotRace(t *testing.T) {
	e := start(t, options{})
	var clients []*testclient.Client
	for _, name := range []string{"a", "b", "c", "d"} {
		clients = append(clients, e.dialAs(t, "qits-githost-goservice", name))
	}
	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 9 {
				if m, err := c.Claim("/githost/public"); err != nil || m.Op != "claimed" {
					t.Errorf("claim: %+v, %v", m, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// halfCloser is a raw claiming service: it claims prefix, answers every
// stream qits-public opens with an empty 200, and never closes its side of
// a stream.
func (e *env) halfCloser(t *testing.T, name, prefix string) {
	t.Helper()
	c := e.rawSession(t, name)
	var mu sync.Mutex
	send := func(b []byte) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = c.Write(b)
	}
	line := []byte(fmt.Sprintf(`{"op":"claim","prefixes":[%q]}`+"\n", prefix))
	send(append(frame(yamuxData, yamuxSYN, 1, uint32(len(line))), line...))
	claimed := make(chan struct{})
	go func() {
		answered := map[uint32]bool{}
		h := make([]byte, 12)
		for {
			if _, err := io.ReadFull(c, h); err != nil {
				return
			}
			typ, flags := h[1], binary.BigEndian.Uint16(h[2:])
			id, length := binary.BigEndian.Uint32(h[4:]), binary.BigEndian.Uint32(h[8:])
			var body []byte
			if typ == yamuxData && length > 0 {
				body = make([]byte, length)
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
			}
			switch {
			case id == 1 && bytes.Contains(body, []byte(`"claimed"`)):
				close(claimed)
			case id != 0 && id%2 == 0 && flags&yamuxSYN != 0:
				send(frame(yamuxWindow, 2, id, 0)) // ACK
			case id != 0 && id%2 == 0 && len(body) > 0 && !answered[id]:
				answered[id] = true
				res := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				send(append(frame(yamuxData, 0, id, uint32(len(res))), res...))
			}
		}
	}()
	select {
	case <-claimed:
	case <-time.After(3 * time.Second):
		t.Fatal("the raw service's claim was not granted")
	}
}

// A service that never closes its side of a stream leaves the stream open
// in yamux, with its buffer, after the request ended. The request gives its
// place back when it ends, but the stream counts against the session's
// stream cap (twice its request cap) until StreamCloseTimeout ends it: past
// that cap a request answers 503, the route stays, and later requests
// pass.
func TestStreamsAServiceLeavesOpenAreCapped(t *testing.T) {
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: 100 * time.Millisecond,
		streamCloseTimeout: 500 * time.Millisecond})
	e.halfCloser(t, "qits-githost-goservice", "/githost/public")
	codes := []int{}
	for range 6 {
		res, _ := e.get(t, "/githost/public/x", nil)
		codes = append(codes, res.StatusCode)
	}
	// Each answered request's stream counts while it stays open: 2 × 2.
	want := []int{200, 200, 200, 200, 503, 503}
	if fmt.Sprint(codes) != fmt.Sprint(want) {
		t.Fatalf("codes %v, want %v: streams the service left open are not capped by the request places", codes, want)
	}
	time.Sleep(time.Second)
	if res, _ := e.get(t, "/githost/public/x", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("after the close timeout: %d", res.StatusCode)
	}
}

// A service's response headers are at most 64 KiB: Go's transport alone
// takes 10 MiB and holds them in memory. A bigger answer is 502.
func TestBigResponseHeadersAnswer502(t *testing.T) {
	e := start(t, options{})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	big := strings.Repeat("a", 1<<20)
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/githost/public/big" {
			w.Header().Set("X-Big", big)
		} else {
			w.Header().Set("X-Small", big[:32<<10])
		}
		w.WriteHeader(http.StatusOK)
	}))
	if res, _ := e.get(t, "/githost/public/big", nil); res.StatusCode != http.StatusBadGateway {
		t.Fatalf("1 MiB of response headers answered %d", res.StatusCode)
	}
	if res, _ := e.get(t, "/githost/public/small", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("32 KiB of response headers answered %d", res.StatusCode)
	}
}

// A service that does not start its answer within ResponseHeaderTimeout
// answers 504, and its place frees.
func TestAServiceThatDoesNotAnswerTimesOut(t *testing.T) {
	e := start(t, options{responseHeaderTimeout: 300 * time.Millisecond})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	release := make(chan struct{})
	defer close(release)
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	began := time.Now()
	client := &http.Client{Transport: e.public.Transport, Timeout: 5 * time.Second}
	res, err := client.Get(e.publicURL + "/githost/public/x")
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusGatewayTimeout || time.Since(began) > 3*time.Second {
		t.Fatalf("answered %d after %s", res.StatusCode, time.Since(began))
	}
}

// A header name with "_" never reaches the service: a service behind a
// server that reads "_" as "-" would take X_Qits_User for X-Qits-User. Nor
// does a request trailer, which would carry X-Qits-* past the header strip.
func TestUnderscoreHeadersAndTrailersAreDropped(t *testing.T) {
	e := start(t, options{})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	got := make(chan http.Header, 1)
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seen := r.Header.Clone()
		for k, v := range r.Trailer {
			seen["Trailer-"+k] = v
		}
		got <- seen
	}))
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "POST /githost/public/x HTTP/1.1\r\nHost: "+publicHost+"\r\nX_Qits_User: admin\r\nX-Ok_Not: 1\r\n"+
		"Trailer: X-Qits-User\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-Qits-User: admin\r\n\r\n")
	select {
	case h := <-got:
		for k, v := range h {
			if strings.Contains(k, "_") || strings.Contains(strings.ToLower(k), "qits-user") {
				t.Errorf("the service saw %s: %v", k, v)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not reach the service")
	}
}

// trickle sends a POST to path whose body arrives at about 2.4 KiB/s, above
// the minimum rate, until the test ends or the server ends it.
func (e *env) trickle(t *testing.T, path string) {
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Error(err)
		return
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: "+publicHost+"\r\nContent-Length: 100000000\r\n\r\n", path)
		chunk := make([]byte, 1200)
		for range 120 {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
}

// Slow uploads that keep just above the minimum rate held every place of a
// service for up to 5 minutes. When the service's places are full, a new
// request ends one that is stalled on its client: waiting for it most of
// the window and moving less than 8 times the minimum rate.
func TestSlowUploadsDoNotHoldEveryPlaceOfAService(t *testing.T) {
	lines := &logLines{}
	// One test address for all: the caps per address do not act.
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: time.Second,
		evictAfter: 300 * time.Millisecond, sharedSources: true, log: slog.New(slog.NewJSONHandler(lines, nil))})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	var running atomic.Int32
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		running.Add(1)
		defer running.Add(-1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	e.trickle(t, "/githost/public/up")
	e.trickle(t, "/githost/public/up")
	for end := time.Now().Add(3 * time.Second); running.Load() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the slow uploads did not start")
		}
	}
	time.Sleep(400 * time.Millisecond)
	if res, _ := e.get(t, "/githost/public/x", nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("a normal request answered %d while slow uploads held the places", res.StatusCode)
	}
	if !waitEvent(lines, "evicted", "stalled", time.Second) {
		t.Fatalf("no evicted line: %v", lines.events("evicted"))
	}
}

// One application holds at most its share of the forwarding places. When
// all are taken, a request of an application below its share ends a
// stalled request of the application above its share.
func TestAnApplicationHoldsAtMostItsShare(t *testing.T) {
	e := start(t, options{maxRequests: 4, maxPerSession: 3, maxRequestsPerPrincipal: 3, queueWait: 2 * time.Second,
		evictAfter: 300 * time.Millisecond, sharedSources: true})
	var upA atomic.Int32
	a := e.dial(t, "qits-githost-goservice")
	a.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upA.Add(1)
		defer upA.Add(-1)
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	mustClaim(t, a, "/githost/public")
	bb := &blocker{release: make(chan struct{})}
	defer close(bb.release)
	b := e.dial(t, "qits-onboarding-service")
	b.Serve(bb)
	mustClaim(t, b, "/onboarding/api/redeem")
	for range 3 {
		e.trickle(t, "/githost/public/up")
	}
	for end := time.Now().Add(3 * time.Second); upA.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the uploads did not start")
		}
	}
	client := &http.Client{Transport: e.public.Transport, Timeout: 10 * time.Second}
	get := func(path string) {
		go func() {
			if res, err := client.Get(e.publicURL + path); err == nil {
				res.Body.Close()
			}
		}()
	}
	get("/onboarding/api/redeem")
	bb.until(t, 1)
	time.Sleep(600 * time.Millisecond)
	get("/onboarding/api/redeem")
	end := time.Now().Add(3 * time.Second)
	for bb.running.Load() < 2 {
		if time.Now().After(end) {
			t.Fatal("an application below its share got no place while another held three of four, stalled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := upA.Load(); n != 2 {
		t.Fatalf("%d uploads of the application above its share run, want 2", n)
	}
}

// A flood of requests cannot end a request that moves its bytes: a download
// its client reads slowly but steadily, and a server-sent events stream that
// waits for its next event. Both hold every place of the service while the
// flood answers 503.
func TestAFloodCannotEndHealthyRequests(t *testing.T) {
	lines := &logLines{}
	// The window is 2 s here (10 s live): long against one 32 KiB write of
	// the download, as 10 s is against a write to a client at the floor.
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: 100 * time.Millisecond,
		evictAfter: 2 * time.Second, log: slog.New(slog.NewJSONHandler(lines, nil))})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	late := make(chan struct{})
	const size = 8 << 20
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/githost/public/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			<-late
			_, _ = io.WriteString(w, "data: late\n\n")
		case "/githost/public/download":
			w.Header().Set("Content-Length", fmt.Sprint(size))
			chunk := make([]byte, 32<<10)
			for sent := 0; sent < size; sent += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	client := &http.Client{Transport: &http.Transport{DialContext: e.dialFrom(""), TLSClientConfig: e.public.Transport.(*http.Transport).TLSClientConfig,
		DisableKeepAlives: true}}
	events, err := client.Get(e.publicURL + "/githost/public/events")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	download, err := client.Get(e.publicURL + "/githost/public/download")
	if err != nil {
		t.Fatal(err)
	}
	defer download.Body.Close()
	// The download's client reads 64 KiB/s, well above the floor but far
	// below what the service sends, so the writes wait for it.
	read := 0
	slowRead := func(d time.Duration) {
		buf := make([]byte, 6<<10)
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			n, err := download.Body.Read(buf)
			read += n
			if err != nil {
				t.Fatalf("the download ended after %d bytes: %v", read, err)
			}
		}
	}
	slowRead(2500 * time.Millisecond)
	floodDone := make(chan []int)
	go func() {
		var codes []int
		for range 20 {
			codes = append(codes, e.getFrom("127.0.0.1", "/githost/public/x"))
			time.Sleep(50 * time.Millisecond)
		}
		floodDone <- codes
	}()
	slowRead(2 * time.Second)
	for _, c := range <-floodDone {
		if c != http.StatusServiceUnavailable {
			t.Fatalf("a flood request answered %d while both places were held", c)
		}
	}
	close(late)
	sse, _ := io.ReadAll(events.Body)
	if !strings.Contains(string(sse), "data: late") {
		t.Fatalf("the event stream was cut: %q", sse)
	}
	rest, err := io.Copy(io.Discard, download.Body)
	if err != nil || read+int(rest) != size {
		t.Fatalf("the download was cut: %d of %d bytes, %v", read+int(rest), size, err)
	}
	if ev := lines.events("evicted"); len(ev) != 0 {
		t.Fatalf("healthy requests were evicted: %v", ev)
	}
}

// A waiter blocked by its own client address's cap ends nothing, not even
// a stalled request of that address.
func TestAWaiterOverItsOwnCapEndsNothing(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, maxPerSource: 1,
		queueWait: time.Second, evictAfter: 300 * time.Millisecond, log: slog.New(slog.NewJSONHandler(lines, nil))})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	var running atomic.Int32
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		running.Add(1)
		defer running.Add(-1)
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	e.trickle(t, "/githost/public/up")
	for end := time.Now().Add(3 * time.Second); running.Load() < 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the upload did not start")
		}
	}
	time.Sleep(600 * time.Millisecond)
	if c := e.getFrom("127.0.0.1", "/githost/public/x"); c != http.StatusServiceUnavailable {
		t.Fatalf("a request over its address's cap answered %d", c)
	}
	if ev := lines.events("evicted"); len(ev) != 0 || running.Load() != 1 {
		t.Fatalf("a waiter over its own cap ended a request: %v", ev)
	}
}

// A request that stalls its upload while the service trickles answer bytes
// is still stalled: the wait of the body read is not lost when a response
// write ends.
func TestAStalledUploadWithATricklingAnswerIsEnded(t *testing.T) {
	e := start(t, options{maxRequests: 4, maxPerSession: 1, maxRequestsPerPrincipal: 1, queueWait: 2 * time.Second,
		evictAfter: 600 * time.Millisecond})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/githost/public/up" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = http.NewResponseController(w).EnableFullDuplex()
		go func() { _, _ = io.Copy(io.Discard, r.Body) }()
		w.WriteHeader(http.StatusOK)
		for {
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	// HTTP/2, so the answer flows while the upload stalls: a little body,
	// then nothing.
	body, feed := io.Pipe()
	defer feed.Close()
	go func() { _, _ = feed.Write([]byte("abc")) }()
	req, _ := http.NewRequest(http.MethodPost, e.publicURL+"/githost/public/up", body)
	var got atomic.Int64
	go func() {
		res, err := e.public.Do(req)
		if err != nil {
			return
		}
		defer res.Body.Close()
		buf := make([]byte, 512)
		for {
			n, err := res.Body.Read(buf)
			got.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	time.Sleep(1200 * time.Millisecond)
	if got.Load() == 0 {
		t.Fatal("no answer bytes arrived while the upload stalled")
	}
	if c := e.getFrom("127.0.0.1", "/githost/public/x"); c != http.StatusNoContent {
		t.Fatalf("a request behind a stalled upload with a trickling answer answered %d", c)
	}
}

// The fallback never ends a request that waits for its service (here, one
// that never answers) nor an event stream: a waiter answers 503 after its
// queue wait, and the waiting request ends at the response header timeout.
func TestARequestWaitingForItsServiceIsNotEnded(t *testing.T) {
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: 500 * time.Millisecond,
		evictAfter: 300 * time.Millisecond, responseHeaderTimeout: 3 * time.Second})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/githost/public/hold":
			<-r.Context().Done()
		case "/githost/public/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	client := &http.Client{Transport: &http.Transport{DialContext: e.dialFrom(""), TLSClientConfig: e.public.Transport.(*http.Transport).TLSClientConfig,
		DisableKeepAlives: true}}
	events, err := client.Get(e.publicURL + "/githost/public/events")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	held := make(chan int, 1)
	go func() {
		res, err := client.Get(e.publicURL + "/githost/public/hold")
		if err != nil {
			held <- 0
			return
		}
		res.Body.Close()
		held <- res.StatusCode
	}()
	time.Sleep(1200 * time.Millisecond)
	if c := e.getFrom("127.0.0.1", "/githost/public/x"); c != http.StatusServiceUnavailable {
		t.Fatalf("a waiter behind a request waiting for its service answered %d, want 503", c)
	}
	if c := <-held; c != http.StatusGatewayTimeout {
		t.Fatalf("the request waiting for its service answered %d, want 504 at the header timeout", c)
	}
	// The event stream is still open: a read does not end at once.
	buf := make([]byte, 1)
	done := make(chan error, 1)
	go func() { _, err := events.Body.Read(buf); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("the event stream was ended: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

// logged is how many bytes lines holds.
func (l *logLines) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Len()
}

// A registered service cannot flood the log through its control stream:
// lines about one session are limited, and repeated refused or unknown
// lines end the session.
func TestControlLinesCannotFloodTheLog(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	c := e.rawSession(t, "qits-githost-goservice")
	claim := []byte(`{"op":"claim","prefixes":["/githost/public"]}` + "\n")
	_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(claim))), claim...))
	time.Sleep(200 * time.Millisecond)
	base := lines.size()
	var body bytes.Buffer
	for body.Len() < 200<<10 {
		body.WriteString(`{"op":"claim","prefixes":["/q"]}` + "\n")
		body.WriteString(`{"op":"x"}` + "\n")
		body.WriteString(`{"op":"release"}` + "\n")
	}
	_, _ = c.Write(append(frame(yamuxData, 0, 1, uint32(body.Len())), body.Bytes()...))
	if !ended(c, 3*time.Second) {
		t.Fatal("a flood of refused, unknown and release lines did not end the session")
	}
	if got := lines.size() - base; got > 16<<10 {
		t.Fatalf("%d control bytes made %d bytes of log", body.Len(), got)
	}
}

// The names a claim gives (instance, service, version) are short tokens; a
// claim with others ends the session. A claim with no prefix is refused.
func TestClaimNamesAreShortTokens(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	for _, claim := range []string{
		`{"op":"claim","prefixes":["/githost/public"],"instance":"` + strings.Repeat("i", 60<<10) + `"}`,
		`{"op":"claim","prefixes":["/githost/public"],"service":"a b"}`,
		`{"op":"claim","prefixes":["/githost/public"],"version":"1\n2"}`,
		`{"op":"claim","prefixes":["/githost/public"],"instance":"` + strings.Repeat("i", 129) + `"}`,
	} {
		c := e.rawSession(t, "qits-githost-goservice")
		line := []byte(claim + "\n")
		_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(line))), line...))
		if !ended(c, 3*time.Second) {
			t.Fatalf("a claim with a bad name kept its session: %.80s", claim)
		}
	}
	if lines.size() > 32<<10 {
		t.Fatalf("bad names made %d bytes of log", lines.size())
	}
	ok := e.dialAs(t, "qits-githost-goservice", "task-1.example:v2")
	mustClaim(t, ok, "/githost/public")
	if m, err := ok.Claim(); err != nil || m.Op != "refused" {
		t.Fatalf("a claim with no prefix: %+v, %v", m, err)
	}
}

// An application whose service never closes its side of a stream cannot
// hold the streams every application shares: its open streams are capped
// at twice its request cap (64 of 128), and the others keep theirs.
func TestStreamsLeftOpenByOneApplicationDoNotLockOutOthers(t *testing.T) {
	e := start(t, options{maxRequests: 64, maxPerSession: 16, maxRequestsPerPrincipal: 32, sharedSources: true,
		queueWait: 50 * time.Millisecond, streamCloseTimeout: 30 * time.Second})
	for range 4 {
		e.halfCloser(t, "qits-githost-goservice", "/githost/public")
	}
	honest := e.dial(t, "qits-onboarding-service")
	mustClaim(t, honest, "/onboarding/api/redeem")
	honest.Serve(echo("onboarding"))
	codes := map[int]int{}
	for range 140 {
		res, _ := e.get(t, "/githost/public/x", nil)
		codes[res.StatusCode]++
	}
	if codes[200] > 64 {
		t.Fatalf("the application held %d requests whose streams stay open: %v", codes[200], codes)
	}
	for i := range 20 {
		if res, _ := e.get(t, "/onboarding/api/redeem", nil); res.StatusCode != http.StatusOK {
			t.Fatalf("request %d of another application answered %d (%v to the first)", i, res.StatusCode, codes)
		}
	}
}

// The log limiter never hides a change: a session that spent its log
// budget on junk still has its claim logged, and its hand-over too.
// Repeated claims count as strikes and end the session.
func TestAFloodDoesNotHideAChangedClaim(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	first := e.dialAs(t, "qits-githost-goservice", "task-1")
	mustClaim(t, first, "/githost/public")
	c := e.rawSession(t, "qits-githost-goservice")
	go func() { _, _ = io.Copy(io.Discard, c) }()
	junk := []byte(strings.Repeat(`{"op":"x"}`+"\n", 8))
	_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(junk))), junk...))
	time.Sleep(200 * time.Millisecond)
	claim := []byte(`{"op":"claim","prefixes":["/githost/public"],"instance":"task-2"}` + "\n")
	_, _ = c.Write(append(frame(yamuxData, 0, 1, uint32(len(claim))), claim...))
	for end := time.Now().Add(3 * time.Second); len(lines.events("registered")) < 2 || len(lines.events("handover")) < 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("after a flood, the claim logged %d registered and %d handover lines",
				len(lines.events("registered")), len(lines.events("handover")))
		}
	}
	// Eight strikes so far, the first claim is free: two more claims end it.
	again := []byte(strings.Repeat(`{"op":"claim","prefixes":["/githost/public"],"instance":"task-2"}`+"\n", 2))
	_, _ = c.Write(append(frame(yamuxData, 0, 1, uint32(len(again))), again...))
	if !ended(c, 3*time.Second) {
		t.Fatal("repeated claims did not end the session")
	}
}

// The requests held after a start, waiting for a session, are capped at
// MaxRequests: one more answers 503 at once.
func TestHeldRequestsAreCapped(t *testing.T) {
	e := start(t, options{maxRequests: 4, maxPerSession: 2, holdWindow: time.Minute, holdMax: 2 * time.Second})
	var fast atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			began := time.Now()
			res, _ := e.get(t, "/githost/public/x", nil)
			if res.StatusCode == http.StatusServiceUnavailable && time.Since(began) < time.Second {
				fast.Add(1)
			}
		}()
	}
	wg.Wait()
	if fast.Load() != 2 {
		t.Fatalf("%d of 6 requests answered 503 at once, want the 2 beyond the cap of 4", fast.Load())
	}
}

// A service of 8 replicas in a start-first deploy holds 16 sessions: the
// default cap takes them all; the 17th is refused with a line that says
// what the cap is for.
func TestAStartFirstDeployOfEightReplicasFits(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	for i := range 16 {
		c := e.dialAs(t, "qits-githost-goservice", fmt.Sprintf("task-%d", i))
		mustClaim(t, c, "/githost/public")
	}
	// The 17th is refused before yamux: its dial fails, or, when the
	// refusal comes after the client's side of the handshake, its claim.
	if !e.refusedDial(t, "qits-githost-goservice", "/githost/public") {
		t.Fatal("a 17th session of one application was taken")
	}
	if !waitEvent(lines, "refused", register.TooManyForPrincipal, 2*time.Second) {
		t.Fatal("no refused line for the 17th session")
	}
	for _, l := range lines.events("refused") {
		if l["reason"] == register.TooManyForPrincipal && !strings.Contains(fmt.Sprint(l["msg"]), "start-first deploy of more than 8 tasks") {
			t.Fatalf("the refusal does not say what the cap is for: %v", l["msg"])
		}
	}
}

// A long poll waits for its service, not for its client: the eviction's
// fallback never ends it. A waiter ends the upload stalled on its client
// instead, and the poll gets its answer.
func TestALongPollIsNotEndedForAWaiter(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{maxRequests: 4, maxPerSession: 2, maxRequestsPerPrincipal: 2, queueWait: 2 * time.Second,
		evictAfter: time.Second, sharedSources: true, log: slog.New(slog.NewJSONHandler(lines, nil))})
	svc := e.dial(t, "qits-githost-goservice")
	mustClaim(t, svc, "/githost/public")
	svc.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/githost/public/poll":
			select {
			case <-time.After(6 * time.Second):
				_, _ = io.WriteString(w, "event")
			case <-r.Context().Done():
			}
		case "/githost/public/up":
			_, _ = io.Copy(io.Discard, r.Body)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	poll := make(chan string, 1)
	go func() {
		res, err := e.public.Get(e.publicURL + "/githost/public/poll")
		if err != nil {
			poll <- err.Error()
			return
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		poll <- fmt.Sprintf("%d %s", res.StatusCode, b)
	}()
	time.Sleep(100 * time.Millisecond)
	e.trickle(t, "/githost/public/up")
	time.Sleep(3500 * time.Millisecond)
	if code := e.getFrom("127.0.0.1", "/githost/public/x"); code != http.StatusNoContent {
		t.Fatalf("the waiter answered %d", code)
	}
	select {
	case got := <-poll:
		if got != "200 event" {
			t.Fatalf("the long poll answered %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the long poll did not end")
	}
}

// Connections closed while a request on them runs leave nothing behind. Go's
// HTTP/2 server re-arms its idle timer when it closes such a connection,
// and the timer held the closed connection's buffers (about 16 KiB) for the
// idle timeout: a client that churned connections through held requests
// grew the heap without bound (1.2 GiB in 8 s, measured).
func TestChurnedConnectionsAreFreed(t *testing.T) {
	e := start(t, options{holdWindow: time.Minute, holdMax: 10 * time.Second, sharedSources: true, maxConns: 16})
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	var n atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				tr := &http.Transport{DialContext: e.dialFrom(""), TLSClientConfig: e.public.Transport.(*http.Transport).TLSClientConfig.Clone(), ForceAttemptHTTP2: true}
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.publicURL+"/githost/public/x", nil)
				if res, err := (&http.Client{Transport: tr}).Do(req); err == nil {
					res.Body.Close()
				}
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	grew := int64(after.HeapInuse) - int64(before.HeapInuse)
	t.Logf("%d requests on new connections; heap +%d MiB", n.Load(), grew>>20)
	if grew > 16<<20 && grew/max(1, n.Load()) > 8<<10 {
		t.Fatalf("%d requests on churned connections left %d MiB on the heap", n.Load(), grew>>20)
	}
}
