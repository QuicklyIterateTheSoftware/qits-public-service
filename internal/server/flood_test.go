package server_test

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
)

// capture keeps what a TLS client writes first: its ClientHello.
type capture struct {
	net.Conn
	out chan []byte
}

func (c *capture) Write(p []byte) (int, error) {
	c.out <- append([]byte(nil), p...)
	return len(p), nil
}
func (c *capture) Read([]byte) (int, error) { select {} }

// flood sends hello on new connections from 127.0.0.1 at rate per second
// until the returned stop is called, and reads nothing it gets back.
// clientSockets caps the sockets the flood clients of one test binary
// hold at once, each with its goroutine, so a flood fits the test's memory
// (the suite runs under a 4 GB limit; under -race a goroutine costs about
// 0.7 MB). A dial past it is skipped and not counted.
var clientSockets = make(chan struct{}, 1500)

func takeSocket() bool {
	select {
	case clientSockets <- struct{}{}:
		return true
	default:
		return false
	}
}

func giveSocket() { <-clientSockets }

// readUntil reads c until it fails, end passes or done closes, polling
// done every 100 ms, so no client lingers in a read after the test.
func readUntil(c net.Conn, end time.Time, done chan struct{}) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-done:
			return
		default:
		}
		next := time.Now().Add(100 * time.Millisecond)
		if next.After(end) {
			next = end
		}
		_ = c.SetReadDeadline(next)
		_, err := c.Read(buf)
		var ne net.Error
		if err != nil && !(errors.As(err, &ne) && ne.Timeout() && time.Now().Before(end)) {
			return
		}
	}
}

// floodRate is the ClientHellos per second of a flood here: 6000, as the
// reviews measured; under -race 2000, since at 6000 the suite held more
// than the 4 GB a test run may use. 2000 still fills every cap within a
// second, but turns the places over slowly enough that the fairness tests
// pass even without the fixes (the unit tests in pending_test.go fail
// without them at any rate).
var floodRate = map[bool]int{false: 6000, true: 2000}[raceBuild]

func flood(t *testing.T, addr string, hello []byte, rate int) (stop func() int64) {
	t.Helper()
	done := make(chan struct{})
	var sent atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(time.Second / time.Duration(rate/10))
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			for range 10 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if !takeSocket() {
						return
					}
					defer giveSocket()
					c, err := net.Dial("tcp", addr)
					resetOnClose(c, err)
					if err != nil {
						return
					}
					defer c.Close()
					_, _ = c.Write(hello)
					sent.Add(1)
					readUntil(c, time.Now().Add(11*time.Second), done)
				}()
			}
		}
	}()
	time.Sleep(time.Second)
	return func() int64 { close(done); wg.Wait(); return sent.Load() }
}

func helloOf(protos ...string) []byte {
	c := &capture{out: make(chan []byte, 1)}
	go tls.Client(c, &tls.Config{ServerName: "public.qits.example.test", NextProtos: protos}).Handshake()
	return <-c.out
}

// Sixth review, finding 5: one address sending whole ClientHellos at
// 3000/s shed 13 of 20 honest handshakes of another client. Past
// MaxHandshakesPerSource only the flooding source's own are closed. (From
// the review: the honest client here has its own address, 127.0.0.2.)
func TestAHelloFloodFromOneAddressShedsOnlyItsOwn(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
	})
	stop := flood(t, e.addr, helloOf("h2", "http/1.1"), floodRate)
	ok, tries := 0, 20
	for range tries {
		d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
		raw, err := d.Dial("tcp", e.addr)
		if err != nil {
			continue
		}
		c := tls.Client(slowReader{raw, 30 * time.Millisecond}, &tls.Config{RootCAs: e.public.Pool(),
			ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if c.Handshake() == nil {
			// The server's side must have survived too: one byte back proves it.
			_, _ = c.Write([]byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n"))
			if n, _ := c.Read(make([]byte, 1)); n == 1 {
				ok++
			}
		}
		raw.Close()
	}
	sent := stop()
	t.Logf("flood of %d ClientHellos at %d/s: honest handshakes %d of %d", sent, floodRate, ok, tries)
	if ok != tries {
		t.Errorf("honest handshakes %d of %d", ok, tries)
	}
}

// registersSlowly registers from a chosen local address with d before each
// read: a far service, whose registration waits a while for its
// certificate.
func registersSlowly(e *limitedEnv, from string, d time.Duration) bool {
	dl := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	raw, err := dl.Dial("tcp", e.addr)
	if err != nil {
		return false
	}
	defer raw.Close()
	c := tls.Client(slowReader{raw, d}, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
		NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "registered\n"
}

// The same for registrations: one address sending registration
// ClientHellos and never its certificate sheds only its own waiting ones.
func TestARegistrationFloodFromOneAddressShedsOnlyItsOwn(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
	})
	stop := flood(t, e.addr, helloOf("qits-public/1"), floodRate)
	ok, tries := 0, 20
	for range tries {
		if registersSlowly(e, "127.0.0.2", 30*time.Millisecond) {
			ok++
		}
	}
	sent := stop()
	t.Logf("flood of %d registration ClientHellos at %d/s: honest registrations %d of %d", sent, floodRate, ok, tries)
	if ok != tries {
		t.Errorf("honest registrations %d of %d", ok, tries)
	}
}

// Ninth review, finding 2: the flooder shares the honest services' address
// (one node). Closing that source's oldest closed every honest
// registration slower than the flood's turnover (64 places at 6000 a
// second: 11 ms) before its certificate came: 0 of 20. Now half the
// source's places are a reserve, each kept for WaitProtected, and a new
// registration takes one only when one is free or its holder waited that
// long. So a slow registration gets one with its share of the arrivals
// (32 places per 500 ms against 6000 a second: about 1 in 94), and keeps
// it until its certificate comes.
//
// The test controls time and order instead of measuring that share: with
// a live flood one slow try in 94 gets through, and a run of 30 s failed
// when none of its 240 tries did (qits-4023). Here the reserve's clock
// stands still, the flood comes one ClientHello after the other (each
// awaited by the server before the next), and each slow registration
// waits, its ServerHello read, until the test lets it send its
// certificate. Under the cap of 64 per source:
//   - one that comes while no reserve place is free lands among the rest,
//     and a flood of 64 more closes it (the test can fail);
//   - one that comes when a reserve place waited WaitProtected takes it,
//     and a flood of 4 times the cap does not close it.
func TestARegistrationFloodFromTheSameAddressLocksNoneOut(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
		f.CertTimeout = 30 * time.Second // the slow ones wait on the test, not on the clock
	})
	var mu sync.Mutex
	now := time.Now()
	server.SetClock(e.front, func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	hello := helloOf("qits-public/1")
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	// flood sends n registration ClientHellos from 127.0.0.1, one at a
	// time: the server's first answer (or its close) shows it awaited one.
	flood := func(n int) {
		t.Helper()
		for range n {
			c, err := net.Dial("tcp", e.addr)
			resetOnClose(c, err)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, c)
			if _, err := c.Write(hello); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err != nil && !errors.Is(err, io.EOF) && !isReset(err) {
				t.Fatal(err)
			}
		}
	}
	// slow starts a registration from 127.0.0.1 that stops after the
	// server's first flight until release closes; it returns once the
	// server awaited it, and later whether it registered.
	slow := func(release chan struct{}) (registered chan bool) {
		t.Helper()
		raw, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, raw)
		g := &gatedConn{Conn: raw, reached: make(chan struct{}), release: release}
		registered = make(chan bool, 1)
		go func() {
			c := tls.Client(g, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
				NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			line, err := bufio.NewReader(c).ReadString('\n')
			registered <- err == nil && line == "registered\n"
		}()
		select {
		case <-g.reached:
		case <-time.After(10 * time.Second):
			t.Fatal("the server did not answer the slow registration's ClientHello")
		}
		return registered
	}

	release := make(chan struct{})
	flood(64) // the reserve (32) and the rest (32), none of them stale
	unprotected := slow(release)
	flood(64)
	advance(server.WaitProtected) // every reserve place is stale now
	protected := slow(release)
	flood(4 * 64)
	close(release)
	shed := e.counts.Take().HandshakesShed
	t.Logf("flood of %d registration ClientHellos from the same address closed %d", 64+64+4*64, shed)
	if <-unprotected {
		t.Error("a slow registration without a reserve place survived a flood of 64: the test proves nothing")
	}
	if !<-protected {
		t.Error("a slow registration in a reserve place was closed by a flood from its own address")
	}
}

// gatedConn closes reached after the first read and returns from it only
// when release closes: a client that waits after the server's first flight.
type gatedConn struct {
	net.Conn
	once             sync.Once
	reached, release chan struct{}
}

func (g *gatedConn) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	g.once.Do(func() { close(g.reached); <-g.release })
	return n, err
}

func isReset(err error) bool { return errors.Is(err, syscall.ECONNRESET) }
