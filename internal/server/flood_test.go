package server_test

import (
	"bufio"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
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
					c, err := net.Dial("tcp", addr)
					if err != nil {
						return
					}
					defer c.Close()
					_, _ = c.Write(hello)
					sent.Add(1)
					_ = c.SetReadDeadline(time.Now().Add(11 * time.Second))
					buf := make([]byte, 4096)
					for {
						select {
						case <-done:
							return
						default:
						}
						if _, err := c.Read(buf); err != nil {
							return
						}
					}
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
	stop := flood(t, e.addr, helloOf("h2", "http/1.1"), 6000)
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
	t.Logf("flood of %d ClientHellos at 6000/s: honest handshakes %d of %d", sent, ok, tries)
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
	stop := flood(t, e.addr, helloOf("qits-public/1"), 6000)
	ok, tries := 0, 20
	for range tries {
		if registersSlowly(e, "127.0.0.2", 30*time.Millisecond) {
			ok++
		}
	}
	sent := stop()
	t.Logf("flood of %d registration ClientHellos at 6000/s: honest registrations %d of %d", sent, ok, tries)
	if ok != tries {
		t.Errorf("honest registrations %d of %d", ok, tries)
	}
}

// Ninth review, finding 2: the flooder shares the honest services' address
// (one node). Closing that source's oldest closed every honest
// registration slower than the flood's turnover (64 places at 6000 a
// second: 11 ms) before its certificate came: 0 of 20. Now half the
// source's places are a reserve kept 250 ms each, so a slow registration
// gets one with about its share of the arrivals (32 places per 250 ms
// against 6000 a second: about 1 in 50, measured 3 to 5 in 100) and
// completes; a near one still mostly goes through the other half.
func TestARegistrationFloodFromTheSameAddressLocksNoneOut(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.HandshakeTimeout, f.MaxHandshakesPerSource, f.MaxPendingPerSource = 10*time.Second, 16, 64
	})
	stop := flood(t, e.addr, helloOf("qits-public/1"), 6000)
	ok, near, tries := 0, 0, 0
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && (tries < 60 || ok == 0); {
		tries++
		if registersSlowly(e, "127.0.0.1", 30*time.Millisecond) {
			ok++
		}
		if registersSlowly(e, "127.0.0.1", 0) {
			near++
		}
	}
	sent := stop()
	t.Logf("flood of %d registration ClientHellos from the same address: honest registrations %d of %d (30 ms a read), %d of %d (near)",
		sent, ok, tries, near, tries)
	if ok == 0 {
		t.Errorf("honest registrations 0 of %d", tries)
	}
}
