package server_test

import (
	"bufio"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

// delayProxy carries TCP connections to addr from the local address from,
// delaying every chunk by oneWay in each direction, in order, as a link
// that far away does. With probability loss a chunk is split at a random
// point and its second part comes rto later, as after a lost segment.
type delayProxy struct {
	ln            net.Listener
	addr, from    string
	oneWay, rto   time.Duration
	loss          float64
	mu            sync.Mutex
	rnd           *rand.Rand
	splits, total int
}

func newDelayProxy(t *testing.T, addr, from string, oneWay time.Duration, loss float64) *delayProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &delayProxy{ln: ln, addr: addr, from: from, oneWay: oneWay, rto: 200 * time.Millisecond, loss: loss,
		rnd: rand.New(rand.NewPCG(1, 2))}
	t.Cleanup(func() { ln.Close() })
	go p.serve()
	return p
}

func (p *delayProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			// The server sees the connection when the client's first
			// bytes come: the TCP handshake's last ACK travels with the
			// ClientHello.
			first := make([]byte, 32<<10)
			n, err := c.Read(first)
			if err != nil {
				c.Close()
				return
			}
			time.Sleep(p.oneWay)
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(p.from)}}
			s, err := d.Dial("tcp", p.addr)
			if err != nil {
				c.Close()
				return
			}
			if _, err := s.Write(first[:n]); err != nil {
				c.Close()
				s.Close()
				return
			}
			go p.pipe(c, s)
			p.pipe(s, c)
		}()
	}
}

type chunk struct {
	b  []byte
	at time.Time
}

// pipe copies from src to dst, each chunk oneWay later, in order.
func (p *delayProxy) pipe(src, dst net.Conn) {
	q := make(chan chunk, 64)
	go func() {
		defer dst.Close()
		for ch := range q {
			time.Sleep(time.Until(ch.at))
			if _, err := dst.Write(ch.b); err != nil {
				return
			}
		}
	}()
	defer close(q)
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			b := append([]byte(nil), buf[:n]...)
			at := time.Now().Add(p.oneWay)
			p.mu.Lock()
			p.total++
			split := n > 1 && p.rnd.Float64() < p.loss
			cut := 1
			if split {
				p.splits++
				cut = 1 + p.rnd.IntN(n-1)
			}
			p.mu.Unlock()
			if split {
				q <- chunk{b[:cut], at}
				q <- chunk{b[cut:], at.Add(p.rto)}
			} else {
				q <- chunk{b, at}
			}
		}
		if err != nil {
			return
		}
	}
}

// registersVia registers through the proxy p with a real TLS 1.3 client.
func registersVia(e *limitedEnv, p *delayProxy) bool {
	raw, err := net.DialTimeout("tcp", p.ln.Addr().String(), 5*time.Second)
	if err != nil {
		return false
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
		NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "registered\n"
}

// TestStallFloodChild is the client half of
// TestAFarRegistrationUnderAStallFlood, in a child process: STALL_WORKERS
// connections at once, each sending a valid certificate and withholding
// CertificateVerify, dialing again when closed, for STALL_FOR.
func TestStallFloodChild(t *testing.T) {
	addr := os.Getenv("STALL_FLOOD_ADDR")
	if addr == "" {
		t.Skip("the child half of TestAFarRegistrationUnderAStallFlood")
	}
	workers, _ := strconv.Atoi(os.Getenv("STALL_WORKERS"))
	sources, _ := strconv.Atoi(os.Getenv("STALL_SOURCES"))
	first, _ := strconv.Atoi(os.Getenv("STALL_FIRST"))
	run, _ := time.ParseDuration(os.Getenv("STALL_FOR"))
	cert, err := tls.LoadX509KeyPair(os.Getenv("STALL_CERT"), os.Getenv("STALL_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(run)
	// At most STALL_RATE dials a second in all, so the flood's rate, and
	// the CPU it takes from the other tests, is fixed.
	rate, _ := strconv.Atoi(os.Getenv("STALL_RATE"))
	tokens := make(chan struct{}, 100)
	go func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for time.Now().Before(end) {
			<-tick.C
			for range max(rate/100, 1) {
				select {
				case tokens <- struct{}{}:
				default:
				}
			}
		}
	}()
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0." + strconv.Itoa(first+i%sources))}}
			for time.Now().Before(end) {
				select {
				case <-tokens:
				case <-time.After(time.Until(end)):
					return
				}
				raw, err := d.Dial("tcp", addr)
				resetOnClose(raw, err)
				if err != nil {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				c := tls.Client(&cutConn{Conn: raw}, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
					NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{cert}})
				_ = c.SetDeadline(end)
				_ = c.Handshake()
				_ = raw.SetReadDeadline(end)
				_, _ = raw.Read(make([]byte, 1))
				raw.Close()
			}
		}()
	}
	wg.Wait()
}

// Review notes on 65f2fd9 and 6ad1c7b: a registration 100 ms away each way
// (a real TLS 1.3 client behind delayProxy, with and without 1 % of
// chunks split as by a lost segment) under 600 connections at once that
// send a valid certificate and withhold CertificateVerify, dialing again
// when closed, at most 3000 a second. (a) From 200 other addresses it goes through. (b) From its
// own address it is delayed, not locked out: its flight comes whole, so
// it is not taken for a stalled one once its certificate is in, but
// before that it waits among the flood's registrations for a place of the
// source's reserve.
func TestAFarRegistrationUnderAStallFlood(t *testing.T) {
	for _, c := range []struct {
		name           string
		sources, first int
		loss           float64
		tries, want    int
	}{
		{"from 200 other addresses", 200, 20, 0, 20, 19},
		{"from 200 other addresses, 1% loss", 200, 20, 0.01, 20, 19},
		{"from its own address", 1, 2, 0, 40, 1},
		{"from its own address, 1% loss", 1, 2, 0.01, 40, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.MaxHandshakesPerSource, f.MaxPendingPerSource, f.MaxPending, f.MaxHandshakes = 16, 64, 512, 256
			})
			certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), e.good)
			cmd := exec.Command(os.Args[0], "-test.run=TestStallFloodChild$")
			cmd.Env = append(os.Environ(), "STALL_FLOOD_ADDR="+e.addr, "STALL_WORKERS=600", "STALL_FOR=25s", "STALL_RATE=3000",
				"STALL_SOURCES="+strconv.Itoa(c.sources), "STALL_FIRST="+strconv.Itoa(c.first),
				"STALL_CERT="+certFile, "STALL_KEY="+keyFile)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			time.Sleep(1500 * time.Millisecond)
			proxy := newDelayProxy(t, e.addr, "127.0.0.2", 100*time.Millisecond, c.loss)
			ok, tries := 0, c.tries
			start := time.Now()
			for range tries {
				if registersVia(e, proxy) {
					ok++
				}
			}
			busy := e.counts.Take()
			t.Logf("%s: registrations 100 ms away %d of %d in %v (busy %d, shed %d, chunks split %d of %d)", c.name, ok, tries,
				time.Since(start).Round(100*time.Millisecond), busy.HandshakesBusy, busy.HandshakesShed, proxy.splits, proxy.total)
			if busy.HandshakesShed == 0 {
				t.Error("the flood closed nothing: it did not run")
			}
			if ok < c.want {
				t.Errorf("registrations 100 ms away %d of %d, want at least %d", ok, tries, c.want)
			}
		})
	}
}
