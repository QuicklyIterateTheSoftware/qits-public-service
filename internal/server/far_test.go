package server_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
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

// farConn is a client rtt away: the server's first flight reaches it a
// round trip after its ClientHello, and its second flight arrives split,
// the certificate first and CertificateVerify and Finished one round trip
// later (as when a segment is lost).
type farConn struct {
	net.Conn
	rtt  time.Duration
	read bool
	done bool
}

func (c *farConn) Read(p []byte) (int, error) {
	if !c.read {
		// The server's first flight comes a round trip after the
		// ClientHello.
		c.read = true
		time.Sleep(c.rtt)
	}
	return c.Conn.Read(p)
}

func (c *farConn) Write(p []byte) (int, error) {
	if !c.read || c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	i := 0
	for i+5 <= len(p) {
		n := int(p[i+3])<<8 | int(p[i+4])
		typ := p[i]
		i += 5 + n
		if typ == 23 {
			break
		}
	}
	i = min(i, len(p))
	if _, err := c.Conn.Write(p[:i]); err != nil {
		return 0, err
	}
	time.Sleep(c.rtt)
	if _, err := c.Conn.Write(p[i:]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// registersFar registers from from as a client rtt away.
func registersFar(e *limitedEnv, from string, rtt time.Duration) bool {
	dl := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	raw, err := dl.Dial("tcp", e.addr)
	if err != nil {
		return false
	}
	defer raw.Close()
	c := tls.Client(&farConn{Conn: raw, rtt: rtt}, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
		NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}})
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	line, err := bufio.NewReader(c).ReadString('\n')
	if os.Getenv("FAR_DEBUG") != "" {
		println("far:", time.Since(start).String(), line, fmt.Sprint(err))
	}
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
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0." + strconv.Itoa(first+i%sources))}}
			for time.Now().Before(end) {
				raw, err := d.Dial("tcp", addr)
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

// Review note on 65f2fd9: a registration 100 ms away under a flood of
// connections that send a valid certificate and stall. (a) From 200 other
// addresses it goes through: a source loses a certified place only to one
// holding fewer. (b) From its own address it cannot be told apart from
// the flood until CertificateVerify: it gets one of the source's reserve
// places about as often as they turn over (16 per 250 ms) against the
// flood's arrivals, so it is delayed. Measured, not asserted: 0 to 1 of
// about 100 tries against some 9000 stalled certificates a second.
func TestAFarRegistrationUnderAStallFlood(t *testing.T) {
	for _, c := range []struct {
		name           string
		sources, first int
		tries, want    int
	}{
		{"from 200 other addresses", 200, 20, 10, 9},
		{"from its own address", 1, 2, 40, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := startLimited(t, 0, func(f *server.Front) {
				f.MaxHandshakesPerSource, f.MaxPendingPerSource, f.MaxPending, f.MaxHandshakes = 16, 64, 512, 256
			})
			certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), e.good)
			cmd := exec.Command(os.Args[0], "-test.run=TestStallFloodChild$")
			cmd.Env = append(os.Environ(), "STALL_FLOOD_ADDR="+e.addr, "STALL_WORKERS=600", "STALL_FOR=15s",
				"STALL_SOURCES="+strconv.Itoa(c.sources), "STALL_FIRST="+strconv.Itoa(c.first),
				"STALL_CERT="+certFile, "STALL_KEY="+keyFile)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			time.Sleep(1500 * time.Millisecond)
			ok, tries := 0, c.tries
			start := time.Now()
			for range tries {
				if registersFar(e, "127.0.0.2", 100*time.Millisecond) {
					ok++
				}
			}
			busy := e.counts.Take()
			t.Logf("%s: registrations 100 ms away %d of %d in %v (busy %d, shed %d)", c.name, ok, tries,
				time.Since(start).Round(100*time.Millisecond), busy.HandshakesBusy, busy.HandshakesShed)
			if busy.HandshakesShed == 0 {
				t.Error("the flood closed nothing: it did not run")
			}
			if ok < c.want {
				t.Errorf("registrations 100 ms away %d of %d, want at least %d", ok, tries, c.want)
			}
		})
	}
}
