package server_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

// stallClient is the client half of TestARegistrationStalledAfterItsCertificateStaysCounted,
// in a child process, so the parent's memory is the server's. Each
// connection sends a valid workload certificate and withholds
// CertificateVerify (it signs nothing: certificate bytes are public).
func TestStallClientChild(t *testing.T) {
	addr := os.Getenv("STALL_ADDR")
	if addr == "" {
		t.Skip("the child half of TestARegistrationStalledAfterItsCertificateStaysCounted")
	}
	n, _ := strconv.Atoi(os.Getenv("STALL_N"))
	cert, err := tls.LoadX509KeyPair(os.Getenv("STALL_CERT"), os.Getenv("STALL_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	var cut atomic.Int64
	var flights sync.WaitGroup
	for i := range n {
		flights.Add(1)
		go func() {
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0." + strconv.Itoa(20+i%200))}}
			raw, err := d.Dial("tcp", addr)
			resetOnClose(raw, err)
			if err != nil {
				flights.Done()
				return
			}
			cc := &cutConn{Conn: raw}
			c := tls.Client(cc, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
				NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{cert}})
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_ = c.Handshake()
			if cc.cut {
				cut.Add(1)
			}
			flights.Done()
			_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = raw.Read(make([]byte, 1))
			raw.Close()
		}()
		if i%500 == 499 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	flights.Wait()
	// The parent measures now.
	fmt.Printf("STALL-READY %d\n", cut.Load())
	time.Sleep(4 * time.Second)
}

// Tenth review, finding 1: a registration left the waiting list when its
// certificate arrived, and then waited up to 3 s for CertificateVerify in
// no count. 15 000 such connections from 200 addresses held 9 591
// goroutines and 468 MiB from the OS (the limit is 320 MiB). It is now
// counted among the certified registrations (certify). 4000 connections
// here, so the test fits the 4 GB a test run may use.
func TestARegistrationStalledAfterItsCertificateStaysCounted(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.MaxHandshakesPerSource, f.MaxPendingPerSource, f.MaxPending, f.MaxHandshakes = 16, 64, 512, 256
	})
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), e.good)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	g0 := runtime.NumGoroutine()
	cmd := exec.Command(os.Args[0], "-test.run=TestStallClientChild$")
	cmd.Env = append(os.Environ(), "STALL_ADDR="+e.addr, "STALL_N=4000", "STALL_CERT="+certFile, "STALL_KEY="+keyFile)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	// Wait until every connection of the child sent its certificate (or
	// ended), so the measurement sees the stalled ones.
	cut := -1
	for sc := bufio.NewScanner(out); sc.Scan(); {
		if _, err := fmt.Sscanf(sc.Text(), "STALL-READY %d", &cut); err == nil {
			go func() { _, _ = io.Copy(io.Discard, out) }()
			break
		}
	}
	// Many are closed while they wait for their certificate (the waiting
	// caps); twice the certified cap (128) must have sent it, or the test
	// measures nothing.
	if cut < 256 {
		t.Errorf("only %d of 4000 child connections sent their certificate: the test measures nothing", cut)
	}
	goroutines := runtime.NumGoroutine() - g0
	runtime.GC()
	var during runtime.MemStats
	runtime.ReadMemStats(&during)
	grew := (int64(during.HeapInuse) - int64(before.HeapInuse)) >> 20
	ok := 0
	for range 10 {
		if registersSlowly(e, "127.0.0.2", 0) {
			ok++
		}
	}
	t.Logf("%d registrations stalled after their certificate: %d goroutines more, heap in use +%d MiB, %d MiB from the OS; honest registrations from another address %d of 10",
		cut, goroutines, grew, during.Sys>>20, ok)
	if ok < 9 {
		t.Errorf("honest registrations from another address %d of 10", ok)
	}
	// At most MaxPending waiting, MaxPending/2 certified and
	// MaxHandshakes running, each one goroutine, and some slack.
	if goroutines > 512+256+256+100 {
		t.Errorf("%d goroutines more, want at most %d", goroutines, 512+256+256+100)
	}
	if grew > 80 {
		t.Errorf("heap in use grew %d MiB", grew)
	}
}

// cutConn passes the client's second flight only up to its first encrypted
// record (the Certificate) and withholds the rest (CertificateVerify,
// Finished). From the tenth review.
type cutConn struct {
	net.Conn
	read bool
	cut  bool
}

func (c *cutConn) Read(p []byte) (int, error) { c.read = true; return c.Conn.Read(p) }
func (c *cutConn) Write(p []byte) (int, error) {
	if !c.read {
		return c.Conn.Write(p)
	}
	if c.cut {
		return len(p), nil
	}
	i := 0
	for i+5 <= len(p) {
		n := int(p[i+3])<<8 | int(p[i+4])
		typ := p[i]
		i += 5 + n
		if typ == 23 {
			c.cut = true
			break
		}
	}
	if _, err := c.Conn.Write(p[:min(i, len(p))]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Tenth review, finding 1: only an application principal holds a claim, so
// a certificate of any other kind is refused in the handshake, before
// CertificateVerify.
func TestOnlyAnApplicationCertificateRegisters(t *testing.T) {
	e := startLimited(t, 0)
	for name, cert := range map[string]tls.Certificate{"application": e.good, "user": e.user} {
		c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
			NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{cert}})
		registered := false
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 16)
			n, _ := c.Read(buf)
			registered = string(buf[:n]) == "registered\n"
			c.Close()
		}
		if registered != (name == "application") {
			t.Errorf("%s: registered %v (%v)", name, registered, err)
		}
	}
}

// Review note on finding 1: a registration whose certificate arrived is
// never closed for registrations without one, even while it waits for or
// runs its check.
func TestARegistrationWithItsCertificateSurvivesAFloodWithout(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) {
		f.MaxPendingPerSource, f.MaxPending = 8, 16
	})
	inCheck, release := make(chan struct{}, 1), make(chan struct{})
	server.SetHold(e.front, func() {
		inCheck <- struct{}{}
		<-release
	})
	done := make(chan bool)
	go func() { done <- registersSlowly(e, "127.0.0.2", 0) }()
	<-inCheck
	hello := helloOf("qits-public/1")
	var conns []net.Conn
	for i := range 200 {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("127.0.0.%d", 2+i%20))}}
		c, err := d.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(hello)
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	if !<-done {
		t.Error("a registration in its check was closed by a flood of ClientHellos without a certificate")
	}
	for _, c := range conns {
		c.Close()
	}
}

// Registrations are TLS 1.3 only: a client offering at most TLS 1.2 is
// refused in the handshake, so CertificateVerify always comes in the flight
// of the certificate (flightGap).
func TestARegistrationNeedsTLS13(t *testing.T) {
	e := startLimited(t, 0)
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.public.Pool(), ServerName: "public.qits.example.test",
		NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{e.good}, MaxVersion: tls.VersionTLS12})
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(make([]byte, 16))
		c.Close()
		t.Fatalf("a TLS 1.2 registration was accepted (read %d bytes)", n)
	}
}
