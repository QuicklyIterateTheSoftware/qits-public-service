package server_test

import (
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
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
	for i := range n {
		go func() {
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0." + strconv.Itoa(20+i%200))}}
			raw, err := d.Dial("tcp", addr)
			if err != nil {
				return
			}
			c := tls.Client(&cutConn{Conn: raw}, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
				NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{cert}})
			_ = c.Handshake()
			_, _ = raw.Read(make([]byte, 1))
			raw.Close()
		}()
		if i%500 == 499 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	time.Sleep(4 * time.Second)
}

// Tenth review, finding 1: a registration left the waiting list when its
// certificate arrived, and then waited up to 3 s for CertificateVerify in
// no count. 15 000 such connections from 200 addresses held 9 591
// goroutines and 468 MiB from the OS (the limit is 320 MiB). A
// registration now stays counted until its handshake completed.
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
	cmd.Env = append(os.Environ(), "STALL_ADDR="+e.addr, "STALL_N=15000", "STALL_CERT="+certFile, "STALL_KEY="+keyFile)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	time.Sleep(2500 * time.Millisecond)
	goroutines := runtime.NumGoroutine() - g0
	runtime.GC()
	var during runtime.MemStats
	runtime.ReadMemStats(&during)
	grew := (int64(during.HeapInuse) - int64(before.HeapInuse)) >> 20
	t.Logf("15 000 registrations stalled after their certificate: %d goroutines more, heap in use +%d MiB, %d MiB from the OS",
		goroutines, grew, during.Sys>>20)
	// At most MaxPending waiting and MaxHandshakes running, each one
	// goroutine, and some slack.
	if goroutines > 512+256+100 {
		t.Errorf("%d goroutines more, want at most %d", goroutines, 512+256+100)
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
