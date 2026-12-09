package server_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/stats"
)

// endsWithin reads raw until it fails and tells whether the server closed
// it within d (an error that is not a timeout).
func endsWithin(raw net.Conn, d time.Duration) bool {
	_ = raw.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 4096)
	for {
		if _, err := raw.Read(buf); err != nil {
			return !isTimeout(err)
		}
	}
}

// stallWriter passes the first limit bytes the TLS client writes and then
// holds every later write until the test ends: a client that sends most of
// a big message and keeps the server waiting for the rest.
type stallWriter struct {
	net.Conn
	mu      sync.Mutex
	written int
	limit   int
	hold    chan struct{}
	stalled chan struct{} // closed when the writes stop
}

func (s *stallWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	room := s.limit - s.written
	s.mu.Unlock()
	if len(p) <= room {
		n, err := s.Conn.Write(p)
		s.mu.Lock()
		s.written += n
		s.mu.Unlock()
		return n, err
	}
	if room > 0 {
		_, _ = s.Conn.Write(p[:room])
		s.mu.Lock()
		s.written = s.limit
		s.mu.Unlock()
	}
	close(s.stalled)
	<-s.hold
	return 0, net.ErrClosed
}

// A registration's client certificate message is at most 16 KiB: one that
// sends 250 KiB is closed as soon as it passes the limit, not held until
// its certificate deadline with the bytes in memory.
func TestABigClientCertificateIsRefused(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.CertTimeout = 10 * time.Second; f.HandshakeTimeout = 10 * time.Second })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	leaf, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{leaf, make([]byte, 250000)}, PrivateKey: key}
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	hold := make(chan struct{})
	defer close(hold)
	w := &stallWriter{Conn: raw, limit: 240000, hold: hold, stalled: make(chan struct{})}
	c := tls.Client(w, &tls.Config{InsecureSkipVerify: true, ServerName: "public.qits.example.test",
		NextProtos: []string{"qits-public/1"}, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	done := make(chan struct{})
	go func() { _ = c.Handshake(); close(done) }()
	// Read the raw connection only once the TLS client reads no more.
	select {
	case <-w.stalled:
	case <-done:
	}
	if !endsWithin(raw, 2*time.Second) {
		t.Fatal("the server held a 250 KiB client certificate message")
	}
	if sum := totals(e, func(s stats.Summary) bool { return s.HandshakesTooLarge > 0 }); sum.HandshakesTooLarge != 1 {
		t.Fatalf("counted %+v", sum)
	}
}

// A ClientHello is at most 16 KiB: Go alone would wait for up to 64 KiB.
func TestABigClientHelloIsRefused(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.HandshakeTimeout = 10 * time.Second })
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	// A ClientHello that says it is 60 000 bytes long, sent in two full
	// records, and then nothing.
	body := make([]byte, 16384)
	body[0] = 1
	body[1], body[2], body[3] = 0, 0xea, 0x60
	for range 2 {
		rec := []byte{0x16, 3, 1, 0, 0}
		binary.BigEndian.PutUint16(rec[3:], uint16(len(body)))
		if _, err := raw.Write(append(rec, body...)); err != nil {
			break
		}
		body = make([]byte, 16384)
	}
	if !endsWithin(raw, 2*time.Second) {
		t.Fatal("the server waited for the rest of a 60 KB ClientHello")
	}
}

// A connection must send its first byte within 2 s, not within the whole
// handshake timeout.
func TestASilentConnectionEndsAfterTwoSeconds(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.HandshakeTimeout = 10 * time.Second })
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	began := time.Now()
	if !endsWithin(raw, 4*time.Second) {
		t.Fatal("a silent connection stayed past 4 s")
	}
	if took := time.Since(began); took < 1500*time.Millisecond {
		t.Fatalf("closed after %s, before the first-byte deadline", took)
	}
}

// slowReader delays each read of the TLS client: a far client whose
// ClientHello has arrived and whose handshake is still running.
type slowReader struct {
	net.Conn
	d time.Duration
}

func (s slowReader) Read(p []byte) (int, error) { time.Sleep(s.d); return s.Conn.Read(p) }

// Past MaxHandshakes the connections that sent no ClientHello are closed
// first: a flood of empty connections does not cut a running handshake.
func TestSilentConnectionsAreShedBeforeRunningHandshakes(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxHandshakes = 5 })
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(slowReader{raw, 500 * time.Millisecond}, &tls.Config{RootCAs: e.public.Pool(),
		ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
	done := make(chan error, 1)
	go func() { done <- c.Handshake() }()
	time.Sleep(200 * time.Millisecond) // the ClientHello arrives
	for range 20 {
		s, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		time.Sleep(10 * time.Millisecond)
	}
	if err := <-done; err != nil {
		t.Fatalf("the running handshake was cut: %v", err)
	}
	// The client's side of a handshake can end well while the server has
	// closed its side: only an answer proves the server kept it.
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n")); err != nil {
		t.Fatalf("the running handshake was cut: %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("the running handshake was cut: %v", err)
	}
	res.Body.Close()
}

// MaxHandshakes clients send their ClientHello and then stall. A new client
// is never the one closed for them: the oldest stalled handshake is.
func TestStalledHandshakesDoNotLockOutANewClient(t *testing.T) {
	e := startLimited(t, 0, func(f *server.Front) { f.MaxHandshakes = 5; f.HandshakeTimeout = 10 * time.Second })
	for range 5 {
		raw, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		c := tls.Client(slowReader{raw, time.Minute}, &tls.Config{RootCAs: e.public.Pool(),
			ServerName: "public.qits.example.test", NextProtos: []string{"http/1.1"}})
		go func() { _ = c.Handshake() }()
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // every ClientHello arrived
	for i := range 3 {
		if _, ok := publicConn(t, e); !ok {
			t.Fatalf("client %d was locked out by stalled handshakes", i)
		}
	}
}
