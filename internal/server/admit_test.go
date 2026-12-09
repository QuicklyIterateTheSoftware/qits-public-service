package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned is a throwaway server certificate.
func selfSigned(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"x"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsPair is a server TLS connection over a pipe whose client side reads
// nothing after the handshake: every write the server makes blocks.
func tlsPair(t *testing.T, cert tls.Certificate) (*trackedConn, *tls.Conn) {
	s, c := net.Pipe()
	t.Cleanup(func() { s.Close(); c.Close() })
	raw := &trackedConn{Conn: s}
	srv := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
	cli := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	done := make(chan error, 1)
	go func() { done <- cli.Handshake() }()
	if err := srv.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return raw, srv
}

// Closing a connection to make room must not wait for its client: a TLS
// close sends an alert, which blocks up to 5 s on a client that reads
// nothing.
func TestAdmitDoesNotWaitForTheVictimsClient(t *testing.T) {
	cert := selfSigned(t)
	f := &Front{MaxConns: 1}
	f.perSourceInit()
	rawA, a := tlsPair(t, cert)
	if !f.admit(rawA, a, "192.0.2.1") {
		t.Fatal("the first connection was refused")
	}
	rawB, b := tlsPair(t, cert)
	began := time.Now()
	if !f.admit(rawB, b, "192.0.2.2") {
		t.Fatal("the second connection was refused")
	}
	if took := time.Since(began); took > time.Second {
		t.Fatalf("admit waited %s for the victim's close", took)
	}
}

// An address that rotates through many others does not reset its own log
// limit: a full table keeps buckets that are not full again.
func TestTheLimiterIsNotResetByRotatingAddresses(t *testing.T) {
	now := time.Now()
	l := &Limiter{Burst: 3, Refill: time.Second, MaxAddresses: 10, now: func() time.Time { return now }}
	for l.Allow("192.0.2.1") {
	}
	for i := range 100 {
		now = now.Add(10 * time.Millisecond) // the total bucket refills; 192.0.2.1 does not, by much
		l.Allow(fmt.Sprintf("198.51.100.%d", i))
	}
	now = now.Add(-500 * time.Millisecond)
	if l.Allow("192.0.2.1") {
		t.Fatal("other addresses filled the table and the address was allowed again")
	}
}
