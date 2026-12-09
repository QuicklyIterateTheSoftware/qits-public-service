// Package testpki makes certificates for tests: a CA, server certificates
// and workload certificates of the platform's shape (one principal URI SAN,
// clientAuth). Test support only.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

var serial atomic.Int64

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte
}

// NewCA makes a CA named name.
func NewCA(t testing.TB, name string) *CA {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// Intermediate makes a CA signed by ca: a chain qits-certificates never
// issues.
func (ca *CA) Intermediate(t testing.TB, name string) *CA {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// Pool is a pool holding only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// Spec says what a certificate holds.
type Spec struct {
	DNS  []string
	IPs  []net.IP
	URIs []string
	EKU  []x509.ExtKeyUsage
	// Expired issues a certificate whose validity ended a minute ago.
	Expired bool
	// Validity is the window from NotBefore to NotAfter; default 24 h 5 min,
	// a workload certificate's (qits-certificates: P1D, back-dated 5 min).
	Validity time.Duration
	// NotBefore overrides the start; default 5 min ago.
	NotBefore time.Time
}

// Issue signs a certificate for spec.
func (ca *CA) Issue(t testing.TB, spec Spec) tls.Certificate {
	t.Helper()
	key := newKey(t)
	var uris []*url.URL
	for _, u := range spec.URIs {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, parsed)
	}
	validity := spec.Validity
	if validity == 0 {
		validity = 24*time.Hour + 5*time.Minute
	}
	notBefore := time.Now().Add(-5 * time.Minute)
	if !spec.NotBefore.IsZero() {
		notBefore = spec.NotBefore
	}
	if spec.Expired {
		notBefore = time.Now().Add(-validity - time.Minute)
	}
	notAfter := notBefore.Add(validity)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  spec.EKU,
		DNSNames:     spec.DNS,
		IPAddresses:  spec.IPs,
		URIs:         uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// Server is a server certificate for the names, serverAuth.
func (ca *CA) Server(t testing.TB, names ...string) tls.Certificate {
	return ca.Issue(t, Spec{DNS: names, IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

// Application is a workload certificate of `application:<name>`: the
// principal URI SAN, the DNS SAN <env>-<name>, clientAuth and serverAuth, as
// qits-certificates issues it.
func (ca *CA) Application(t testing.TB, env, name string) tls.Certificate {
	return ca.Issue(t, Spec{
		DNS:  []string{env + "-" + name},
		URIs: []string{"urn:qits:principal:application:" + name},
		EKU:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	})
}

// WriteFiles writes cert's chain and key as PEM into dir and returns the two
// paths.
func WriteFiles(t testing.TB, dir string, cert tls.Certificate) (string, string) {
	t.Helper()
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "lets-encrypt.crt"), filepath.Join(dir, "lets-encrypt.key")
	if err := os.WriteFile(certFile, chain, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o640); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
