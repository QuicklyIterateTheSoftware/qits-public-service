package server_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/server"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

// Every path of the public listener answers 404 over TLS with the wildcard
// certificate from the files, and may not be framed.
func TestThePublicListenerAnswers404WithTheFileCertificate(t *testing.T) {
	ca := testpki.NewCA(t, "test")
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), ca.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	ln := front(t, certs, ca, nil)

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: ca.Pool(), ServerName: "public.qits.example.test"},
		ForceAttemptHTTP2: true,
	}}
	for _, path := range []string{"/", "/anything/at/all", "/q/health/ready"} {
		res, err := client.Get("https://" + ln.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d", path, res.StatusCode)
		}
		if got := res.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
			t.Errorf("%s: Content-Security-Policy %q", path, got)
		}
		if res.TLS.PeerCertificates[0].DNSNames[0] != "*.qits.example.test" {
			t.Errorf("%s served another certificate", path)
		}
	}
}

// Readiness waits for its checks; health answers under /q only: no edge
// routes to this service any more.
func TestThePlainListenerAnswersHealth(t *testing.T) {
	var probes health.Registry
	var ready atomic.Bool
	probes.AddReadiness("public certificate", func(context.Context) error {
		if !ready.Load() {
			return errors.New("no certificate")
		}
		return nil
	})
	srv := httptest.NewServer(server.Plain(&probes))
	defer srv.Close()
	get := func(path string) int {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := get("/q/health/ready"); got != http.StatusServiceUnavailable {
		t.Fatalf("ready without a certificate: %d", got)
	}
	ready.Store(true)
	for _, path := range []string{"/q/health/ready", "/q/health/live", "/q/health"} {
		if got := get(path); got != http.StatusOK {
			t.Errorf("%s answered %d", path, got)
		}
	}
	if got := get("/public/q/health/ready"); got != http.StatusNotFound {
		t.Errorf("/public/q answered %d", got)
	}
}

// front serves a Front on a loopback port with the 404 handler; register
// receives the registration connections.
func front(t *testing.T, certs certsource.CertSource, anchors *testpki.CA, register func(*tls.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if register == nil {
		register = func(c *tls.Conn) { _, _ = c.Write([]byte("registered\n")) }
	}
	f := &server.Front{Certs: certs, Anchors: anchors.Pool(), RegisterALPN: "qits-public/1", Register: register}
	srv := server.Public("", server.NotFound(), certs)
	go f.Serve(ln, srv)
	t.Cleanup(func() { f.Close(); srv.Close() })
	return ln
}

// One port, two kinds of client: the public is never asked for a client
// certificate; a client offering qits-public/1 must show one that chains to
// the anchors, and only then reaches the registration.
func TestThePublicPortTakesTheRegistrationByALPN(t *testing.T) {
	public := testpki.NewCA(t, "public")
	anchors := testpki.NewCA(t, "anchors")
	certFile, keyFile := testpki.WriteFiles(t, t.TempDir(), public.Server(t, "*.qits.example.test"))
	certs := certsource.NewFileSource(certFile, keyFile)
	if _, err := certs.Load(); err != nil {
		t.Fatal(err)
	}
	ln := front(t, certs, anchors, nil)
	dial := func(protos []string, cert *tls.Certificate) (string, bool, error) {
		var asked atomic.Bool
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: protos,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				asked.Store(true)
				if cert == nil {
					return &tls.Certificate{}, nil
				}
				return cert, nil
			},
		})
		if err != nil {
			return "", asked.Load(), err
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		return c.ConnectionState().NegotiatedProtocol + " " + line, asked.Load(), err
	}

	// The public: h2, no certificate asked.
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: public.Pool(), ServerName: "public.qits.example.test", NextProtos: []string{"h2", "http/1.1"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			t.Error("a public client was asked for a certificate")
			return &tls.Certificate{}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Errorf("the public negotiated %q", p)
	}
	c.Close()

	app := anchors.Application(t, "dev", "qits-onboarding-service")
	if got, asked, err := dial([]string{"qits-public/1"}, &app); err != nil || !asked || got != "qits-public/1 registered\n" {
		t.Errorf("a workload certificate: %q asked %v %v", got, asked, err)
	}
	stranger := public.Application(t, "dev", "qits-onboarding-service")
	expired := anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:application:qits-onboarding-service"},
		EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Expired: true})
	serverOnly := anchors.Issue(t, testpki.Spec{URIs: []string{"urn:qits:principal:application:qits-onboarding-service"},
		EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	for name, cert := range map[string]*tls.Certificate{"none": nil, "another CA": &stranger, "expired": &expired, "no clientAuth": &serverOnly} {
		// TLS 1.3 reports a refused client certificate on the first read.
		if got, _, err := dial([]string{"qits-public/1"}, cert); err == nil {
			t.Errorf("%s: reached the registration: %q", name, got)
		}
	}
}
