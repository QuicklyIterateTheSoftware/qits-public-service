package server_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := server.Public("", server.NotFound(), certs)
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })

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

// Readiness waits for its checks; health answers under /q and /public/q.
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
	for _, path := range []string{"/q/health/ready", "/public/q/health/ready", "/q/health/live", "/q/openapi", "/public/q/openapi"} {
		if got := get(path); got != http.StatusOK {
			t.Errorf("%s answered %d", path, got)
		}
	}
}
