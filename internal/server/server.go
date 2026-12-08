// Package server builds the service's listeners: the public front (:8443,
// the only published port, which also takes the registration of claiming
// services) and the plain listener (:8080) for the container's health
// check.
package server

import (
	"crypto/tls"
	"net/http"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
)

// Plain is the plain listener's handler: health under /q, for the
// container's own health check (curl on localhost). No edge routes to it:
// qits-public is on no network another service is on. The service has no
// API of its own, so it has no OpenAPI document; health probes stay out of
// one, as in qits-githost-goservice.
func Plain(probes *health.Registry) http.Handler {
	q := http.NewServeMux()
	probes.Register(q)
	mux := http.NewServeMux()
	mux.Handle("/q/", q)
	return mux
}

// NotFound answers every request 404, with the headers every public answer
// carries.
func NotFound() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		SecurityHeaders(w.Header())
		http.Error(w, "404 not found", http.StatusNotFound)
	})
}

// HSTS is the Strict-Transport-Security of the public host, set here alone:
// a claiming service's own HSTS would act on every claimant's paths.
const HSTS = "max-age=31536000"

// SecurityHeaders sets what every public answer carries: no page of the
// public host may be framed, and HSTS. The frame policy is added beside any
// policy the service sent; a browser enforces every policy, so the service
// cannot loosen it.
func SecurityHeaders(h http.Header) {
	h.Add("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", HSTS)
}

// PublicTLS is the public listener's TLS configuration: the certificate from
// source, HTTP/2 and HTTP/1.1.
func PublicTLS(source certsource.CertSource) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: source.GetCertificate,
	}
}

// Public is the public listener's server. The caller serves it with
// ServeTLS(listener, "", "").
func Public(addr string, handler http.Handler, source certsource.CertSource) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         PublicTLS(source),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}
