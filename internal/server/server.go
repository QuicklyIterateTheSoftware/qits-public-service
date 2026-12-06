// Package server builds the service's two HTTP listeners: the public TLS
// listener (:8443, the only published port) and the plain listener (:8080)
// for health and the OpenAPI document.
package server

import (
	"crypto/tls"
	"net/http"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/docs"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
)

// Mux is what the plain routes are registered on. *http.ServeMux is one, and
// so is the recorder of the OpenAPI check.
type Mux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// RegisterPlain registers the plain listener's routes: health and the OpenAPI
// document under /q, and the same under /public/q, the service's route on the
// private edge.
func RegisterPlain(mux Mux, probes *health.Registry) {
	q := http.NewServeMux()
	probes.Register(q)
	q.Handle("GET /q/openapi", apidocs.Handler(docs.OpenAPI))
	mux.Handle("/q/", q)
	mux.Handle("/public/q/", http.StripPrefix("/public", q))
}

// Plain is the plain listener's handler.
func Plain(probes *health.Registry) http.Handler {
	mux := http.NewServeMux()
	RegisterPlain(mux, probes)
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
