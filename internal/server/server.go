// Package server builds the service's listeners: the public front (:8443,
// the only published port, which also takes the registration of claiming
// services) and the plain listener (:8080) for the container's health
// check.
package server

import (
	"crypto/tls"
	"net/http"
	"slices"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/stats"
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

// HostPolicy is qits-public's own Content-Security-Policy, on every
// answer. frame-ancestors: no page may be framed. sandbox: every page gets
// an opaque origin, with scripts and forms but without allow-same-origin,
// popups or downloads. The public host shares its site, and the platform
// session cookie's Domain, with the private hosts; a page of an opaque
// origin sends "Origin: null", gets no same-site cookies on its requests,
// and cannot read or write cookies or storage. So a claimant's page can
// neither read a private API with a visitor's session nor plant cookies
// for the parent domain.
const HostPolicy = "frame-ancestors 'none'; sandbox allow-scripts allow-forms allow-downloads"

// SecurityHeaders sets what every public answer carries: HostPolicy and
// HSTS. HostPolicy is added last, beside any policy the service sent; a
// browser enforces every policy, so the service cannot loosen it (its own
// sandbox directive is dropped in any case, see package proxy). Calling it
// again adds nothing twice.
func SecurityHeaders(h http.Header) {
	var csp []string
	for _, v := range h.Values("Content-Security-Policy") {
		if v != HostPolicy {
			csp = append(csp, v)
		}
	}
	h["Content-Security-Policy"] = append(csp, HostPolicy)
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
//
// Its limits bound the memory one connection can hold (see Budget in
// limits.go): headers of at most 16 KiB, 16 streams per HTTP/2
// connection, 64 KiB of unread request body per connection and 32 KiB per
// stream. Headers must arrive within 10 s; an idle connection stays until
// the Front needs its place; an HTTP/2 connection that can write nothing for
// 30 s closes. The
// bodies' own deadlines are the proxy's (each read and write must make
// progress within the body timeout), so a long download or server-sent
// events are not cut.
func Public(addr string, handler http.Handler, source certsource.CertSource) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         PublicTLS(source),
		ReadHeaderTimeout: 10 * time.Second,
		// A backstop for a request that is not forwarded (the proxy clears
		// it for one that is: MaxDuration and the meters bind that one).
		ReadTimeout: ReadTimeout,
		// No idle timeout, on purpose. Go's HTTP/2 server re-arms its idle
		// timer when it closes a connection that still has a stream (its
		// deferred Stop runs before it closes the streams), and the timer
		// then holds the closed connection's buffers, about 16 KiB, for the
		// whole timeout: a client that churned connections grew the heap
		// by 1.2 GiB in 8 s. A negative value turns the timer off (and the
		// HTTP/1.1 keep-alive deadline). Idle connections are bounded by
		// the Front's connection caps instead, which close the one idle the
		// longest when full.
		IdleTimeout:    -1,
		MaxHeaderBytes: MaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          MaxStreamsPerConn,
			MaxReceiveBufferPerConnection: 64 << 10,
			MaxReceiveBufferPerStream:     32 << 10,
			MaxDecoderHeaderTableSize:     4 << 10,
			MaxEncoderHeaderTableSize:     4 << 10,
			MaxReadFrameSize:              16 << 10,
			WriteByteTimeout:              30 * time.Second,
		},
	}
}

// ReadTimeout, MaxHeaderBytes and MaxStreamsPerConn are the public
// server's read deadline (for a request that is not forwarded), header and
// HTTP/2 stream limits.
const (
	ReadTimeout       = 30 * time.Second
	MaxHeaderBytes    = 16 << 10
	MaxStreamsPerConn = 16
)

// OnlyHost answers 421 itself, before any routing, counting or forwarding,
// to a request whose Host (HTTP/2: :authority) is not exactly host, with no
// port or one of ports, or whose connection's server name is another.
// The node's other names reach the same address and the wildcard
// certificate covers them; qits-public answers for its own name only.
func OnlyHost(host string, ports []string, counts *stats.Stats, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, port, hasPort := strings.Cut(r.Host, ":")
		if name != host || hasPort && !slices.Contains(ports, port) || r.TLS == nil || NormalName(r.TLS.ServerName) != host {
			counts.Misdirected()
			SecurityHeaders(w.Header())
			w.Header().Set("Connection", "close")
			http.Error(w, "421 this host answers only for "+host, http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
