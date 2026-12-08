package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/certsource"
	"qits.wohlben.eu/qits-public-service/internal/stats"
)

// Front is the one public listener (:8443, published as 443). A client that
// offers ALPN RegisterALPN is a claiming service: it must show a client
// certificate that chains to Anchors, and its connection goes to Register.
// Every other client is the public: no client certificate is asked for, and
// its connection goes to the public HTTP server (h2 and http/1.1). So the
// registration needs no port of its own and no network of its own: services
// reach it at the public name, as anyone does (qits-3523).
type Front struct {
	// Certs is the public certificate, for both kinds of client.
	Certs certsource.CertSource
	// Anchors are the platform's trust anchors, and only those.
	Anchors *x509.CertPool
	// RegisterALPN is the registration protocol, qits-public/1.
	RegisterALPN string
	// Register takes a registration connection, its handshake done, and
	// returns when the session ends.
	Register func(*tls.Conn)
	// MaxClientValidity is the longest validity window (NotAfter minus
	// NotBefore) a registering client certificate may have: the workload
	// certificate's lifetime plus a margin. A longer certificate under an
	// anchor (a 7-day leaf, a hand-made one) is refused. Required.
	MaxClientValidity time.Duration
	// LogLimiter limits the log lines of failed registration handshakes per
	// source address; nil logs every one. It never refuses a connection.
	LogLimiter *Limiter
	// MaxRegistering caps registration handshakes in flight at once (default
	// 64). A registration over the cap waits for a slot, at most until its
	// handshake times out: under a flood a valid registration is delayed,
	// never refused by an address or a count of failures. This bounds the
	// CPU a flood spends on signatures and certificate checks.
	MaxRegistering int
	// Stats counts failed and limited registration handshakes; nil counts
	// nothing.
	Stats *stats.Stats
	// HandshakeTimeout bounds a TLS handshake (default 10 s).
	HandshakeTimeout time.Duration
	Log              *slog.Logger

	mu          sync.Mutex
	ln          net.Listener
	public      *chanListener
	closing     bool
	registering chan struct{}
}

// errBusy ends a registration handshake that found no slot before its
// handshake timed out. It is no failure of the client's: not counted as one,
// not logged per connection.
var errBusy = errors.New("no registration slot before the handshake timed out")

func (f *Front) slots() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registering == nil {
		n := f.MaxRegistering
		if n <= 0 {
			n = 64
		}
		f.registering = make(chan struct{}, n)
	}
	return f.registering
}

// TLSConfig is the listener's TLS configuration for one connection, chosen by
// the protocols the client offers. A registration takes a slot (MaxRegistering)
// before the expensive work; *held is set then, and the caller frees it when
// the handshake ends.
func (f *Front) TLSConfig(held *bool) *tls.Config {
	public := PublicTLS(f.Certs)
	register := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{f.RegisterALPN},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        f.Anchors,
		GetCertificate:   f.Certs.GetCertificate,
		VerifyConnection: f.verifyWorkload,
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Contains(hello.SupportedProtos, f.RegisterALPN) {
				return public, nil
			}
			select {
			case f.slots() <- struct{}{}:
				*held = true
				return register, nil
			case <-hello.Context().Done():
				f.Stats.HandshakeBusy()
				return nil, errBusy
			}
		},
	}
}

// verifyWorkload holds a registering client certificate, already verified
// against the anchors, to the shape of a workload certificate: signed by an
// anchor itself (qits-certificates issues no intermediates) and valid for no
// longer than a workload certificate lives.
func (f *Front) verifyWorkload(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no client certificate")
	}
	leaf := cs.PeerCertificates[0]
	if f.MaxClientValidity <= 0 {
		return errors.New("no limit on the client certificate's validity is set")
	}
	if window := leaf.NotAfter.Sub(leaf.NotBefore); window > f.MaxClientValidity {
		return fmt.Errorf("the client certificate is valid for %s, longer than a workload certificate (%s)", window, f.MaxClientValidity)
	}
	for _, chain := range cs.VerifiedChains {
		if len(chain) == 2 {
			return nil
		}
	}
	return errors.New("the client certificate is not signed by an anchor itself")
}

// Serve accepts on ln until Close, handing public connections to srv. srv
// must not be served elsewhere; its Shutdown ends the public side.
func (f *Front) Serve(ln net.Listener, srv *http.Server) error {
	f.mu.Lock()
	f.ln = ln
	f.public = newChanListener(ln.Addr())
	public := f.public
	f.mu.Unlock()
	srv.TLSConfig = PublicTLS(f.Certs)
	go func() { _ = srv.Serve(public) }()
	for {
		raw, err := ln.Accept()
		if err != nil {
			f.mu.Lock()
			closing := f.closing
			f.mu.Unlock()
			if closing {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go f.handle(raw, public)
	}
}

// Close stops accepting. Connections already handed on stay with their
// owner: the public server's Shutdown and the registration's Close end them.
func (f *Front) Close() {
	f.mu.Lock()
	f.closing = true
	ln := f.ln
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (f *Front) log() *slog.Logger {
	if f.Log != nil {
		return f.Log
	}
	return slog.Default()
}

func (f *Front) handle(raw net.Conn, public *chanListener) {
	timeout := f.HandshakeTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr := raw.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	var held bool
	tc := tls.Server(raw, f.TLSConfig(&held))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	err := tc.HandshakeContext(ctx)
	cancel()
	if held {
		<-f.slots()
	}
	if err != nil {
		_ = raw.Close()
		if !held {
			// The public, or a registration that found no slot (counted in
			// the summary): not worth more than a debug line.
			f.log().Debug("a TLS handshake failed", "remote", addr, "error", err)
			return
		}
		// A registration that failed after it could show its certificate.
		// Counted always; logged at most Burst lines per address, then one
		// per Refill. Nothing is refused for it.
		f.Stats.HandshakeFailed()
		if f.LogLimiter.Allow(addr) {
			f.log().Info("a registration handshake failed", "event", "refused",
				"reason", "handshake", "remote", addr, "error", err.Error())
		} else {
			f.Stats.HandshakeLogSuppressed()
		}
		return
	}
	if tc.ConnectionState().NegotiatedProtocol == f.RegisterALPN {
		f.Register(tc)
		_ = tc.Close()
		return
	}
	if !public.push(tc) {
		_ = tc.Close()
	}
}

// chanListener hands the front's public connections to http.Server.
type chanListener struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
