package server

import (
	"container/list"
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
	// MaxRegistering caps the registration certificate checks that run at
	// once (default 64). A slot is taken only once the client's certificate
	// has arrived, around its verification, so a client that stalls before
	// sending it holds none.
	MaxRegistering int
	// SlotWait is how long a registration whose certificate arrived waits
	// for a slot (default 5 s), apart from the other deadlines. Past it the
	// handshake ends and the client dials again; it is counted as busy.
	SlotWait time.Duration
	// CertTimeout is how long a registration may take from its ClientHello
	// to its certificate, and again for the rest of its handshake after the
	// check (default 3 s). Before its certificate a registration costs a
	// goroutine and a socket.
	CertTimeout time.Duration
	// MaxPending caps the registrations waiting for their client's
	// certificate (default 4096). Past it the oldest is closed; a new one is
	// never refused.
	MaxPending int
	// Stats counts failed and limited registration handshakes; nil counts
	// nothing.
	Stats *stats.Stats
	// HandshakeTimeout bounds a public TLS handshake (default 10 s).
	HandshakeTimeout time.Duration
	Log              *slog.Logger

	mu          sync.Mutex
	ln          net.Listener
	public      *chanListener
	closing     bool
	registering chan struct{}
	pending     *list.List
	hold        func() // tests: runs inside a verification slot
}

// errBusy ends a registration whose certificate found no verification slot
// within SlotWait. It is no failure of the client's.
var errBusy = errors.New("no verification slot within the wait")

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

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// registration is one registration handshake's state.
type registration struct {
	raw     net.Conn
	pending *list.Element // in f.pending until the certificate arrives
	started bool          // the client asked for the registration protocol
	arrived bool          // its certificate arrived
	shed    bool          // closed to make room for a newer one
}

// await puts r among the registrations waiting for a certificate; past
// MaxPending the oldest is closed.
func (f *Front) await(r *registration) {
	f.mu.Lock()
	if f.pending == nil {
		f.pending = list.New()
	}
	r.pending = f.pending.PushBack(r)
	max := f.MaxPending
	if max <= 0 {
		max = 4096
	}
	var shed []*registration
	for f.pending.Len() > max {
		old := f.pending.Remove(f.pending.Front()).(*registration)
		old.pending, old.shed = nil, true
		shed = append(shed, old)
	}
	f.mu.Unlock()
	for _, old := range shed {
		f.Stats.HandshakeShed()
		_ = old.raw.Close()
	}
}

// settle takes r out of the waiting registrations.
func (f *Front) settle(r *registration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.pending != nil {
		f.pending.Remove(r.pending)
		r.pending = nil
	}
}

// TLSConfig is the listener's TLS configuration for one connection, chosen by
// the protocols the client offers.
func (f *Front) TLSConfig(r *registration) *tls.Config {
	public := PublicTLS(f.Certs)
	certTimeout := orDefault(f.CertTimeout, 3*time.Second)
	register := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{f.RegisterALPN},
		// Any certificate is asked for; verifyWorkload checks it inside a
		// slot, so the chain check is what the slots bound.
		ClientAuth:     tls.RequireAnyClientCert,
		GetCertificate: f.Certs.GetCertificate,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			r.arrived = true
			f.settle(r)
			_ = r.raw.SetDeadline(time.Now().Add(orDefault(f.SlotWait, 5*time.Second) + certTimeout))
			wait := time.NewTimer(orDefault(f.SlotWait, 5*time.Second))
			defer wait.Stop()
			select {
			case f.slots() <- struct{}{}:
			case <-wait.C:
				f.Stats.HandshakeBusy()
				return errBusy
			}
			if f.hold != nil {
				f.hold()
			}
			err := f.verifyWorkload(raw)
			<-f.slots()
			_ = r.raw.SetDeadline(time.Now().Add(certTimeout))
			return err
		},
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Contains(hello.SupportedProtos, f.RegisterALPN) {
				return public, nil
			}
			r.started = true
			_ = r.raw.SetDeadline(time.Now().Add(certTimeout))
			f.await(r)
			return register, nil
		},
	}
}

// verifyWorkload checks a registering client certificate: it chains to an
// anchor directly (qits-certificates issues no intermediates, so none are
// taken from the client), is in its validity with clientAuth, and is valid
// for no longer than a workload certificate lives.
func (f *Front) verifyWorkload(raw [][]byte) error {
	if len(raw) == 0 {
		return errors.New("no client certificate")
	}
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return fmt.Errorf("the client certificate does not parse: %w", err)
	}
	if f.MaxClientValidity <= 0 {
		return errors.New("no limit on the client certificate's validity is set")
	}
	if window := leaf.NotAfter.Sub(leaf.NotBefore); window > f.MaxClientValidity {
		return fmt.Errorf("the client certificate is valid for %s, longer than a workload certificate (%s)", window, f.MaxClientValidity)
	}
	if f.Anchors == nil {
		return errors.New("no anchors")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: f.Anchors, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("the client certificate is not signed by an anchor itself: %w", err)
	}
	return nil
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
	addr := raw.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	// The public's whole handshake has HandshakeTimeout; a registration's
	// deadlines are set as it goes (TLSConfig). Deadlines, not a context:
	// a context would cut a registration waiting for its slot.
	_ = raw.SetDeadline(time.Now().Add(orDefault(f.HandshakeTimeout, 10*time.Second)))
	r := &registration{raw: raw}
	tc := tls.Server(raw, f.TLSConfig(r))
	err := tc.HandshakeContext(context.Background())
	f.settle(r)
	if err != nil {
		_ = raw.Close()
		switch {
		case !r.started:
			// Scanners and broken clients: not worth more than a debug line.
			f.log().Debug("a TLS handshake failed", "remote", addr, "error", err)
			return
		case !r.arrived:
			// Stalled before its certificate, or shed for a newer one:
			// counted in the summary, no failure of a certificate.
			f.mu.Lock()
			shed := r.shed
			f.mu.Unlock()
			if !shed {
				f.Stats.HandshakeStalled()
			}
			f.log().Debug("a registration ended before its certificate", "remote", addr, "error", err)
			return
		case errors.Is(err, errBusy):
			return
		}
		// A registration whose certificate was refused. Counted always;
		// logged at most Burst lines per address, then one per Refill.
		// Nothing is refused for it.
		f.Stats.HandshakeFailed()
		if f.LogLimiter.Allow(addr) {
			f.log().Info("a registration handshake failed", "event", "refused",
				"reason", "handshake", "remote", addr, "error", err.Error())
		} else {
			f.Stats.HandshakeLogSuppressed()
		}
		return
	}
	_ = raw.SetDeadline(time.Time{})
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
