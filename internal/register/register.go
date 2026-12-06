// Package register is the registration listener (:9443, contract C3): a
// claiming service connects with mTLS, ALPN qits-public/1, then yamux, with
// the service as the yamux client. The first stream the service opens is the
// control stream (JSON lines); every stream qits-public opens is one public
// request.
//
// The listener is not published, so only qits-private reaches it. As a second
// guard it closes every connection whose local address is outside the
// configured networks (qits-private's subnet).
package register

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/routing"
)

// ALPN is the registration protocol's name.
const ALPN = "qits-public/1"

// principalScheme starts the principal URI SAN of a workload certificate:
// urn:qits:principal:<kind>:<name>.
const principalScheme = "qits:principal:"

// Message is one control-stream line, either way.
type Message struct {
	Op       string   `json:"op"`
	Prefixes []string `json:"prefixes,omitempty"`
	Service  string   `json:"service,omitempty"`
	Version  string   `json:"version,omitempty"`
	Task     string   `json:"task,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Prefix   string   `json:"prefix,omitempty"`
}

// Table is what the server needs of the claim table.
type Table interface {
	Table() *claims.Table
	// Refresh fetches the table again, at most once per second.
	Refresh(ctx context.Context) error
}

// Server accepts the claiming services.
type Server struct {
	Registry *routing.Registry
	Claims   Table
	// Certificate is the server certificate: qits-public's own workload
	// certificate, which carries the DNS name <env>-qits-public.
	Certificate func() *tls.Certificate
	// ClientCAs are the platform's trust anchors, and only those.
	ClientCAs func() *x509.CertPool
	// Networks are the local addresses a connection may arrive on.
	Networks []*net.IPNet
	// TaskID names this qits-public task in `claimed`.
	TaskID string
	Log    *slog.Logger
	// HandshakeTimeout bounds the TLS handshake and the wait for the
	// control stream (default 10 s).
	HandshakeTimeout time.Duration

	mu       sync.Mutex
	conns    map[*routing.Session]*conn
	closed   bool
	listener net.Listener
	ids      atomic.Int64
}

type conn struct {
	session  *routing.Session
	yamux    *yamux.Session
	identity string // "" when the certificate names a principal qits-public accepts
	writeMu  sync.Mutex
	control  net.Conn
}

func (c *conn) send(m Message) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.control.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = c.control.Write(append(raw, '\n'))
	return err
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// TLSConfig is the listener's TLS configuration: TLS 1.3, a client
// certificate verified against the anchors (clientAuth), ALPN qits-public/1.
func (s *Server) TLSConfig() *tls.Config {
	base := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := s.Certificate(); c != nil {
				return c, nil
			}
			return nil, errors.New("register: no workload certificate yet")
		},
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			c := base.Clone()
			c.ClientCAs = s.ClientCAs()
			return c, nil
		},
	}
}

// Serve accepts connections until the listener closes.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	if s.conns == nil {
		s.conns = map[*routing.Session]*conn{}
	}
	s.mu.Unlock()
	cfg := s.TLSConfig()
	for {
		raw, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go s.handle(raw, cfg)
	}
}

// Close stops accepting and ends every session.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	conns := make([]*conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.yamux.Close()
	}
}

func (s *Server) allowed(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	for _, n := range s.Networks {
		if n.Contains(tcp.IP) {
			return true
		}
	}
	return false
}

func (s *Server) timeout() time.Duration {
	if s.HandshakeTimeout > 0 {
		return s.HandshakeTimeout
	}
	return 10 * time.Second
}

func (s *Server) handle(raw net.Conn, cfg *tls.Config) {
	if !s.allowed(raw.LocalAddr()) {
		s.log().Warn("closed a registration connection that arrived outside qits-private",
			"local", raw.LocalAddr().String(), "remote", raw.RemoteAddr().String())
		_ = raw.Close()
		return
	}
	tc := tls.Server(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout())
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		s.log().Info("a registration handshake failed", "remote", raw.RemoteAddr().String(), "error", err)
		_ = raw.Close()
		return
	}
	state := tc.ConnectionState()
	if state.NegotiatedProtocol != ALPN {
		s.log().Info("a registration connection did not speak "+ALPN, "remote", raw.RemoteAddr().String())
		_ = tc.Close()
		return
	}
	principal, identityErr := Principal(state.PeerCertificates[0])

	ycfg := yamux.DefaultConfig()
	ycfg.LogOutput = io.Discard
	ys, err := yamux.Server(tc, ycfg)
	if err != nil {
		_ = tc.Close()
		return
	}
	timer := time.AfterFunc(s.timeout(), func() { _ = ys.Close() })
	control, err := ys.AcceptStream()
	timer.Stop()
	if err != nil {
		_ = ys.Close()
		return
	}
	// Every later stream the service opens is refused: only qits-public
	// opens streams.
	go func() {
		for {
			st, err := ys.AcceptStream()
			if err != nil {
				return
			}
			_ = st.Close()
		}
	}()

	sess := &routing.Session{
		ID:        fmt.Sprintf("%s#%d", principal, s.ids.Add(1)),
		Principal: principal,
		Open: func() (net.Conn, error) {
			st, err := ys.OpenStream()
			if err != nil {
				return nil, err
			}
			return st, nil
		},
	}
	c := &conn{session: sess, yamux: ys, control: control}
	if identityErr != nil {
		c.identity = identityErr.Error()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ys.Close()
		return
	}
	s.conns[sess] = c
	s.mu.Unlock()
	defer func() {
		s.Registry.Remove(sess)
		s.mu.Lock()
		delete(s.conns, sess)
		s.mu.Unlock()
		_ = ys.Close()
		s.log().Info("a claiming session ended", "session", sess.ID, "service", sess.Service)
	}()

	go func() {
		<-ys.CloseChan()
		_ = control.Close()
	}()
	scanner := bufio.NewScanner(control)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for scanner.Scan() {
		var m Message
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			s.log().Info("a control line is not JSON; closing the session", "session", sess.ID)
			return
		}
		switch m.Op {
		case "claim":
			if !s.claim(c, m) {
				return
			}
		case "release":
			s.Registry.Release(sess)
			s.log().Info("a claiming session released its prefixes", "session", sess.ID, "service", sess.Service)
		default:
			s.log().Info("an unknown control op; ignored", "session", sess.ID, "op", m.Op)
		}
	}
}

// claim answers one claim. It returns false when the session must end.
func (s *Server) claim(c *conn, m Message) bool {
	sess := c.session
	if c.identity != "" {
		s.log().Warn("refused a claim: the certificate names no application principal", "reason", c.identity)
		_ = c.send(Message{Op: "refused", Reason: routing.BadIdentity})
		return false
	}
	sess.Service, sess.Version = m.Service, m.Version
	prefixes := unique(m.Prefixes)
	for _, p := range prefixes {
		if routing.IsReserved(p) {
			return s.refuse(c, routing.Reserved, p)
		}
	}
	for _, p := range prefixes {
		if !routing.ValidPrefix(p) {
			return s.refuse(c, routing.NotDeclared, p)
		}
	}
	// The registry checks the grant and installs the routes in one step,
	// against the table in force there. A refusal for want of a grant is
	// first checked again against a freshly fetched table: the table may be
	// older than the deploy that declared the prefix.
	refused, reason, ok := s.Registry.Claim(sess, prefixes)
	if !ok && reason == routing.NotDeclared {
		s.refresh()
		refused, reason, ok = s.Registry.Claim(sess, prefixes)
	}
	if !ok {
		if reason == "" {
			// A draining session claims nothing.
			return true
		}
		if reason == routing.NotDeclared {
			// Say held-by-other when the table gives the prefix to another.
			if r, p := s.check(sess.Principal, prefixes, s.Claims.Table()); r != "" {
				reason, refused = r, p
			}
		}
		return s.refuse(c, reason, refused)
	}
	s.log().Info("a service claimed prefixes", "session", sess.ID, "service", sess.Service,
		"version", sess.Version, "prefixes", strings.Join(prefixes, ","))
	if prefixes == nil {
		prefixes = []string{}
	}
	return c.send(Message{Op: "claimed", Prefixes: prefixes, Task: s.TaskID}) == nil
}

// refresh fetches the claim table again (at most once per second). A changed
// table is in force in the registry before it returns: the Keeper hands it
// over through OnChange under its fetch lock.
func (s *Server) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Claims.Refresh(ctx); err != nil {
		s.log().Warn("the claim table could not be fetched again before a refusal", "error", err)
	}
}

func (s *Server) refuse(c *conn, reason, prefix string) bool {
	s.log().Warn("refused a claim", "session", c.session.ID, "service", c.session.Service, "reason", reason, "prefix", prefix)
	return c.send(Message{Op: "refused", Reason: reason, Prefix: prefix}) == nil
}

// check finds the first prefix the table does not give to principal, and why.
func (s *Server) check(principal string, prefixes []string, t *claims.Table) (reason, prefix string) {
	for _, p := range prefixes {
		if t.Granted(principal, p) {
			continue
		}
		if t != nil {
			for _, cl := range t.Claims {
				if cl.Principal != principal && routing.Overlaps(cl.Prefix, p) {
					return routing.HeldByOther, p
				}
			}
		}
		return routing.NotDeclared, p
	}
	return "", ""
}

// Apply puts the table of fetch sequence seq in force in the registry: every
// installed route the table does not give to its principal is dropped, and
// the session is told. Running requests finish. Wire it as the Keeper's
// OnChange, the only source of tables.
func (s *Server) Apply(seq uint64, t *claims.Table) {
	lost, _ := s.Registry.SetTable(seq, t.Granted)
	s.mu.Lock()
	defer s.mu.Unlock()
	for sess, prefixes := range lost {
		s.log().Warn("revoked prefixes after a claim table change", "session", sess.ID, "prefixes", strings.Join(prefixes, ","))
		if c := s.conns[sess]; c != nil {
			go c.send(Message{Op: "revoked", Prefixes: prefixes})
		}
	}
}

// Principal reads the one principal URI SAN of a workload certificate and
// accepts only kind application: "application:<name>".
func Principal(cert *x509.Certificate) (string, error) {
	var found []*url.URL
	for _, u := range cert.URIs {
		if u.Scheme == "urn" && strings.HasPrefix(u.Opaque, principalScheme) {
			found = append(found, u)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the certificate holds %d principal URIs, not one", len(found))
	}
	rest := strings.TrimPrefix(found[0].Opaque, principalScheme)
	kind, name, ok := strings.Cut(rest, ":")
	if !ok || name == "" {
		return "", fmt.Errorf("the principal %q has no name", rest)
	}
	if kind != "application" {
		return rest, fmt.Errorf("the principal %q is not an application", rest)
	}
	return rest, nil
}

func unique(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
