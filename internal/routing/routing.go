// Package routing holds the live routes: which session serves which claimed
// prefix, and which session a public request goes to.
//
// A prefix is /seg(/seg)*, each segment [a-z0-9][a-z0-9._-]*, no trailing
// slash. A request path matches the longest claimed prefix on a segment
// boundary. Sessions of one principal share a prefix, round-robin; a session
// of another principal cannot claim a prefix that overlaps a held one.
package routing

import (
	"errors"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The refusal reasons of the registration API (contract C3).
const (
	NotDeclared = "not-declared"
	HeldByOther = "held-by-other"
	BadIdentity = "bad-identity"
	Reserved    = "reserved"
	// Draining: this task is stopping; the service dials again and reaches
	// the task that replaces it.
	Draining = "draining"
)

var prefixGrammar = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)

// reserved are qits-public's own prefixes; no service may claim them or a
// prefix under them.
var reserved = []string{"/q", "/.well-known"}

// IsReserved tells whether p is "/", "/q", "/.well-known" or under the last two.
func IsReserved(p string) bool {
	if p == "/" {
		return true
	}
	for _, r := range reserved {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// ValidPrefix tells whether p follows the prefix grammar.
func ValidPrefix(p string) bool { return prefixGrammar.MatchString(p) }

// Overlaps tells whether a and b are equal or one is a segment prefix of the
// other.
func Overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// Covers tells whether the request path lies under prefix.
func Covers(prefix, path string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// Candidates are the prefixes a path can match, longest first: "/a/b/c"
// gives "/a/b/c", "/a/b", "/a". A trailing slash is ignored.
func Candidates(path string) []string {
	p := strings.TrimSuffix(path, "/")
	var out []string
	for p != "" {
		out = append(out, p)
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return out
}

// ErrStreamsFull is what Session.Open says when the session, or all
// sessions together, hold as many streams as they may. The session stays.
var ErrStreamsFull = errors.New("too many open streams")

// Session is one registered connection of a claiming service.
type Session struct {
	// ID tells sessions apart in logs.
	ID string
	// Principal is "application:<name>", from the client certificate.
	Principal string
	// Serial is the workload certificate's serial, hex. Unlike Instance the
	// client cannot choose it, so every log line carries it.
	Serial string
	// Open opens a stream to the service: one public request.
	Open func() (net.Conn, error)

	prefixes []string
	draining bool

	labelMu sync.Mutex
	label   Label

	// What the proxy dropped from this session's answers: a fixed set of
	// kinds, warned once each (warned), and counted. Nothing is kept per
	// name the service chose, and it all goes with the session.
	warned         atomic.Uint32
	droppedCookies atomic.Int64
	droppedHeaders atomic.Int64

	// The forwarding rate's bucket (Reserve).
	rateMu     sync.Mutex
	rateTokens float64
	rateAt     time.Time
}

// The kinds of a session's first warning.
const (
	WarnCookie uint32 = 1 << iota
	WarnClearSiteData
	WarnServiceWorker
	WarnCORS
)

// FirstWarning tells whether the warning of kind is the session's first.
func (s *Session) FirstWarning(kind uint32) bool {
	return s.warned.Or(kind)&kind == 0
}

// DroppedCookie and DroppedHeader count what the proxy dropped.
func (s *Session) DroppedCookie() { s.droppedCookies.Add(1) }
func (s *Session) DroppedHeader() { s.droppedHeaders.Add(1) }

// Dropped returns the counts, for the session's end.
func (s *Session) Dropped() (cookies, headers int64) {
	return s.droppedCookies.Load(), s.droppedHeaders.Load()
}

// Label is what the latest claim of a session said about itself, for logs.
// Instance names the service's task: the claim's instance (its host name),
// else "serial:" and the workload certificate's serial. Sessions of one
// principal with different instances are a hand-over.
type Label struct {
	Service, Version, Instance string
}

// Label returns the session's label. Other sessions' goroutines read it while
// the session's own claim writes it, so it is guarded.
func (s *Session) Label() Label {
	s.labelMu.Lock()
	defer s.labelMu.Unlock()
	return s.label
}

// SetLabel sets the session's label.
func (s *Session) SetLabel(l Label) {
	s.labelMu.Lock()
	defer s.labelMu.Unlock()
	s.label = l
}

// Grants tells whether the claim table gives prefix to principal.
type Grants func(principal, prefix string) bool

// Registry is the live route table. It also holds the claim table in force,
// so a claim is checked and installed in one step, and a table change and a
// claim never interleave: a route the table in force does not grant is never
// installed and never stays installed.
type Registry struct {
	mu       sync.Mutex
	sessions map[*Session]bool
	routes   map[string][]*Session
	next     map[string]int
	changed  chan struct{}
	seq      uint64
	grants   Grants
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		sessions: map[*Session]bool{},
		routes:   map[string][]*Session{},
		next:     map[string]int{},
		changed:  make(chan struct{}),
	}
}

// Changed is closed at the next change of the routes.
func (r *Registry) Changed() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.changed
}

func (r *Registry) signal() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// Claim gives s exactly the prefixes, replacing what it held, all or none.
// It checks each prefix against the claim table in force (SetTable) under the
// same lock that installs it: a prefix the table does not grant to the
// session's principal is refused with NotDeclared. A prefix that overlaps one
// a session of another principal holds is refused with HeldByOther. A draining
// session claims nothing (reason "").
func (r *Registry) Claim(s *Session, prefixes []string) (refused, reason string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.draining {
		return "", "", false
	}
	for _, p := range prefixes {
		if r.grants == nil || !r.grants(s.Principal, p) {
			return p, NotDeclared, false
		}
	}
	for _, p := range prefixes {
		for held, list := range r.routes {
			if !Overlaps(p, held) {
				continue
			}
			for _, other := range list {
				if other.Principal != s.Principal {
					return p, HeldByOther, false
				}
			}
		}
	}
	r.unroute(s)
	s.prefixes = append([]string(nil), prefixes...)
	r.sessions[s] = true
	for _, p := range s.prefixes {
		r.routes[p] = append(r.routes[p], s)
	}
	r.signal()
	return "", "", true
}

// Seq is the fetch sequence of the claim table in force; 0 before the first.
func (r *Registry) Seq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// SetTable puts the claim table of fetch sequence seq in force and, under the
// same lock, drops every installed route it does not grant. Tables are
// ordered by the order they were fetched (claims.Keeper's seq), never by the
// table's own version, which may go down. A call with a seq not above the one
// in force is a stale delivery and is ignored (applied reports false). It
// returns what each session lost.
func (r *Registry) SetTable(seq uint64, grants Grants) (lost map[*Session][]string, applied bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.grants != nil && seq <= r.seq {
		return nil, false
	}
	r.seq, r.grants = seq, grants
	return r.revoke(grants), true
}

// Release stops sending new requests to s; running ones finish.
func (r *Registry) Release(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.draining = true
	r.unroute(s)
	r.signal()
}

// Remove forgets s, when its connection ends.
func (r *Registry) Remove(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unroute(s)
	delete(r.sessions, s)
	r.signal()
}

// unroute takes s off every route. The caller holds mu.
func (r *Registry) unroute(s *Session) {
	for _, p := range s.prefixes {
		list := r.routes[p]
		for i, other := range list {
			if other == s {
				list = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(r.routes, p)
			delete(r.next, p)
		} else {
			r.routes[p] = list
		}
	}
	if !s.draining {
		// Keep the claimed set for a later Revoke; only routes change.
		return
	}
	s.prefixes = nil
}

// revoke drops every route whose prefix grants no longer gives to the
// session's principal. The caller holds mu.
func (r *Registry) revoke(granted Grants) map[*Session][]string {
	lost := map[*Session][]string{}
	for s := range r.sessions {
		var keep []string
		for _, p := range s.prefixes {
			if granted(s.Principal, p) {
				keep = append(keep, p)
			} else {
				lost[s] = append(lost[s], p)
			}
		}
		if len(lost[s]) == 0 {
			continue
		}
		r.unroute(s)
		s.prefixes = keep
		for _, p := range keep {
			r.routes[p] = append(r.routes[p], s)
		}
	}
	if len(lost) > 0 {
		r.signal()
	}
	return lost
}

// Pick finds the session for a request path: the longest claimed prefix that
// covers it, then the next session of that prefix in turn.
func (r *Registry) Pick(path string) (prefix string, s *Session, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range Candidates(path) {
		list := r.routes[c]
		if len(list) == 0 {
			continue
		}
		i := r.next[c] % len(list)
		r.next[c] = i + 1
		return c, list[i], true
	}
	return "", nil, false
}

// Holders are the sessions routed on exactly prefix now.
func (r *Registry) Holders(prefix string) []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*Session(nil), r.routes[prefix]...)
}

// Prefixes is what s holds now.
func (r *Registry) Prefixes(s *Session) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), s.prefixes...)
}

// Reserve reserves one forwarding turn of the session at rate per second
// with a burst of burst, and tells how long to wait for it. When that is
// more than most, it reserves nothing and says false. Turns come in the
// order they are reserved.
func (s *Session) Reserve(now time.Time, rate, burst float64, most time.Duration) (time.Duration, bool) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.rateAt.IsZero() {
		s.rateTokens, s.rateAt = burst, now
	}
	s.rateTokens = min(burst, s.rateTokens+now.Sub(s.rateAt).Seconds()*rate)
	s.rateAt = now
	delay := time.Duration(0)
	if s.rateTokens < 1 {
		delay = time.Duration((1 - s.rateTokens) / rate * float64(time.Second))
	}
	if delay > most {
		return 0, false
	}
	s.rateTokens--
	return delay, true
}
