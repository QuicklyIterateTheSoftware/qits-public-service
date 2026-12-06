// Package routing holds the live routes: which session serves which claimed
// prefix, and which session a public request goes to.
//
// A prefix is /seg(/seg)*, each segment [a-z0-9][a-z0-9._-]*, no trailing
// slash. A request path matches the longest claimed prefix on a segment
// boundary. Sessions of one principal share a prefix, round-robin; a session
// of another principal cannot claim a prefix that overlaps a held one.
package routing

import (
	"net"
	"regexp"
	"strings"
	"sync"
)

// The refusal reasons of the registration API (contract C3).
const (
	NotDeclared = "not-declared"
	HeldByOther = "held-by-other"
	BadIdentity = "bad-identity"
	Reserved    = "reserved"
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

// Session is one registered connection of a claiming service.
type Session struct {
	// ID tells sessions apart in logs.
	ID string
	// Principal is "application:<name>", from the client certificate.
	Principal string
	// Service and Version are what the claim said, for logs.
	Service, Version string
	// Open opens a stream to the service: one public request.
	Open func() (net.Conn, error)

	prefixes []string
	draining bool
}

// Registry is the live route table.
type Registry struct {
	mu       sync.Mutex
	sessions map[*Session]bool
	routes   map[string][]*Session
	next     map[string]int
	changed  chan struct{}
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

// Claim gives s exactly the prefixes, replacing what it held. It refuses all
// of them when one overlaps a prefix a session of another principal holds:
// it returns that prefix. A draining session claims nothing.
func (r *Registry) Claim(s *Session, prefixes []string) (refused string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.draining {
		return "", false
	}
	for _, p := range prefixes {
		for held, list := range r.routes {
			if !Overlaps(p, held) {
				continue
			}
			for _, other := range list {
				if other.Principal != s.Principal {
					return p, false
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
	return "", true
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

// Revoke drops every route whose prefix granted no longer gives to the
// session's principal. It returns what each session lost.
func (r *Registry) Revoke(granted func(principal, prefix string) bool) map[*Session][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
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

// Prefixes is what s holds now.
func (r *Registry) Prefixes(s *Session) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), s.prefixes...)
}
