package server

import (
	"sync"
	"time"
)

// Limiter limits failed registration handshakes per source address: a
// bucket of Burst tokens per address, one token back every Refill. A failed
// handshake takes a token; an address with no token left gets its next
// registration refused at the ClientHello, before any signature or
// certificate check is spent on it. Successful handshakes cost nothing.
//
// Behind swarm's ingress every client shows the mesh's address (qits-2797),
// so in practice the limit is one budget for all failed registrations, not
// one per client. Public (non-registration) handshakes are never limited.
type Limiter struct {
	Burst  int
	Refill time.Duration
	// MaxAddresses bounds the memory: past it, full buckets are dropped
	// first, then all.
	MaxAddresses int

	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (l *Limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// refilled brings b up to now. The caller holds mu.
func (l *Limiter) refilled(b *bucket, now time.Time) {
	if l.Refill > 0 {
		b.tokens += float64(now.Sub(b.at)) / float64(l.Refill)
	}
	if b.tokens > float64(l.Burst) {
		b.tokens = float64(l.Burst)
	}
	b.at = now
}

// Blocked tells whether addr has no token left.
func (l *Limiter) Blocked(addr string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[addr]
	if b == nil {
		return false
	}
	l.refilled(b, l.clock())
	return b.tokens < 1
}

// Fail takes a token from addr. It reports whether addr is now blocked.
func (l *Limiter) Fail(addr string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	b := l.buckets[addr]
	if b == nil {
		l.prune(now)
		b = &bucket{tokens: float64(l.Burst), at: now}
		l.buckets[addr] = b
	}
	l.refilled(b, now)
	b.tokens--
	if b.tokens < 0 {
		b.tokens = 0
	}
	return b.tokens < 1
}

// prune keeps the map under MaxAddresses. The caller holds mu.
func (l *Limiter) prune(now time.Time) {
	max := l.MaxAddresses
	if max <= 0 {
		max = 10000
	}
	if len(l.buckets) < max {
		return
	}
	for a, b := range l.buckets {
		l.refilled(b, now)
		if b.tokens >= float64(l.Burst) {
			delete(l.buckets, a)
		}
	}
	if len(l.buckets) >= max {
		l.buckets = map[string]*bucket{}
	}
}
