package server

import (
	"sync"
	"time"
)

// Limiter is a token bucket per source address: Burst tokens, one back
// every Refill. It never refuses a connection. qits-public uses it only to
// limit the log lines of failed registration handshakes, because the
// claiming services of one node share its address (and behind swarm's
// ingress every client shows the mesh's, qits-2797): a limit on connections
// by address would let anyone lock out every registration.
type Limiter struct {
	Burst  int
	Refill time.Duration
	// MaxAddresses bounds the memory: past it, full buckets are dropped
	// first, then all.
	MaxAddresses int

	mu      sync.Mutex
	buckets map[string]*bucket
	total   *bucket // all keys together: 4 bursts, refilled 4 times as fast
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

// Allow takes a token from addr's bucket and one from the total bucket,
// and reports whether there were both. An IPv6 address counts by its /64
// (SourceKey), and the total bucket bounds what many addresses can spend.
// A nil Limiter allows everything.
func (l *Limiter) Allow(addr string) bool {
	if l == nil {
		return true
	}
	addr = SourceKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	if l.total == nil {
		l.total = &bucket{tokens: float64(4 * l.Burst), at: now}
	}
	if l.Refill > 0 {
		l.total.tokens += 4 * float64(now.Sub(l.total.at)) / float64(l.Refill)
	}
	l.total.tokens = min(l.total.tokens, float64(4*l.Burst))
	l.total.at = now
	if l.total.tokens < 1 {
		return false
	}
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
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	l.total.tokens--
	return true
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
