package proxy

import (
	"context"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/routing"
)

// The request rates. Per address: 50 requests per second, a burst of 100,
// for an IPv4 address and an IPv6 /64; an IPv6 /56 twice and a /48 four
// times as much. A page load of a browser is far below the burst; a client
// past it gets 429 at once, forwarded nowhere. Per claiming session: 100
// requests per second, a burst of 100 (what the client libraries took
// before they dropped their own stream rate); more wait for their turn up
// to the queue wait, then 503.
const (
	addrRate     = 50
	addrBurst    = 100
	sessionRate  = 100
	sessionBurst = 100
	// maxRateKeys bounds the per-address buckets: past it, full ones are
	// dropped first, then all (about 100 bytes each, 3 MiB at most).
	maxRateKeys = 30000
)

type bucket struct {
	tokens float64
	at     time.Time
}

// refill brings b up to now at rate per second, at most burst.
func (b *bucket) refill(now time.Time, rate, burst float64) {
	b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*rate)
	b.at = now
}

// addrRates holds the per-address buckets.
type addrRates struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

// allow takes one request from every key of sources (narrowest first, the
// rate doubling per level) and tells whether each had room. No sources
// (shared addresses): always.
func (a *addrRates) allow(sources []string, now time.Time) bool {
	if len(sources) == 0 {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.buckets == nil {
		a.buckets = map[string]*bucket{}
	}
	bs := make([]*bucket, len(sources))
	for i, k := range sources {
		rate, burst := float64(int(addrRate)<<i), float64(int(addrBurst)<<i)
		b := a.buckets[k]
		if b == nil {
			a.prune(now)
			b = &bucket{tokens: burst, at: now}
			a.buckets[k] = b
		}
		b.refill(now, rate, burst)
		if b.tokens < 1 {
			return false
		}
		bs[i] = b
	}
	for _, b := range bs {
		b.tokens--
	}
	return true
}

// prune keeps the map under maxRateKeys. The caller holds mu.
func (a *addrRates) prune(now time.Time) {
	if len(a.buckets) < maxRateKeys {
		return
	}
	for k, b := range a.buckets {
		// The widest rate: a bucket full at it is full at any level.
		if b.tokens+now.Sub(b.at).Seconds()*addrRate >= float64(int(addrBurst)<<2) {
			delete(a.buckets, k)
		}
	}
	if len(a.buckets) >= maxRateKeys {
		a.buckets = map[string]*bucket{}
	}
}

// turn waits for sess's turn to forward a request, at most wait, and
// tells whether it came. Requests are served in the order they ask.
func turn(ctx context.Context, sess *routing.Session, wait time.Duration) bool {
	delay, ok := sess.Reserve(time.Now(), sessionRate, sessionBurst, wait)
	if !ok {
		return false
	}
	if delay <= 0 {
		return true
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
