package proxy

import (
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/bounded"
)

// The request rate per address: 50 requests per second, a burst of 100,
// for an IPv4 address and an IPv6 /64; an IPv6 /56 twice and a /48 four
// times as much. A page load of a browser is far below the burst; a client
// past it gets 429 at once, forwarded nowhere.
//
// There is no rate per claiming session: what a session receives is bound
// by concurrency, not by rate. At most 16 requests run on it at once, an
// address holds at most 4 of them, and each runs as fast as the service
// answers; a rate per session would be one bucket that a few addresses,
// each within its own rate, could use up for everyone.
const (
	addrRate  = 50
	addrBurst = 100
	// maxRateKeys bounds the per-address buckets (about 200 bytes each,
	// 6 MiB at most). At capacity a new key takes the place of the
	// least recently used bucket if that one is full again; otherwise it
	// shares one overflow bucket with every other new key.
	maxRateKeys = 30000
)

type bucket struct {
	tokens, rate, burst float64
	at                  time.Time
}

// refill brings b up to now.
func (b *bucket) refill(now time.Time) {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.at).Seconds()*b.rate)
	b.at = now
}

// addrRates holds the per-address buckets.
type addrRates struct {
	mu       sync.Mutex
	max      int // 0: maxRateKeys
	buckets  *bounded.Map[string, *bucket]
	overflow []*bucket // per level, for new keys past capacity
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
		a.buckets = &bounded.Map[string, *bucket]{Max: orDefaultInt(a.max, maxRateKeys), Idle: func(b *bucket) bool {
			return b.tokens+time.Since(b.at).Seconds()*b.rate >= b.burst
		}}
	}
	bs := make([]*bucket, len(sources))
	for i, k := range sources {
		rate, burst := float64(int(addrRate)<<i), float64(int(addrBurst)<<i)
		b, ok := a.buckets.Get(k)
		if !ok {
			b = &bucket{tokens: burst, rate: rate, burst: burst, at: now}
			if !a.buckets.Put(k, b) {
				for len(a.overflow) <= i {
					l := len(a.overflow)
					r, bu := float64(int(addrRate)<<l), float64(int(addrBurst)<<l)
					a.overflow = append(a.overflow, &bucket{tokens: bu, rate: r, burst: bu, at: now})
				}
				b = a.overflow[i]
			}
		}
		b.refill(now)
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
