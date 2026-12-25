// Package stats counts what qits-public did and writes it as one summary
// log line per interval. qits-public exports no metrics (it opens no
// connection, qits-3523), so this line is what an operator reads instead.
package stats

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// Stats are the counters since the last summary. A nil *Stats counts
// nothing.
type Stats struct {
	mu            sync.Mutex
	served        map[string]int64
	notFound      int64
	unavailable   int64
	badRequest    int64
	failed        int64
	busy          int64
	suppressed    int64
	stalled       int64
	shed          int64
	publicShed    int64
	connRefused   int64
	connEvicted   int64
	streamFull    int64
	tooLarge      int64
	evicted       int64
	forwardFailed int64
	rateLimited   int64
	wrongName     int64
	misdirected   int64
	keyRefused    int64
	keyLimited    int64
}

func (s *Stats) add(f func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Served counts a public request forwarded on prefix.
func (s *Stats) Served(prefix string) {
	s.add(func() {
		if s.served == nil {
			s.served = map[string]int64{}
		}
		s.served[prefix]++
	})
}

// NotFound counts a 404.
func (s *Stats) NotFound() { s.add(func() { s.notFound++ }) }

// Unavailable counts a 503.
func (s *Stats) Unavailable() { s.add(func() { s.unavailable++ }) }

// BadRequest counts a 400.
func (s *Stats) BadRequest() { s.add(func() { s.badRequest++ }) }

// HandshakeFailed counts a failed registration handshake.
func (s *Stats) HandshakeFailed() { s.add(func() { s.failed++ }) }

// HandshakeBusy counts a registration handshake that found no slot before
// its handshake timed out.
func (s *Stats) HandshakeBusy() { s.add(func() { s.busy++ }) }

// HandshakeStalled counts a registration that sent no certificate within
// its deadline.
func (s *Stats) HandshakeStalled() { s.add(func() { s.stalled++ }) }

// HandshakeShed counts a registration closed while it waited for its
// certificate, to make room for a newer one.
func (s *Stats) HandshakeShed() { s.add(func() { s.shed++ }) }

// PublicHandshakeShed counts a connection closed during its TLS handshake
// to make room for a newer one.
func (s *Stats) PublicHandshakeShed() { s.add(func() { s.publicShed++ }) }

// ConnectionRefused counts a public connection closed after its handshake
// because the most public connections were open.
func (s *Stats) ConnectionRefused() { s.add(func() { s.connRefused++ }) }

// ConnectionEvicted counts an idle public connection closed to make room
// for a new one.
func (s *Stats) ConnectionEvicted() { s.add(func() { s.connEvicted++ }) }

// StreamRefused counts a public request answered 503 because the most
// forwarded requests were running.
func (s *Stats) StreamRefused() { s.add(func() { s.streamFull++ }) }

// RequestEvicted counts a forwarded request ended to make room for another.
func (s *Stats) RequestEvicted() { s.add(func() { s.evicted++ }) }

// ForwardFailed counts a forwarded request that broke off (the client or
// the service went away, a timeout) and got 502 or 504.
func (s *Stats) ForwardFailed() { s.add(func() { s.forwardFailed++ }) }

// RateLimited counts a request answered 429 for its address's rate.
func (s *Stats) RateLimited() { s.add(func() { s.rateLimited++ }) }

// KeyRefused counts a request answered 401 for want of a valid download key.
func (s *Stats) KeyRefused() { s.add(func() { s.keyRefused++ }) }

// KeyLimited counts a request without a valid key answered 429 because its
// address had too many refused keys.
func (s *Stats) KeyLimited() { s.add(func() { s.keyLimited++ }) }

// HandshakeTooLarge counts a TLS handshake closed because the client sent
// more than a handshake needs (a big ClientHello or client certificate).
func (s *Stats) HandshakeTooLarge() { s.add(func() { s.tooLarge++ }) }

// HandshakeWrongName counts a TLS handshake refused for a server name
// other than the public host.
func (s *Stats) HandshakeWrongName() { s.add(func() { s.wrongName++ }) }

// Misdirected counts a request answered 421 for another host.
func (s *Stats) Misdirected() { s.add(func() { s.misdirected++ }) }

// HandshakeLogSuppressed counts a failed registration handshake whose log
// line the limiter held back.
func (s *Stats) HandshakeLogSuppressed() { s.add(func() { s.suppressed++ }) }

// Summary is one interval's counts.
type Summary struct {
	Served                            map[string]int64
	NotFound, Unavailable             int64
	BadRequest                        int64
	HandshakesFailed, HandshakesBusy  int64
	HandshakeLogsSuppressed           int64
	HandshakesStalled, HandshakesShed int64
	// The memory limits: handshakes shed, connections refused, requests
	// refused for want of a forwarding place.
	PublicHandshakesShed, ConnectionsRefused, StreamsRefused int64
	ConnectionsEvicted                                       int64
	HandshakesTooLarge                                       int64
	RequestsEvicted                                          int64
	ForwardsFailed                                           int64
	RateLimited                                              int64
	HandshakesWrongName, Misdirected                         int64
	// KeysRefused are 401s for want of a valid key, KeysLimited the 429s
	// of the refused-key limit.
	KeysRefused, KeysLimited int64
}

// Take returns the counts and starts the next interval at zero.
func (s *Stats) Take() Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Summary{Served: s.served, NotFound: s.notFound, Unavailable: s.unavailable, BadRequest: s.badRequest,
		HandshakesFailed: s.failed, HandshakesBusy: s.busy, HandshakeLogsSuppressed: s.suppressed,
		HandshakesStalled: s.stalled, HandshakesShed: s.shed,
		PublicHandshakesShed: s.publicShed, ConnectionsRefused: s.connRefused, StreamsRefused: s.streamFull, ConnectionsEvicted: s.connEvicted,
		HandshakesTooLarge: s.tooLarge, RequestsEvicted: s.evicted, ForwardsFailed: s.forwardFailed, RateLimited: s.rateLimited,
		HandshakesWrongName: s.wrongName, Misdirected: s.misdirected, KeysRefused: s.keyRefused, KeysLimited: s.keyLimited}
	if out.Served == nil {
		out.Served = map[string]int64{}
	}
	s.served, s.notFound, s.unavailable, s.badRequest, s.failed, s.busy, s.suppressed, s.stalled, s.shed = nil, 0, 0, 0, 0, 0, 0, 0, 0
	s.publicShed, s.connRefused, s.streamFull, s.connEvicted, s.tooLarge, s.evicted, s.forwardFailed, s.rateLimited = 0, 0, 0, 0, 0, 0, 0, 0
	s.wrongName, s.misdirected, s.keyRefused, s.keyLimited = 0, 0, 0, 0
	return out
}

// Log writes one summary line and starts the next interval.
func (s *Stats) Log(log *slog.Logger, interval time.Duration) {
	sum := s.Take()
	prefixes := make([]string, 0, len(sum.Served))
	for p := range sum.Served {
		prefixes = append(prefixes, p)
	}
	sort.Strings(prefixes)
	served := make([]any, 0, len(prefixes))
	for _, p := range prefixes {
		served = append(served, slog.Int64(p, sum.Served[p]))
	}
	log.Info("public traffic summary", "event", "summary", "interval", interval.String(),
		slog.Group("served", served...), "notFound", sum.NotFound, "unavailable", sum.Unavailable,
		"badRequest", sum.BadRequest, "registrationHandshakesFailed", sum.HandshakesFailed,
		"registrationHandshakesBusy", sum.HandshakesBusy,
		"registrationHandshakeLogsSuppressed", sum.HandshakeLogsSuppressed,
		"registrationHandshakesStalled", sum.HandshakesStalled, "registrationHandshakesShed", sum.HandshakesShed,
		"handshakesShed", sum.PublicHandshakesShed, "connectionsRefused", sum.ConnectionsRefused, "connectionsEvicted", sum.ConnectionsEvicted,
		"handshakesTooLarge", sum.HandshakesTooLarge, "requestsRefusedFull", sum.StreamsRefused,
		"requestsEvicted", sum.RequestsEvicted, "forwardsFailed", sum.ForwardsFailed, "rateLimited", sum.RateLimited,
		"handshakesWrongName", sum.HandshakesWrongName, "misdirected", sum.Misdirected,
		"keysRefused", sum.KeysRefused, "keysLimited", sum.KeysLimited)
}

// Run writes a summary every interval until ctx ends.
func (s *Stats) Run(ctx context.Context, log *slog.Logger, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Log(log, interval)
		}
	}
}
