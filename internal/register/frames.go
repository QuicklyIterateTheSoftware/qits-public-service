package register

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// The yamux frame header: version, type, flags, stream id, length.
const (
	headerSize = 12
	typeData   = 0
	typeWindow = 1
	typePing   = 2
	flagSYN    = 1
)

// Ping limits. A yamux keepalive pings every 30 s; pingBurst pings at once
// and then one per pingEvery are far above that.
const (
	pingBurst = 8
	pingEvery = time.Second
)

// errEnded is the read error that makes yamux end a session the guard
// refused.
var errEnded = errors.New("qits-public: session ended by the frame guard")

// guard reads the service's yamux frames before yamux does and ends the
// session when the service:
//   - sends pings faster than the limit (PingFlood): yamux v0.1.2 starts one
//     goroutine for each ping it answers, so a flood would hold thousands;
//   - opens a stream after its control stream (StreamOpened): only
//     qits-public opens streams, and yamux would buffer the data of such a
//     stream until it closes.
//
// The check runs on the bytes as they arrive, so yamux never sees the frame
// that broke a rule.
type guard struct {
	net.Conn
	now func() time.Time

	mu      sync.Mutex
	reason  string
	hdr     [headerSize]byte
	have    int    // header bytes read so far
	payload uint32 // data bytes still to skip
	opened  bool   // the control stream is open
	tokens  float64
	last    time.Time
}

func newGuard(c net.Conn) *guard {
	return &guard{Conn: c, now: time.Now, tokens: pingBurst}
}

func (g *guard) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reason != "" {
		return 0, errEnded
	}
	if reason := g.scan(p[:n]); reason != "" {
		g.reason = reason
		_ = g.Conn.Close()
		return 0, errEnded
	}
	return n, err
}

// Reason is why the guard ended the session, or "".
func (g *guard) Reason() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reason
}

// scan follows the frames in b. The caller holds mu.
func (g *guard) scan(b []byte) string {
	for len(b) > 0 {
		if g.payload > 0 {
			skip := min(uint32(len(b)), g.payload)
			g.payload -= skip
			b = b[skip:]
			continue
		}
		k := copy(g.hdr[g.have:], b)
		g.have += k
		b = b[k:]
		if g.have < headerSize {
			return ""
		}
		g.have = 0
		if reason := g.frame(); reason != "" {
			return reason
		}
	}
	return ""
}

// frame checks one complete header. The caller holds mu.
func (g *guard) frame() string {
	typ := g.hdr[1]
	flags := binary.BigEndian.Uint16(g.hdr[2:])
	length := binary.BigEndian.Uint32(g.hdr[8:])
	switch typ {
	case typeData:
		g.payload = length
		fallthrough
	case typeWindow:
		if flags&flagSYN != 0 {
			if g.opened {
				return StreamOpened
			}
			g.opened = true
		}
	case typePing:
		if flags&flagSYN != 0 {
			now := g.now()
			if !g.last.IsZero() {
				g.tokens = min(pingBurst, g.tokens+now.Sub(g.last).Seconds()/pingEvery.Seconds())
			}
			g.last = now
			if g.tokens < 1 {
				return PingFlood
			}
			g.tokens--
		}
	}
	return ""
}
