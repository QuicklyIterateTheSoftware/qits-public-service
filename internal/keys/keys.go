// Package keys checks download keys (qits-5197): a path the claim table does
// not grant as open answers only to a request that carries a valid key.
//
//	qk1.<kid>.<payload>.<sig>
//
// All parts are unpadded base64url. kid is the first 8 bytes of the sha256
// of the issuer's Ed25519 public key; payload is the 16-byte key id and the
// expiry (uint64 big-endian, Unix seconds); sig is the Ed25519 signature
// over "qits-download-key/1\n" + kid + "." + payload, the ASCII as it stands
// in the key. A key is 135 characters; anything else is malformed.
//
// qits-public dials nothing (qits-3523), so a key is checked offline: the
// issuers send their public keys and the key ids they ended over their
// registration sessions (package register), and Store holds them in memory.
package keys

import (
	"container/heap"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// Prefix starts every key.
	Prefix = "qk1."
	// Length is the length of every key.
	Length = 135
	// signedPrefix starts the signed bytes.
	signedPrefix = "qits-download-key/1\n"

	kidBytes     = 8
	idBytes      = 16
	payloadBytes = idBytes + 8

	// MaxIssuerKeys is how many public keys one issuer holds; the oldest
	// seen goes first.
	MaxIssuerKeys = 8
	// MaxEnded is how many ended key ids one issuer holds; the one whose
	// until is nearest goes first.
	MaxEnded = 4096
	// MaxKeysPerLine and MaxEndedPerLine bound one control line.
	MaxKeysPerLine  = 4
	MaxEndedPerLine = 256
)

// enc decodes strictly: a part with non-zero padding bits is malformed, so
// no two spellings name the same bytes.
var enc = base64.RawURLEncoding.Strict()

// Kid is the kid of an Ed25519 public key.
func Kid(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return enc.EncodeToString(sum[:kidBytes])
}

// Sign makes the key with id and expiry, signed by priv. The issuers make
// keys; qits-public only checks them. Here for tests and the vector.
func Sign(priv ed25519.PrivateKey, id [idBytes]byte, expiry time.Time) string {
	payload := make([]byte, payloadBytes)
	copy(payload, id[:])
	binary.BigEndian.PutUint64(payload[idBytes:], uint64(expiry.Unix()))
	head := Kid(priv.Public().(ed25519.PublicKey)) + "." + enc.EncodeToString(payload)
	return Prefix + head + "." + enc.EncodeToString(ed25519.Sign(priv, []byte(signedPrefix+head)))
}

// parsed is a well-formed key.
type parsed struct {
	kid    string
	id     string // base64url of the 16 id bytes
	expiry uint64
	signed []byte
	sig    []byte
}

var errMalformed = errors.New("keys: malformed")

func parse(key string) (parsed, error) {
	if len(key) != Length || !strings.HasPrefix(key, Prefix) {
		return parsed{}, errMalformed
	}
	parts := strings.Split(key[len(Prefix):], ".")
	if len(parts) != 3 {
		return parsed{}, errMalformed
	}
	kid, err := enc.DecodeString(parts[0])
	if err != nil || len(kid) != kidBytes {
		return parsed{}, errMalformed
	}
	payload, err := enc.DecodeString(parts[1])
	if err != nil || len(payload) != payloadBytes {
		return parsed{}, errMalformed
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return parsed{}, errMalformed
	}
	return parsed{
		kid:    parts[0],
		id:     enc.EncodeToString(payload[:idBytes]),
		expiry: binary.BigEndian.Uint64(payload[idBytes:]),
		signed: []byte(signedPrefix + parts[0] + "." + parts[1]),
		sig:    sig,
	}, nil
}

// PublicKey reads one public key of an issuer-keys line: base64url of 32
// bytes.
func PublicKey(s string) (ed25519.PublicKey, bool) {
	b, err := enc.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// ValidID tells whether s is a key id as an ended line names it: base64url
// of 16 bytes, 22 characters.
func ValidID(s string) bool {
	b, err := enc.DecodeString(s)
	return err == nil && len(b) == idBytes
}

// Ended is one ended key id, kept until Until.
type Ended struct {
	ID    string
	Until time.Time
}

// Store holds what the issuers sent: their public keys and the key ids they
// ended. It is bounded per issuer; the issuers are the claim table's, a
// fixed list. Safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	issuers map[string]*issuer
}

type issuer struct {
	keys  []ed25519.PublicKey // oldest seen first
	kids  []string
	ended endedSet
}

func (s *Store) issuer(principal string) *issuer {
	if s.issuers == nil {
		s.issuers = map[string]*issuer{}
	}
	is := s.issuers[principal]
	if is == nil {
		is = &issuer{ended: endedSet{index: map[string]*endedEntry{}}}
		s.issuers[principal] = is
	}
	return is
}

// AddKeys trusts pubs as principal's from now on. A key seen again counts as
// seen now; past MaxIssuerKeys the oldest seen goes. The keys stay when the
// session that sent them ends.
func (s *Store) AddKeys(principal string, pubs []ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	is := s.issuer(principal)
	for _, p := range pubs {
		for i, k := range is.keys {
			if k.Equal(p) {
				is.keys = append(is.keys[:i], is.keys[i+1:]...)
				is.kids = append(is.kids[:i], is.kids[i+1:]...)
				break
			}
		}
		is.keys = append(is.keys, append(ed25519.PublicKey(nil), p...))
		is.kids = append(is.kids, Kid(p))
		if len(is.keys) > MaxIssuerKeys {
			is.keys, is.kids = is.keys[1:], is.kids[1:]
		}
	}
}

// End records key ids principal ended. An until not after now is ignored;
// past MaxEnded the entry with the nearest until goes.
func (s *Store) End(principal string, ended []Ended, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	is := s.issuer(principal)
	is.ended.prune(now)
	for _, e := range ended {
		if !e.Until.After(now) {
			continue
		}
		is.ended.add(e.ID, e.Until)
	}
}

// Valid tells whether key is a valid download key at now: well formed, of a
// kid an issuer sent in issuer-keys, its signature verifies with that key,
// now is before its expiry and its issuer has not ended it.
func (s *Store) Valid(key string, now time.Time) bool {
	k, err := parse(key)
	if err != nil {
		return false
	}
	if uint64(max(now.Unix(), 0)) >= k.expiry {
		return false
	}
	type candidate struct {
		principal string
		pub       ed25519.PublicKey
	}
	var found []candidate
	s.mu.RLock()
	for principal, is := range s.issuers {
		for i, kid := range is.kids {
			if subtle.ConstantTimeCompare([]byte(kid), []byte(k.kid)) == 1 {
				found = append(found, candidate{principal, is.keys[i]})
			}
		}
	}
	s.mu.RUnlock()
	for _, c := range found {
		if !ed25519.Verify(c.pub, k.signed, k.sig) {
			continue
		}
		s.mu.RLock()
		until, ended := s.issuers[c.principal].ended.until(k.id)
		s.mu.RUnlock()
		if ended && now.Before(until) {
			return false
		}
		return true
	}
	return false
}

// endedSet is a map of key ids with a min-heap on until.
type endedSet struct {
	index map[string]*endedEntry
	heap  endedHeap
}

type endedEntry struct {
	id    string
	until time.Time
	at    int
}

func (e *endedSet) until(id string) (time.Time, bool) {
	x, ok := e.index[id]
	if !ok {
		return time.Time{}, false
	}
	return x.until, true
}

// prune drops every entry whose until has passed.
func (e *endedSet) prune(now time.Time) {
	for len(e.heap) > 0 && !e.heap[0].until.After(now) {
		x := heap.Pop(&e.heap).(*endedEntry)
		delete(e.index, x.id)
	}
}

func (e *endedSet) add(id string, until time.Time) {
	if x, ok := e.index[id]; ok {
		if until.After(x.until) {
			x.until = until
			heap.Fix(&e.heap, x.at)
		}
		return
	}
	x := &endedEntry{id: id, until: until}
	heap.Push(&e.heap, x)
	e.index[id] = x
	if len(e.heap) > MaxEnded {
		y := heap.Pop(&e.heap).(*endedEntry)
		delete(e.index, y.id)
	}
}

// Held is how many public keys and ended key ids principal holds.
func (s *Store) Held(principal string) (keys, ended int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	is := s.issuers[principal]
	if is == nil {
		return 0, 0
	}
	return len(is.keys), len(is.ended.heap)
}

type endedHeap []*endedEntry

func (h endedHeap) Len() int           { return len(h) }
func (h endedHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h endedHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].at, h[j].at = i, j
}
func (h *endedHeap) Push(x any) {
	e := x.(*endedEntry)
	e.at = len(*h)
	*h = append(*h, e)
}
func (h *endedHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return e
}
