package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-public-service/internal/bounded"
	"qits.wohlben.eu/qits-public-service/internal/claims"
)

// Download keys (qits-5197). A path the claim table does not grant as open
// (a claim with access key, or a path no claim covers) answers only to a
// request with a valid key, before the route lookup: so a stranger learns
// neither the table nor which service is up. Package keys checks a key.

// KeyHeader carries a download key; basic auth's password and the query
// parameter k are read after it.
const KeyHeader = "Qits-Key"

// keyQuery is the query parameter that carries a key.
const keyQuery = "k"

// The one answer to every refused key: missing, malformed, unknown kid, bad
// signature, expired, ended. The realm is a constant and says nothing about
// the reason; docker and curl send basic auth only after the header.
const (
	keyRefusedBody       = "401 a valid key is required"
	keyRefusedAuthHeader = `Basic realm="qits"`
)

// credential is the key a request carries, first found wins: the header
// Qits-Key, the password of basic auth (any user), the query parameter k.
func credential(r *http.Request) (string, bool) {
	if v := r.Header.Values(KeyHeader); len(v) > 0 {
		return v[0], true
	}
	if _, password, ok := r.BasicAuth(); ok {
		return password, true
	}
	return queryKey(r.URL.RawQuery)
}

// queryKey is the value of the first k of q, its name and value decoded as
// url.ParseQuery decodes them. A k whose value does not decode is found and
// empty, so it refuses.
func queryKey(q string) (string, bool) {
	for q != "" {
		var pair string
		pair, q, _ = strings.Cut(q, "&")
		name, value, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err != nil || n != keyQuery {
			continue
		}
		v, err := url.QueryUnescape(value)
		if err != nil {
			return "", true
		}
		return v, true
	}
	return "", false
}

// withoutKeyQuery is q with every k pair removed and the rest unchanged.
func withoutKeyQuery(q string) string {
	if q == "" {
		return q
	}
	pairs := strings.Split(q, "&")
	kept := pairs[:0]
	for _, pair := range pairs {
		name, _, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err == nil && n == keyQuery {
			continue
		}
		kept = append(kept, pair)
	}
	return strings.Join(kept, "&")
}

// stripKeys removes every place a key may travel in before the request goes
// to a service: the header Qits-Key, an Authorization of the Basic scheme
// and the query parameter k. On every request, open paths too: a key must
// never reach a service.
func stripKeys(out *http.Request) {
	out.Header.Del(KeyHeader)
	if auth := out.Header.Values("Authorization"); len(auth) > 0 {
		var kept []string
		for _, v := range auth {
			scheme, _, _ := strings.Cut(strings.TrimSpace(v), " ")
			if !strings.EqualFold(scheme, "basic") {
				kept = append(kept, v)
			}
		}
		if len(kept) == 0 {
			out.Header.Del("Authorization")
		} else {
			out.Header["Authorization"] = kept
		}
	}
	if out.URL.RawQuery != "" {
		out.URL.RawQuery = withoutKeyQuery(out.URL.RawQuery)
	}
}

// keyedHeaders are set on every answer to a request with a valid key, over
// the service's own: the key may sit in the URL, so no Referer carries it
// on and no shared cache keeps the answer.
func keyedHeaders(h http.Header) {
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
}

// The refused keys per address: refusedBurst at once, then refusedRate per
// second (10 a minute), for an IPv4 address or an IPv6 /64. Past it an
// address's requests without a valid key answer 429; a valid key spends
// nothing here and still passes. The map is bounded like addrRates.
const (
	refusedRate  = 10.0 / 60
	refusedBurst = 10
	maxRefused   = 30000
)

type refusedRates struct {
	mu       sync.Mutex
	max      int // 0: maxRefused
	buckets  *bounded.Map[string, *bucket]
	overflow *bucket
}

// allow takes one refusal of source and tells whether it had room. No
// source (shared addresses): always.
func (a *refusedRates) allow(source string, now time.Time) bool {
	if source == "" {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.buckets == nil {
		a.buckets = &bounded.Map[string, *bucket]{Max: orDefaultInt(a.max, maxRefused), Idle: func(b *bucket) bool {
			return b.tokens+time.Since(b.at).Seconds()*b.rate >= b.burst
		}}
	}
	b, ok := a.buckets.Get(source)
	if !ok {
		b = &bucket{tokens: refusedBurst, rate: refusedRate, burst: refusedBurst, at: now}
		if !a.buckets.Put(source, b) {
			if a.overflow == nil {
				a.overflow = &bucket{tokens: refusedBurst, rate: refusedRate, burst: refusedBurst, at: now}
			}
			b = a.overflow
		}
	}
	b.refill(now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// checkKey lets a request on path p go on, or answers 401 or 429 and tells
// that it did. keyed tells whether the request carries a valid key (then
// the answer gets keyedHeaders, on an open path too). A wrong key on an open
// path is no refusal.
func (h *Handler) checkKey(w http.ResponseWriter, r *http.Request, p string, now time.Time) (keyed, answered bool) {
	var table *claims.Table
	if h.Table != nil {
		table = h.Table()
	}
	key, found := credential(r)
	if found && h.Keys != nil && h.Keys.Valid(key, now) {
		// On an open path too: a link may carry the key in its query
		// while its path is still open.
		keyedHeaders(w.Header())
		return true, false
	}
	if table.Access(p) == claims.AccessOpen {
		// An open path goes on as before, with or without a key.
		return false, false
	}
	var source string
	if s := h.sources(r.RemoteAddr); len(s) > 0 {
		source = s[0]
	}
	if !h.refusedKeys.allow(source, now) {
		h.Stats.KeyLimited()
		w.Header().Set("Retry-After", "6")
		http.Error(w, "429 too many requests", http.StatusTooManyRequests)
		return false, true
	}
	h.Stats.KeyRefused()
	w.Header().Set("WWW-Authenticate", keyRefusedAuthHeader)
	http.Error(w, keyRefusedBody, http.StatusUnauthorized)
	return false, true
}
