// Package bounded holds state per key in a map of fixed size that never
// forgets a key that still carries information. Keys come from clients
// (addresses, principals), so the map must not grow without bound; but
// emptying it when full would let a client that rotates keys reset its own
// limits and everyone's.
package bounded

import "container/list"

// Map holds at most Max entries, the least recently used last. A new key
// at capacity takes the place of the least recently used entry only when
// Idle says that entry carries no information any more (a bucket full
// again, a time long past); otherwise the new key is not stored and the
// caller uses its shared overflow state. Each insert looks at one entry.
// Not safe for concurrent use.
type Map[K comparable, V any] struct {
	Max  int
	Idle func(V) bool

	ll *list.List
	m  map[K]*list.Element
}

type entry[K comparable, V any] struct {
	key K
	val V
}

// Get returns the value of k and marks it used.
func (b *Map[K, V]) Get(k K) (V, bool) {
	if e, ok := b.m[k]; ok {
		b.ll.MoveToFront(e)
		return e.Value.(*entry[K, V]).val, true
	}
	var zero V
	return zero, false
}

// Put stores v under a new key k and tells whether there was room.
func (b *Map[K, V]) Put(k K, v V) bool {
	if b.m == nil {
		b.m, b.ll = map[K]*list.Element{}, list.New()
	}
	if e, ok := b.m[k]; ok {
		e.Value.(*entry[K, V]).val = v
		b.ll.MoveToFront(e)
		return true
	}
	if b.ll.Len() >= b.Max {
		last := b.ll.Back()
		if last == nil || !b.Idle(last.Value.(*entry[K, V]).val) {
			return false
		}
		b.ll.Remove(last)
		delete(b.m, last.Value.(*entry[K, V]).key)
	}
	b.m[k] = b.ll.PushFront(&entry[K, V]{key: k, val: v})
	return true
}

// Len is the number of entries.
func (b *Map[K, V]) Len() int {
	if b.ll == nil {
		return 0
	}
	return b.ll.Len()
}
