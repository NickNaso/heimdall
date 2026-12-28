// SPDX-License-Identifier: Apache-2.0

package ai

// Novelty remembers keys already seen (e.g. executed binaries, parent→child
// pairs) and reports whether a key shows up for the first time.
//
// Memory is bounded by two generations of at most max/2 keys each. New keys go
// into the current generation; when it is full it becomes the old one and the
// previous old generation is dropped. A key found in the old generation is
// moved back to the current one, so keys that keep being used survive (an
// approximate LRU, without per-key bookkeeping).
//
// It fails loud, never silent: a key that is not remembered is always
// reported as new. An attacker who floods the set can only evict old entries,
// which then raise alerts again (false positives); it cannot make a new key
// look known (false negatives). Evicted counts the keys dropped this way.
//
// Not safe for concurrent use.
type Novelty[K comparable] struct {
	cur, old map[K]struct{}
	gen      int // capacity of one generation
	evicted  uint64
}

func NewNovelty[K comparable](max int) *Novelty[K] {
	gen := max / 2
	if gen < 1 {
		gen = 1
	}
	return &Novelty[K]{cur: make(map[K]struct{}), old: make(map[K]struct{}), gen: gen}
}

// Observe stores k and returns true if it is not remembered: never seen, or
// seen so long ago that it was evicted.
func (n *Novelty[K]) Observe(k K) bool {
	if _, ok := n.cur[k]; ok {
		return false
	}
	if _, ok := n.old[k]; ok {
		delete(n.old, k)
		n.add(k)
		return false
	}
	n.add(k)
	return true
}

func (n *Novelty[K]) add(k K) {
	if len(n.cur) >= n.gen {
		// Rotate: drop the old generation and reuse its map, so steady-state
		// rotation does not allocate.
		n.evicted += uint64(len(n.old))
		clear(n.old)
		n.cur, n.old = n.old, n.cur
	}
	n.cur[k] = struct{}{}
}

// Len is the number of keys remembered.
func (n *Novelty[K]) Len() int { return len(n.cur) + len(n.old) }

// Evicted counts the keys forgotten to keep memory bounded. A non-zero value
// means the set filled up: either the host is very busy or someone is
// flooding it with new keys.
func (n *Novelty[K]) Evicted() uint64 { return n.evicted }
