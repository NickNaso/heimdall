package ai

// Novelty remembers keys already seen (e.g. executed binaries, parent→child
// pairs) and reports whether a key shows up for the first time. Capacity is
// bounded: once full, new keys are neither stored nor reported, and are
// counted in Overflow. Not safe for concurrent use.
type Novelty[K comparable] struct {
	seen     map[K]struct{}
	max      int
	overflow uint64
}

func NewNovelty[K comparable](max int) *Novelty[K] {
	if max <= 0 {
		max = 1
	}
	return &Novelty[K]{seen: make(map[K]struct{}), max: max}
}

// Observe stores k and returns true if it had never been seen.
func (n *Novelty[K]) Observe(k K) bool {
	if _, ok := n.seen[k]; ok {
		return false
	}
	if len(n.seen) >= n.max {
		n.overflow++
		return false
	}
	n.seen[k] = struct{}{}
	return true
}

func (n *Novelty[K]) Len() int         { return len(n.seen) }
func (n *Novelty[K]) Overflow() uint64 { return n.overflow }
