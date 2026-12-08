package ai

// Novelty ricorda le chiavi già viste (es. binari eseguiti, coppie padre→figlio)
// e dice se una chiave compare per la prima volta. La capacità è limitata:
// raggiunto il limite le chiavi nuove non vengono più memorizzate né segnalate,
// e vengono contate in Overflow. Non è safe per uso concorrente.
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

// Observe memorizza k e restituisce true se non era mai stata vista.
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
