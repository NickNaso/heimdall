// Package explain is Heimdall's cold path: it groups alerts by process chain
// and asks a model (an LLM or offline rules) for a diagnosis.
// It is fully decoupled from the hot path: it reads the JSON alerts produced
// by `heimdall -json`, so a slow model never slows down the ring buffer.
package explain

import (
	"sort"
	"time"

	"github.com/NickNaso/heimdall/internal/alert"
)

// Chain is the set of alerts belonging to the same process chain.
type Chain struct {
	ID       uint32 // root pid
	Alerts   []alert.Alert
	MaxScore float64
	First    time.Time
	Last     time.Time // when the last alert was received (collector's clock)
}

// CollectorConfig tunes when a chain is "closed" and worth a diagnosis.
type CollectorConfig struct {
	Settle    time.Duration // quiet time after the last alert before the chain is closed
	MinScore  float64       // minimum highest score for the chain to be explained
	MaxChains int           // chains open at the same time (bounded memory)
	MaxAlerts int           // alerts kept per chain
}

func DefaultCollectorConfig() CollectorConfig {
	return CollectorConfig{Settle: 5 * time.Second, MinScore: 5, MaxChains: 1024, MaxAlerts: 32}
}

// Collector accumulates alerts per chain. Not safe for concurrent use.
type Collector struct {
	cfg    CollectorConfig
	chains map[uint32]*Chain

	ignored uint64 // alerts without a chain (rate_spike)
	dropped uint64 // alerts lost to the memory limits
}

func NewCollector(cfg CollectorConfig) *Collector {
	if cfg.MaxChains <= 0 {
		cfg.MaxChains = 1
	}
	if cfg.MaxAlerts <= 0 {
		cfg.MaxAlerts = 1
	}
	return &Collector{cfg: cfg, chains: make(map[uint32]*Chain)}
}

// Add assigns the alert to its chain. rate_spike alerts are statistical and
// belong to no chain: they are counted and ignored.
func (c *Collector) Add(a alert.Alert, now time.Time) {
	id := a.ChainID()
	if id == 0 {
		c.ignored++
		return
	}
	ch, ok := c.chains[id]
	if !ok {
		if len(c.chains) >= c.cfg.MaxChains {
			c.dropped++
			return
		}
		ch = &Chain{ID: id, First: now}
		c.chains[id] = ch
	}
	ch.Last = now
	if a.Score > ch.MaxScore {
		ch.MaxScore = a.Score
	}
	if len(ch.Alerts) >= c.cfg.MaxAlerts {
		c.dropped++
		return
	}
	ch.Alerts = append(ch.Alerts, a)
}

// Ready returns the closed chains (no alert for at least Settle) whose score
// is high enough, in arrival order, and removes them. Closed chains below
// the threshold are discarded.
func (c *Collector) Ready(now time.Time) []Chain {
	return c.take(func(ch *Chain) bool { return now.Sub(ch.Last) >= c.cfg.Settle })
}

// Drain closes every open chain (end of input or shutdown).
func (c *Collector) Drain() []Chain {
	return c.take(func(*Chain) bool { return true })
}

func (c *Collector) take(closed func(*Chain) bool) []Chain {
	var out []Chain
	for id, ch := range c.chains {
		if !closed(ch) {
			continue
		}
		delete(c.chains, id)
		if ch.MaxScore >= c.cfg.MinScore {
			out = append(out, *ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First.Before(out[j].First) })
	return out
}

// Open is the number of chains still open.
func (c *Collector) Open() int { return len(c.chains) }

// Ignored and Dropped expose the counters for logging.
func (c *Collector) Ignored() uint64 { return c.ignored }
func (c *Collector) Dropped() uint64 { return c.dropped }
