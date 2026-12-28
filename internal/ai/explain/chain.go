// SPDX-License-Identifier: Apache-2.0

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
	FollowUp bool      // reopened: the earlier alerts are included as context

	newScore float64 // highest score since the chain was (re)opened
	context  int     // the first alerts, reported before the chain was reopened
}

// chainKey identifies a chain by its root process: a pid alone may be reused.
// The start is 0 in alerts of sensors that did not report it.
type chainKey struct {
	pid     uint32
	startNs uint64
}

func keyOf(a *alert.Alert) chainKey { return chainKey{a.ChainID(), a.ChainStartNs()} }

// CollectorConfig tunes when a chain is "closed" and worth a diagnosis.
type CollectorConfig struct {
	Settle    time.Duration // quiet time after the last alert before the chain is closed
	MinScore  float64       // minimum highest score for the chain to be explained
	MaxChains int           // chains open at the same time (bounded memory)
	MaxAlerts int           // alerts kept per chain
	Remember  time.Duration // how long a closed chain is kept for late alerts
}

func DefaultCollectorConfig() CollectorConfig {
	return CollectorConfig{Settle: 5 * time.Second, MinScore: 5, MaxChains: 1024, MaxAlerts: 32, Remember: 2 * time.Minute}
}

// Collector accumulates alerts per chain. Not safe for concurrent use.
type Collector struct {
	cfg    CollectorConfig
	chains map[chainKey]*Chain

	closed map[chainKey]Chain // recently closed, at most MaxChains
	urgent []Chain            // sensor_degraded: no chain, reported at once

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
	return &Collector{cfg: cfg, chains: make(map[chainKey]*Chain), closed: make(map[chainKey]Chain)}
}

// Add assigns the alert to its chain. rate_spike alerts are statistical and
// belong to no chain: they are counted and ignored. sensor_degraded belongs to
// none either, but is always handed out by the next Ready or Drain.
func (c *Collector) Add(a alert.Alert, now time.Time) {
	if a.Kind == alert.SensorDegraded {
		if len(c.urgent) >= c.cfg.MaxChains {
			c.dropped++
			return
		}
		c.urgent = append(c.urgent, Chain{Alerts: []alert.Alert{a}, MaxScore: a.Score, First: now, Last: now})
		return
	}
	id := keyOf(&a)
	if id.pid == 0 {
		c.ignored++
		return
	}
	ch, ok := c.chains[id]
	if !ok {
		if len(c.chains) >= c.cfg.MaxChains {
			c.dropped++
			return
		}
		ch = &Chain{ID: id.pid, First: now}
		if old, ok := c.closed[id]; ok && now.Sub(old.Last) <= c.cfg.Remember {
			*ch = old
			ch.newScore, ch.context = 0, len(old.Alerts)
			ch.FollowUp = old.MaxScore >= c.cfg.MinScore // it was reported
			delete(c.closed, id)
		}
		c.chains[id] = ch
	}
	ch.Last = now
	ch.newScore = max(ch.newScore, a.Score)
	if a.Score > ch.MaxScore {
		ch.MaxScore = a.Score
	}
	if len(ch.Alerts) >= c.cfg.MaxAlerts {
		c.dropped++
		i := c.victim(ch, a.Score)
		if i < 0 {
			return
		}
		ch.Alerts = append(ch.Alerts[:i:i], ch.Alerts[i+1:]...)
		if i < ch.context {
			ch.context--
		}
	}
	ch.Alerts = append(ch.Alerts, a)
}

// victim picks the alert of a full chain that makes room for a new one of the
// given score, or -1 to drop the new one. The most severe are kept: the oldest
// of the lowest score goes, so that a flood of minor alerts cannot push out the
// connection that matters. Half of the room is reserved for new alerts worth
// explaining by themselves, however severe the earlier context: a follow-up
// must show what caused it.
func (c *Collector) victim(ch *Chain, score float64) int {
	worth := func(i int) bool { return i >= ch.context && ch.Alerts[i].Score >= c.cfg.MinScore }
	kept, low, lowOther := 0, 0, -1
	for i := range ch.Alerts {
		if ch.Alerts[i].Score < ch.Alerts[low].Score {
			low = i
		}
		if worth(i) {
			kept++
		} else if lowOther < 0 || ch.Alerts[i].Score < ch.Alerts[lowOther].Score {
			lowOther = i
		}
	}
	if score >= c.cfg.MinScore && lowOther >= 0 && kept < max(c.cfg.MaxAlerts/2, 1) {
		return lowOther
	}
	if ch.Alerts[low].Score < score {
		return low
	}
	return -1
}

// MakeRoom closes what must be handed out so that Add does not drop a for lack
// of chains: the chain quiet for longest, or the waiting sensor_degraded. It is
// for input that can wait, such as a saved file; a live sensor cannot.
func (c *Collector) MakeRoom(a alert.Alert) []Chain {
	if a.Kind == alert.SensorDegraded {
		if len(c.urgent) < c.cfg.MaxChains {
			return nil
		}
		return c.take(func(*Chain) bool { return false })
	}
	id := keyOf(&a)
	if _, open := c.chains[id]; open || id.pid == 0 || len(c.chains) < c.cfg.MaxChains {
		return nil
	}
	var oldest *Chain
	for _, ch := range c.chains {
		if oldest == nil || ch.Last.Before(oldest.Last) {
			oldest = ch
		}
	}
	return c.take(func(ch *Chain) bool { return ch == oldest })
}

// Ready returns the closed chains (no alert for at least Settle) whose score
// is high enough, in arrival order, and removes them. Closed chains below
// the threshold are discarded.
func (c *Collector) Ready(now time.Time) []Chain {
	for id, ch := range c.closed {
		if now.Sub(ch.Last) > c.cfg.Remember {
			delete(c.closed, id)
		}
	}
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
		if c.cfg.Remember > 0 && len(c.closed) < c.cfg.MaxChains {
			c.closed[id] = *ch
		}
		// Earlier alerts are context only: a follow-up needs a new alert that
		// is worth explaining by itself.
		if ch.newScore >= c.cfg.MinScore {
			out = append(out, *ch)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First.Before(out[j].First) })
	out = append(c.urgent, out...)
	c.urgent = nil
	return out
}

// Open is the number of chains still open.
func (c *Collector) Open() int { return len(c.chains) }

// Ignored and Dropped expose the counters for logging.
func (c *Collector) Ignored() uint64 { return c.ignored }
func (c *Collector) Dropped() uint64 { return c.dropped }
