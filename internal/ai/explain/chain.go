// Package explain è il cold path di Heimdall: raggruppa gli alert per catena
// di processi e ne chiede una diagnosi a un modello (LLM o regole offline).
// È completamente disaccoppiato dall'hot path: legge gli alert JSON prodotti
// da `heimdall -json`, quindi un modello lento non rallenta mai il ring buffer.
package explain

import (
	"sort"
	"time"

	"github.com/NickNaso/heimdall/internal/alert"
)

// Chain è l'insieme degli alert di una stessa catena di processi.
type Chain struct {
	ID       uint32 // pid della radice
	Alerts   []alert.Alert
	MaxScore float64
	First    time.Time
	Last     time.Time // ricezione dell'ultimo alert (orologio del collector)
}

// CollectorConfig regola quando una catena è "chiusa" e merita una diagnosi.
type CollectorConfig struct {
	Settle    time.Duration // silenzio dopo l'ultimo alert prima di chiudere la catena
	MinScore  float64       // punteggio massimo minimo perché la catena venga spiegata
	MaxChains int           // catene aperte contemporaneamente (memoria limitata)
	MaxAlerts int           // alert conservati per catena
}

func DefaultCollectorConfig() CollectorConfig {
	return CollectorConfig{Settle: 5 * time.Second, MinScore: 5, MaxChains: 1024, MaxAlerts: 32}
}

// Collector accumula gli alert per catena. Non è safe per uso concorrente.
type Collector struct {
	cfg    CollectorConfig
	chains map[uint32]*Chain

	ignored uint64 // alert senza catena (rate_spike)
	dropped uint64 // alert persi per i limiti di memoria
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

// Add assegna l'alert alla sua catena. I rate_spike sono statistici e non
// appartengono a una catena: vengono contati e ignorati.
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

// Ready restituisce le catene chiuse (nessun alert da almeno Settle) con
// punteggio sufficiente, in ordine di arrivo, e le rimuove. Le catene chiuse
// sotto soglia vengono scartate.
func (c *Collector) Ready(now time.Time) []Chain {
	return c.take(func(ch *Chain) bool { return now.Sub(ch.Last) >= c.cfg.Settle })
}

// Drain chiude tutte le catene aperte (fine input o arresto).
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

// Open è il numero di catene ancora aperte.
func (c *Collector) Open() int { return len(c.chains) }

// Ignored e Dropped espongono i contatori per i log.
func (c *Collector) Ignored() uint64 { return c.ignored }
func (c *Collector) Dropped() uint64 { return c.dropped }
