package ai

import "fmt"

// BaselineConfig regola la baseline per-chiave.
type BaselineConfig struct {
	Alpha     float64 // peso EWMA per finestra (es. 0.05 ≈ memoria di ~20 finestre)
	Warmup    uint64  // finestre osservate prima che una chiave possa generare alert
	Threshold float64 // z-score minimo per segnalare un picco
	MinStd    float64 // deviazione standard minima (vedi EWMA.Std)
	MaxKeys   int     // limite di chiavi tracciate: la memoria resta limitata
}

// DefaultBaselineConfig è un punto di partenza prudente (pochi falsi positivi).
func DefaultBaselineConfig() BaselineConfig {
	return BaselineConfig{Alpha: 0.05, Warmup: 6, Threshold: 4, MinStd: 1, MaxKeys: 16384}
}

func (c BaselineConfig) validate() error {
	switch {
	case c.Alpha <= 0 || c.Alpha > 1:
		return fmt.Errorf("alpha %v fuori da (0,1]", c.Alpha)
	case c.Threshold <= 0:
		return fmt.Errorf("threshold %v deve essere > 0", c.Threshold)
	case c.MinStd <= 0:
		return fmt.Errorf("minStd %v deve essere > 0", c.MinStd)
	case c.MaxKeys <= 0:
		return fmt.Errorf("maxKeys %d deve essere > 0", c.MaxKeys)
	}
	return nil
}

// Deviation descrive un picco rispetto alla baseline di una chiave.
type Deviation[K comparable] struct {
	Key   K
	Value float64 // conteggio nella finestra
	Mean  float64 // baseline prima di incorporare Value
	Std   float64
	Z     float64
}

// Baseline mantiene una EWMA per ogni chiave (es. programma+utente) e segnala
// le finestre in cui il conteggio supera la norma di almeno Threshold deviazioni.
// Non è safe per uso concorrente: va usata da una sola goroutine.
type Baseline[K comparable] struct {
	cfg      BaselineConfig
	stats    map[K]EWMA
	overflow uint64
}

func NewBaseline[K comparable](cfg BaselineConfig) (*Baseline[K], error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	return &Baseline[K]{cfg: cfg, stats: make(map[K]EWMA)}, nil
}

// Observe valuta i conteggi di una finestra chiusa e poi li incorpora.
// Le chiavi note assenti dalla finestra contano come 0: così la baseline di un
// programma raro resta bassa e un suo picco improvviso emerge.
// Le deviazioni vengono accodate a out (riusabile tra le chiamate).
func (b *Baseline[K]) Observe(counts map[K]uint64, out []Deviation[K]) []Deviation[K] {
	for k, st := range b.stats {
		x := float64(counts[k])
		if st.N >= b.cfg.Warmup {
			if z := st.ZScore(x, b.cfg.MinStd); z >= b.cfg.Threshold {
				out = append(out, Deviation[K]{Key: k, Value: x, Mean: st.Mean, Std: st.Std(b.cfg.MinStd), Z: z})
			}
		}
		st.Update(x, b.cfg.Alpha)
		b.stats[k] = st
	}
	for k, c := range counts {
		if _, known := b.stats[k]; known {
			continue
		}
		if len(b.stats) >= b.cfg.MaxKeys {
			b.overflow++
			continue
		}
		var st EWMA
		st.Update(float64(c), b.cfg.Alpha)
		b.stats[k] = st
	}
	return out
}

// Keys è il numero di chiavi tracciate.
func (b *Baseline[K]) Keys() int { return len(b.stats) }

// Overflow conta le chiavi nuove ignorate perché si era raggiunto MaxKeys.
func (b *Baseline[K]) Overflow() uint64 { return b.overflow }
