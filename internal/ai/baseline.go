// SPDX-License-Identifier: Apache-2.0

package ai

import "fmt"

// BaselineConfig tunes the per-key baseline.
type BaselineConfig struct {
	Alpha     float64 // EWMA weight per window (e.g. 0.05 ≈ a memory of ~20 windows)
	Warmup    uint64  // windows observed before a key may raise alerts
	Threshold float64 // minimum z-score to report a spike
	MinStd    float64 // minimum standard deviation (see EWMA.Std)
	MaxKeys   int     // cap on tracked keys, so memory stays bounded
}

// DefaultBaselineConfig is a conservative starting point (few false positives).
func DefaultBaselineConfig() BaselineConfig {
	return BaselineConfig{Alpha: 0.05, Warmup: 6, Threshold: 4, MinStd: 1, MaxKeys: 16384}
}

func (c BaselineConfig) validate() error {
	switch {
	case c.Alpha <= 0 || c.Alpha > 1:
		return fmt.Errorf("alpha %v outside (0,1]", c.Alpha)
	case c.Threshold <= 0:
		return fmt.Errorf("threshold %v must be > 0", c.Threshold)
	case c.MinStd <= 0:
		return fmt.Errorf("minStd %v must be > 0", c.MinStd)
	case c.MaxKeys <= 0:
		return fmt.Errorf("maxKeys %d must be > 0", c.MaxKeys)
	}
	return nil
}

// Deviation describes a spike against a key's baseline.
type Deviation[K comparable] struct {
	Key   K
	Value float64 // count in the window
	Mean  float64 // baseline before Value was folded in
	Std   float64
	Z     float64
}

// idleMean is the mean below which a key counts as idle: one execution decays
// below it after about 90 empty windows at the default Alpha.
const idleMean = 0.01

// Baseline keeps an EWMA for each key (e.g. program+user) and reports the
// windows whose count exceeds the norm by at least Threshold deviations.
// Not safe for concurrent use: use it from a single goroutine.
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

// Observe scores the counts of a closed window, then folds them in.
// Known keys missing from the window count as 0: this keeps the baseline of a
// rare program low, so a sudden spike stands out.
// Deviations are appended to out (reusable across calls).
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
	swept := false
	for k, c := range counts {
		if _, known := b.stats[k]; known {
			continue
		}
		// Make room only when needed: a forgotten key has to warm up again.
		if len(b.stats) >= b.cfg.MaxKeys && !swept {
			swept = true
			for old, st := range b.stats {
				if _, active := counts[old]; !active && st.Mean < idleMean {
					delete(b.stats, old)
				}
			}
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

// Keys is the number of tracked keys.
func (b *Baseline[K]) Keys() int { return len(b.stats) }

// Overflow counts new keys ignored because MaxKeys was reached.
func (b *Baseline[K]) Overflow() uint64 { return b.overflow }
