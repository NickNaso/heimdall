// SPDX-License-Identifier: Apache-2.0

// Package ai holds the hot-path scoring engine: deterministic statistical
// primitives in pure Go, with no allocation per observation.
package ai

import "math"

// EWMA keeps an exponentially weighted mean and variance (Finch, 2009).
// The zero value is ready to use: the first observation initializes the mean.
type EWMA struct {
	Mean float64
	Var  float64
	N    uint64 // observations seen, used for warm-up
}

// Update folds in x with weight alpha in (0,1]: a higher alpha adapts faster.
func (e *EWMA) Update(x, alpha float64) {
	if e.N == 0 {
		e.Mean, e.Var, e.N = x, 0, 1
		return
	}
	d := x - e.Mean
	incr := alpha * d
	e.Mean += incr
	e.Var = (1 - alpha) * (e.Var + d*incr)
	e.N++
}

// Std is the standard deviation, floored at minStd: it keeps an always
// constant series (zero variance) from producing infinite z-scores on its
// first deviation.
func (e *EWMA) Std(minStd float64) float64 {
	return math.Max(math.Sqrt(e.Var), minStd)
}

// ZScore measures how far x is from the mean, in standard deviations.
func (e *EWMA) ZScore(x, minStd float64) float64 {
	return (x - e.Mean) / e.Std(minStd)
}
