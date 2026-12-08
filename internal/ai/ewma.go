// Package ai contiene il motore di scoring hot path: primitive statistiche
// deterministiche, in Go puro, senza allocazioni per osservazione.
package ai

import "math"

// EWMA mantiene media e varianza a decadimento esponenziale (Finch, 2009).
// Lo zero value è pronto all'uso: la prima osservazione inizializza la media.
type EWMA struct {
	Mean float64
	Var  float64
	N    uint64 // osservazioni viste, usato per il warmup
}

// Update incorpora x con peso alpha in (0,1]: alpha alto = baseline più reattiva.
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

// Std è la deviazione standard, con un minimo minStd: evita che una serie
// sempre costante (varianza 0) produca z-score infiniti al primo scostamento.
func (e *EWMA) Std(minStd float64) float64 {
	return math.Max(math.Sqrt(e.Var), minStd)
}

// ZScore misura quanto x si discosta dalla media, in deviazioni standard.
func (e *EWMA) ZScore(x, minStd float64) float64 {
	return (x - e.Mean) / e.Std(minStd)
}
