package bench

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
)

// The runs of one case share the same facts and differ only by sampling, so
// they are not independent observations: every interval here first averages
// the runs of each case, then resamples cases (a cluster bootstrap).

const (
	bootstrapResamples = 4000
	bootstrapSeed      = 0x4865696d64616c6c // fixed: the same results always give the same intervals
	ciLow, ciHigh      = 0.025, 0.975
)

// metric extracts one value per run, and whether it applies to that run.
type metric func(r Result) (float64, bool)

func checkMetric(pick func(Score) Check) metric {
	return func(r Result) (float64, bool) {
		c := pick(r.Score)
		if !c.Applicable {
			return 0, false
		}
		if c.Pass {
			return 1, true
		}
		return 0, true
	}
}

var (
	metricScore    metric = func(r Result) (float64, bool) { return r.Score.Value, true }
	metricSeverity        = checkMetric(func(s Score) Check { return s.Severity })
	metricRunning         = checkMetric(func(s Score) Check { return s.Running })
	metricHashes          = checkMetric(func(s Score) Check { return s.Hashes })
	metricNoHalluc        = checkMetric(func(s Score) Check { return s.NoHallucination })
)

// perCase averages a metric over the runs of every case; cases where it never
// applies are left out.
func perCase(runs map[string][]Result, m metric) map[string]float64 {
	out := map[string]float64{}
	for c, rs := range runs {
		var sum float64
		var n int
		for _, r := range rs {
			if v, ok := m(r); ok {
				sum += v
				n++
			}
		}
		if n > 0 {
			out[c] = sum / float64(n)
		}
	}
	return out
}

func sortedValues(m map[string]float64) []float64 {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // map order must not change the resampling
	vals := make([]float64, len(keys))
	for i, k := range keys {
		vals[i] = m[k]
	}
	return vals
}

func mean(v []float64) float64 {
	var s float64
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

// interval is a mean with its 95% percentile-bootstrap confidence interval.
type interval struct {
	n              int
	mean, lo, high float64
}

func bootstrap(v []float64) interval {
	if len(v) == 0 {
		return interval{}
	}
	rng := rand.New(rand.NewPCG(bootstrapSeed, uint64(len(v))))
	means := make([]float64, bootstrapResamples)
	for i := range means {
		var s float64
		for range v {
			s += v[rng.IntN(len(v))]
		}
		means[i] = s / float64(len(v))
	}
	sort.Float64s(means)
	return interval{n: len(v), mean: mean(v), lo: percentile(means, ciLow), high: percentile(means, ciHigh)}
}

func (iv interval) String() string {
	if iv.n == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.2f [%.2f, %.2f]", iv.mean, iv.lo, iv.high)
}

func (iv interval) signed() string {
	if iv.n == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%+.2f [%+.2f, %+.2f]", iv.mean, iv.lo, iv.high)
}

func byLabel(runs map[string][]Result, label string) map[string][]Result {
	out := map[string][]Result{}
	for c, rs := range runs {
		if len(rs) > 0 && rs[0].Label == label {
			out[c] = rs
		}
	}
	return out
}

// pairedDiff is the per-case difference x - y of a metric over the cases both
// configurations ran, with how many cases got better, stayed equal, got worse.
func pairedDiff(x, y map[string][]Result, m metric) (interval, [3]int) {
	px, py := perCase(x, m), perCase(y, m)
	keys := make([]string, 0, len(px))
	for c := range px {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	var d []float64
	var tally [3]int
	for _, c := range keys {
		yv, ok := py[c]
		if !ok {
			continue
		}
		v := px[c] - yv
		d = append(d, v)
		switch {
		case v > 1e-9:
			tally[0]++
		case v < -1e-9:
			tally[2]++
		default:
			tally[1]++
		}
	}
	return bootstrap(d), tally
}

// writeIntervals appends the confidence-interval and paired-difference tables.
// byConfig maps config -> case -> runs.
func writeIntervals(b *strings.Builder, order []string, byConfig map[string]map[string][]Result) {
	b.WriteString("\nConfidence intervals (95%, bootstrap over cases; the runs of each case are averaged first):\n\n")
	b.WriteString("| config | cases | runs/case | mean score | severity | severity, malicious | severity, benign | running state | hash cited | no hallucination |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, name := range order {
		runs := byConfig[name]
		total := 0
		for _, rs := range runs {
			total += len(rs)
		}
		ci := func(rs map[string][]Result, m metric) string { return bootstrap(sortedValues(perCase(rs, m))).String() }
		fmt.Fprintf(b, "| %s | %d | %.1f | %s | %s | %s | %s | %s | %s | %s |\n",
			name, len(runs), float64(total)/float64(max(len(runs), 1)),
			ci(runs, metricScore), ci(runs, metricSeverity),
			ci(byLabel(runs, "malicious"), metricSeverity), ci(byLabel(runs, "benign"), metricSeverity),
			ci(runs, metricRunning), ci(runs, metricHashes), noHallucBound(runs))
	}

	if len(order) < 2 {
		return
	}
	base := order[0]
	fmt.Fprintf(b, "\nPaired difference against %s, on the cases both ran (positive = better than %s):\n\n", base, base)
	b.WriteString("| config | common cases | mean score | severity | running state | hash cited | cases better / same / worse |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, name := range order[1:] {
		x, y := byConfig[name], byConfig[base]
		score, tally := pairedDiff(x, y, metricScore)
		sev, _ := pairedDiff(x, y, metricSeverity)
		run, _ := pairedDiff(x, y, metricRunning)
		hash, _ := pairedDiff(x, y, metricHashes)
		fmt.Fprintf(b, "| %s | %d | %s | %s | %s | %s | %d / %d / %d |\n",
			name, score.n, score.signed(), sev.signed(), run.signed(), hash.signed(), tally[0], tally[1], tally[2])
	}
	b.WriteString("\nAn interval that contains 0 means the data do not show a difference.\n")
}

// noHallucBound reports the no-hallucination rate. When no case ever failed
// the bootstrap interval collapses to [1, 1], so it reports the rule-of-three
// bound instead: with zero failures in n cases, the true failure rate is below
// 3/n with 95% confidence.
func noHallucBound(runs map[string][]Result) string {
	per := perCase(runs, metricNoHalluc)
	if len(per) == 0 {
		return "n/a"
	}
	for _, v := range per {
		if v < 1 {
			return bootstrap(sortedValues(per)).String()
		}
	}
	return fmt.Sprintf("1.00, failure rate < %.0f%%", 100*3/float64(len(per)))
}
