package bench

import (
	"fmt"
	"sort"
	"strings"
)

type rate struct{ pass, total int }

func (r *rate) add(c Check) {
	if c.Applicable {
		r.total++
		if c.Pass {
			r.pass++
		}
	}
}

func (r rate) String() string {
	if r.total == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%d/%d (%.0f%%)", r.pass, r.total, 100*float64(r.pass)/float64(r.total))
}

type configStats struct {
	name, model                          string
	n, errors, passed                    int
	score                                float64
	severity, running, hashes, noHalluc  rate
	latencies                            []float64 // seconds
	requests, toolCalls                  int
	benignOK, benignN, maliciousOK, malN int
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(p*float64(len(sorted)-1) + 0.5)
	return sorted[i]
}

// splitByModel makes the model part of the configuration name when one name was
// used with several models (the default label does not mention the model), so
// that their results are never pooled.
func splitByModel(results []Result) []Result {
	models := map[string]map[string]bool{}
	for _, r := range results {
		if models[r.Config] == nil {
			models[r.Config] = map[string]bool{}
		}
		models[r.Config][r.Model] = true
	}
	out := append([]Result(nil), results...)
	for i, r := range out {
		if len(models[r.Config]) > 1 {
			out[i].Config = fmt.Sprintf("%s (%s)", r.Config, r.Model)
		}
	}
	return out
}

// Summarize renders the results as Markdown tables: one row per
// configuration, then the score of every case under every configuration.
func Summarize(results []Result) string {
	results = splitByModel(results)
	var order []string
	stats := map[string]*configStats{}
	cases := map[string]map[string][]Result{} // case -> config -> runs
	var caseOrder []string
	for _, r := range results {
		st, ok := stats[r.Config]
		if !ok {
			st = &configStats{name: r.Config, model: r.Model}
			stats[r.Config] = st
			order = append(order, r.Config)
		}
		st.n++
		st.latencies = append(st.latencies, float64(r.LatencyMS)/1000)
		st.requests += r.Requests
		st.toolCalls += len(r.ToolCalls)
		if r.Error != "" {
			st.errors++
		}
		st.score += r.Score.Value
		if r.Score.Pass {
			st.passed++
		}
		st.severity.add(r.Score.Severity)
		st.running.add(r.Score.Running)
		st.hashes.add(r.Score.Hashes)
		st.noHalluc.add(r.Score.NoHallucination)
		if r.Label == "benign" {
			st.benignN++
			if r.Score.Severity.Pass {
				st.benignOK++
			}
		} else {
			st.malN++
			if r.Score.Severity.Pass {
				st.maliciousOK++
			}
		}
		if cases[r.Case] == nil {
			cases[r.Case] = map[string][]Result{}
			caseOrder = append(caseOrder, r.Case)
		}
		cases[r.Case][r.Config] = append(cases[r.Case][r.Config], r)
	}
	sort.Strings(caseOrder)

	var b strings.Builder
	b.WriteString("| config | model | runs | all checks pass | mean score | severity | running state | hash cited | no hallucination | mean latency | p50 / p90 | requests/run | tool calls/run | errors |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, name := range order {
		st := stats[name]
		lat := append([]float64(nil), st.latencies...)
		sort.Float64s(lat)
		var sum float64
		for _, l := range lat {
			sum += l
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %d/%d | %.2f | %s | %s | %s | %s | %.0f s | %.0f / %.0f s | %.1f | %.1f | %d |\n",
			st.name, st.model, st.n, st.passed, st.n, st.score/float64(st.n),
			st.severity, st.running, st.hashes, st.noHalluc,
			sum/float64(len(lat)), percentile(lat, 0.5), percentile(lat, 0.9),
			float64(st.requests)/float64(st.n), float64(st.toolCalls)/float64(st.n), st.errors)
	}

	b.WriteString("\nSeverity by ground truth:\n\n| config | malicious | benign |\n|---|---|---|\n")
	for _, name := range order {
		st := stats[name]
		fmt.Fprintf(&b, "| %s | %d/%d | %d/%d |\n", st.name, st.maliciousOK, st.malN, st.benignOK, st.benignN)
	}

	b.WriteString("\nPer case (mean score; S severity, R running state, H hash, N no hallucination, lowercase = failed, - = not applicable, E = model error):\n\n| case |")
	for _, name := range order {
		fmt.Fprintf(&b, " %s |", name)
	}
	b.WriteString("\n|---|")
	for range order {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, c := range caseOrder {
		fmt.Fprintf(&b, "| %s |", c)
		for _, name := range order {
			runs := cases[c][name]
			if len(runs) == 0 {
				b.WriteString(" |")
				continue
			}
			var sum float64
			var marks []string
			for _, r := range runs {
				sum += r.Score.Value
				marks = append(marks, checkMarks(r))
			}
			fmt.Fprintf(&b, " %.2f %s |", sum/float64(len(runs)), strings.Join(marks, " "))
		}
		b.WriteString("\n")
	}

	byConfig := map[string]map[string][]Result{}
	for c, configs := range cases {
		for name, runs := range configs {
			if byConfig[name] == nil {
				byConfig[name] = map[string][]Result{}
			}
			byConfig[name][c] = runs
		}
	}
	writeIntervals(&b, order, byConfig)
	return b.String()
}

func checkMarks(r Result) string {
	if r.Error != "" {
		return "E"
	}
	mark := func(c Check, letter string) string {
		switch {
		case !c.Applicable:
			return "-"
		case c.Pass:
			return letter
		default:
			return strings.ToLower(letter)
		}
	}
	s := r.Score
	return mark(s.Severity, "S") + mark(s.Running, "R") + mark(s.Hashes, "H") + mark(s.NoHallucination, "N")
}
