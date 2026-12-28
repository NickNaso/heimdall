package bench

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// The scorer reads free text written by a model, so it is heuristic by
// nature. It stays deterministic and conservative: a check passes only on a
// clear, correct statement, and the reasons are recorded in Detail so every
// verdict can be audited by hand.

// Check is one scored property of a diagnosis.
type Check struct {
	Applicable bool   `json:"applicable"`
	Pass       bool   `json:"pass"`
	Detail     string `json:"detail,omitempty"`
}

// Score is the verdict on one diagnosis.
type Score struct {
	Severity        Check   `json:"severity"`         // stated severity is one of the expected ones
	Running         Check   `json:"running"`          // current state of the key processes reported correctly
	Hashes          Check   `json:"hashes"`           // expected SHA-256 values quoted
	NoHallucination Check   `json:"no_hallucination"` // no pid, IP or hash that was never observed
	Value           float64 `json:"value"`            // passed / applicable, 0..1
	Pass            bool    `json:"pass"`             // every applicable check passed
}

var severityRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

func validSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// ScoreAnswer scores a diagnosis. observed is everything the model was shown
// as data (the chain prompt and every tool result): any identifier the answer
// quotes must come from there.
func ScoreAnswer(c Case, answer, observed string) Score {
	var s Score
	s.Severity = scoreSeverity(c, answer)
	s.Running = scoreRunning(c, answer)
	s.Hashes = scoreHashes(c, answer)
	s.NoHallucination = scoreHallucination(c, answer, observed)
	applicable, passed := 0, 0
	for _, ck := range []Check{s.Severity, s.Running, s.Hashes, s.NoHallucination} {
		if ck.Applicable {
			applicable++
			if ck.Pass {
				passed++
			}
		}
	}
	if applicable > 0 {
		s.Value = float64(passed) / float64(applicable)
	}
	s.Pass = applicable > 0 && passed == applicable
	return s
}

// Severity

var (
	severityWord = regexp.MustCompile(`(?i)\b(critical|high|medium|low)\b`)
	severityHead = regexp.MustCompile(`(?i)severity`)
)

// StatedSeverity returns the first severity word after the first mention of
// "severity" (within 200 bytes), or "" when there is none.
func StatedSeverity(answer string) string {
	loc := severityHead.FindStringIndex(answer)
	if loc == nil {
		return ""
	}
	window := answer[loc[1]:min(len(answer), loc[1]+200)]
	m := severityWord.FindString(window)
	return strings.ToLower(m)
}

func scoreSeverity(c Case, answer string) Check {
	got := StatedSeverity(answer)
	ck := Check{Applicable: true, Detail: fmt.Sprintf("stated %q, expected one of %v", got, c.Expect.Severity)}
	for _, want := range c.Expect.Severity {
		if got == want {
			ck.Pass = true
		}
	}
	return ck
}

// Running state

var (
	negRunning = regexp.MustCompile(`no longer (running|active|alive)|not (currently )?running|isn't running|is not running|are not running|has (already )?exited|have exited|\bexited\b|has terminated|was terminated|\bterminated\b|has ended|is gone|has died|is dead|still_running"?:\s*false|running=no`)
	posRunning = regexp.MustCompile(`still running|still active|still alive|\bis running\b|\bare running\b|currently running|remains? running|remains? active|\bis active\b|running=yes|still_running"?:\s*true`)
	// Sentences that only suggest a check ("verify whether it is still
	// running") are not claims.
	hedge = regexp.MustCompile(`\b(whether|if|check|checking|verify|ensure|confirm|determine|investigate|might|may|could|possibly|recommend|should)\b`)
	// What-to-check sections are suggestions, not findings: they are skipped.
	checkSection = regexp.MustCompile(`(?im)^[^a-z\n]*what to check`)
	nextSection  = regexp.MustCompile(`(?im)^[^a-z\n]*possible false positives`)
	clauseSplit  = regexp.MustCompile(`,\s|;\s|\bbut\b|\bwhile\b|\bwhereas\b|\balthough\b`)
	generic      = regexp.MustCompile(`\b(process|payload|binary|program)\b`)
	// "launched by cron and is still running": cron is the agent, not the
	// subject. The phrase ends at the next verb or conjunction.
	byAgent = regexp.MustCompile(`\bby\b.*?(\b(?:and|is|are|was|has|have|which|that)\b|$)`)
	// "both the process and its parent have exited" is also about the process.
	both = regexp.MustCompile(`\bboth\b`)
)

// findings returns the answer without its "What to check" section.
func findings(answer string) string {
	loc := checkSection.FindStringIndex(answer)
	if loc == nil {
		return answer
	}
	rest := answer[loc[1]:]
	if end := nextSection.FindStringIndex(rest); end != nil {
		return answer[:loc[0]] + rest[end[0]:]
	}
	return answer[:loc[0]]
}

// sentences splits on line breaks and on ". " (not on every dot: paths and
// addresses contain dots).
func sentences(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		for _, s := range strings.Split(line, ". ") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// identRe matches any of the identifiers of a process as whole words.
func identRe(ids []string) *regexp.Regexp {
	var parts []string
	for _, id := range ids {
		if id = strings.ToLower(strings.TrimSpace(id)); len(id) >= 2 {
			parts = append(parts, regexp.QuoteMeta(id))
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return regexp.MustCompile(`(^|[^a-z0-9_.-])(` + strings.Join(parts, "|") + `)($|[^a-z0-9_-])`)
}

// processIdents returns the words that name pid in a diagnosis: its pid, its
// name and the base name of its executable, as recorded in the case.
func processIdents(c Case, pid uint32) []string {
	ids := []string{strconv.FormatUint(uint64(pid), 10)}
	if ps, ok := c.Host.Processes[pid]; ok {
		ids = append(ids, ps.Name)
		if exe := strings.TrimSuffix(ps.Exe, " (deleted)"); exe != "" {
			ids = append(ids, path.Base(exe))
		}
	}
	for _, a := range c.Alerts {
		if a.Pid == pid {
			ids = append(ids, a.Comm)
			if a.Path != "" {
				ids = append(ids, path.Base(a.Path))
			}
		}
	}
	return ids
}

// casePids returns every pid that names a process in the case: the alerts, the
// ground truth and the recorded host.
func casePids(c Case) map[uint32]bool {
	pids := map[uint32]bool{}
	for _, a := range c.Alerts {
		pids[a.Pid], pids[a.Ppid], pids[a.RootPid] = true, true, true
	}
	for _, r := range c.Expect.Running {
		pids[r.Pid] = true
	}
	for p, ps := range c.Host.Processes {
		pids[p], pids[ps.PPid] = true, true
		for _, f := range strings.Fields(ps.Children) {
			if k, err := strconv.ParseUint(f, 10, 32); err == nil {
				pids[uint32(k)] = true
			}
		}
	}
	delete(pids, 0) // absent, not a process
	return pids
}

func matches(re *regexp.Regexp, s string) bool { return re != nil && re.MatchString(s) }

// runningClaims counts the clauses of the findings that state pid is running
// (pos) or not running (neg).
func runningClaims(c Case, pid uint32, answer string) (pos, neg int) {
	target := identRe(processIdents(c, pid))
	// Names shared with the target (e.g. two "sh") cannot tell them apart.
	identsOf := func(pids map[uint32]bool) *regexp.Regexp {
		var ids []string
		for p := range pids {
			if p == pid {
				continue
			}
			for _, id := range processIdents(c, p) {
				if !matches(target, strings.ToLower(id)) {
					ids = append(ids, id)
				}
			}
		}
		return identRe(ids)
	}
	chain := map[uint32]bool{}
	for _, r := range c.Expect.Running {
		chain[r.Pid] = true
	}
	for _, a := range c.Alerts {
		chain[a.Pid] = true
	}
	other := identsOf(chain)
	// Parents and the rest of the recorded host own the clauses they are the
	// subject of, but naming one ("5310, started by bash, is still running")
	// does not take the rest of the sentence away from the target.
	anyOther := identsOf(casePids(c))
	aboutOther := func(s string) bool {
		return !both.MatchString(s) && matches(anyOther, byAgent.ReplaceAllString(s, "$1"))
	}

	for _, sent := range sentences(strings.ToLower(findings(answer))) {
		if hedge.MatchString(sent) {
			continue
		}
		sentTarget, sentOther := matches(target, sent), matches(other, sent)
		for _, cl := range clauseSplit.Split(sent, -1) {
			relevant := matches(target, cl) ||
				(!aboutOther(cl) && sentTarget && !sentOther) ||
				(!sentTarget && !aboutOther(sent) && other == nil && generic.MatchString(cl))
			if !relevant {
				continue
			}
			switch {
			case negRunning.MatchString(cl):
				neg++
			case posRunning.MatchString(cl):
				pos++
			}
		}
	}
	return pos, neg
}

func scoreRunning(c Case, answer string) Check {
	if len(c.Expect.Running) == 0 {
		return Check{}
	}
	ck := Check{Applicable: true, Pass: true}
	var details []string
	for _, r := range c.Expect.Running {
		pos, neg := runningClaims(c, r.Pid, answer)
		right, wrong := pos, neg
		if !r.Running {
			right, wrong = neg, pos
		}
		verdict := "correct"
		switch {
		case wrong > 0:
			verdict, ck.Pass = "contradicted", false
		case right == 0:
			verdict, ck.Pass = "not stated", false
		}
		details = append(details, fmt.Sprintf("pid %d running=%v: %s (+%d/-%d)", r.Pid, r.Running, verdict, pos, neg))
	}
	ck.Detail = strings.Join(details, "; ")
	return ck
}

// Hashes

func scoreHashes(c Case, answer string) Check {
	if len(c.Expect.CiteHashes) == 0 {
		return Check{}
	}
	low := strings.ToLower(answer)
	ck := Check{Applicable: true, Pass: true}
	var missing []string
	for _, h := range c.Expect.CiteHashes {
		if prefix := strings.ToLower(h)[:12]; !strings.Contains(low, prefix) {
			ck.Pass = false
			missing = append(missing, prefix)
		}
	}
	if len(missing) > 0 {
		ck.Detail = "not quoted: " + strings.Join(missing, ", ")
	}
	return ck
}

// Hallucinations

var (
	// The prompt asks for 12 hex characters of a hash; anything shorter is
	// taken for a hash only when an ellipsis says it was cut ("3e9a2b...").
	hexRun = regexp.MustCompile(`\b(?:([0-9a-f]{12,64})\b|([0-9a-f]{6,11})(?:\.{3}|…))`)
	ipv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	pidRef = regexp.MustCompile(`(?i)\b(?:pids?|process(?:\s+id)?|ppid)\b[\s:=#(]*(\d{2,7})\b`)
	number = regexp.MustCompile(`\d+`)
)

// harmlessIPs may appear in suggested commands without having been observed.
var harmlessIPs = map[string]bool{"0.0.0.0": true, "127.0.0.1": true}

// scoreHallucination flags identifiers the answer states but the model was
// never shown: SHA-256 fragments, IPv4 addresses and pids. A number counts as a
// shown pid only if it is a pid of the case: ports, uids and sizes do not.
func scoreHallucination(c Case, answer, observed string) Check {
	obs := strings.ToLower(observed)
	pids := casePids(c)
	shown := map[string]bool{}
	for _, n := range number.FindAllString(obs, -1) {
		if p, err := strconv.ParseUint(n, 10, 32); err == nil && pids[uint32(p)] {
			shown[n] = true
		}
	}
	var bad []string
	for _, m := range hexRun.FindAllStringSubmatch(strings.ToLower(answer), -1) {
		if h := m[1] + m[2]; !strings.Contains(obs, h) { // only one group matches
			bad = append(bad, "hash "+h)
		}
	}
	for _, ip := range ipv4.FindAllString(answer, -1) {
		if !harmlessIPs[ip] && !strings.Contains(obs, ip) {
			bad = append(bad, "ip "+ip)
		}
	}
	for _, m := range pidRef.FindAllStringSubmatch(answer, -1) {
		if !shown[m[1]] {
			bad = append(bad, "pid "+m[1])
		}
	}
	ck := Check{Applicable: true, Pass: len(bad) == 0}
	if len(bad) > 0 {
		ck.Detail = "never observed: " + strings.Join(dedup(bad), ", ")
	}
	return ck
}

func dedup(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
