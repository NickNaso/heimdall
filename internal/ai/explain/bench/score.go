package bench

import (
	"fmt"
	"path"
	"regexp"
	"sort"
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
	// "has not exited" says it is running; "not running as root" (or in a
	// container, or from /tmp) says nothing about it.
	notExited    = regexp.MustCompile(`\b(?:(?:has|have|is|was)(?:n't| not| never)(?: yet| been| already)*|not yet) (?:exited|terminated|ended|died|gone|dead)\b`)
	notRunningAs = regexp.MustCompile(`(?:no longer|\bnot(?: currently)?|n't) running (?:as (?:[^o\s]|o[^f\s])|with |under |from |(?:in|inside|on) (?:an? |the )?(?:\w+ )?(?:container|sandbox|namespace|directory)\b)`)
	// A clause that only suggests a check ("verify whether it is still
	// running") or a possibility ("may have exited") is not a claim. The hedge
	// comes before the state: "is still running and should be stopped" is one.
	// A question also covers the rest of its list, a possibility does not.
	question    = regexp.MustCompile(`\b(whether|if|check|checking|verify|ensure|confirm|determine|investigate)\b`)
	possibility = regexp.MustCompile(`\b(might|may|could|possibly|recommend|should)\b`)
	// What-to-check sections are suggestions, not findings: they are skipped.
	checkSection = regexp.MustCompile(`(?im)^[^a-z\n]*what to check`)
	nextSection  = regexp.MustCompile(`(?im)^[^a-z\n]*possible false positives`)
	segmentSplit = regexp.MustCompile(`;\s|\bbut\b|\bwhile\b|\bwhereas\b|\balthough\b`)
	clauseSplit  = regexp.MustCompile(`,\s`)
	generic      = regexp.MustCompile(`\b(process|payload|binary|program)\b`)
	// "launched by cron and is still running": cron is the agent, not the
	// subject. The phrase ends at the next verb or conjunction.
	byAgent = regexp.MustCompile(`\bby\b.*?(\b(?:and|is|are|was|has|have|which|that)\b|$)`)
	// "both the process and its parent have exited" is also about the process.
	both = regexp.MustCompile(`\bboth\b|\w\W*\sand (?:its|their) (?:grand)?(?:parent|child|children)\b`)
	// Words that name a process by its relation to another one.
	relative     = regexp.MustCompile(`\b(?:grand)?(parent|child|children)\b`)
	possessive   = regexp.MustCompile(`['’]s\s+(?:\w+\s+)?$`)
	itsRelative  = regexp.MustCompile(`\b(?:its|their|whose)\s+(?:\w+\s+)?$`)
	ofPhrase     = regexp.MustCompile("^(?:\\s+process(?:es)?)?(?:\\s*\\([^)]*\\))?\\s+of\\s+((?:(?:the|this|that|process|pid|payload|binary|program|malicious|suspicious)\\s+|[`\"'*(])*)")
	continuation = regexp.MustCompile(`^[\s\W]*(?:(?:and|then|now|also|it|has|have|had|is|are|was|currently|since|already|later|which|who)\b[\s\W]*)*$`)
	whichClause  = regexp.MustCompile(`^\s*(?:and )?(?:which|who)\b`)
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
// name and the base name of its executable, as recorded in the case, and its
// role when it is the root of the chain.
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
	if pid == c.Chain().ID {
		ids = append(ids, "the root process") // of the chain, as the tools call it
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

// stateClaim is a phrase that says a process is running or not.
type stateClaim struct {
	start, end int
	running    bool
}

// stateClaims returns the state phrases of a clause in order. Where a positive
// and a negative one overlap, the negative one is meant.
func stateClaims(cl string) []stateClaim {
	var out []stateClaim
	for _, m := range negRunning.FindAllStringIndex(cl, -1) {
		out = append(out, stateClaim{m[0], m[1], false})
	}
	negatives := out
	for _, m := range posRunning.FindAllStringIndex(cl, -1) {
		overlaps := false
		for _, n := range negatives {
			overlaps = overlaps || m[0] < n.end && n.start < m[1]
		}
		if !overlaps {
			out = append(out, stateClaim{m[0], m[1], true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// subject tells whose state a clause is about.
type subject int

const (
	unnamed subject = iota // no process named: "it", "the process"
	target                 // the process being scored
	another                // some other process
)

// subjects attributes the clauses of a diagnosis to one process of a case.
type subjects struct {
	target   *regexp.Regexp // identifiers of the process being scored
	chain    *regexp.Regexp // of the other alerted or expected processes
	others   *regexp.Regexp // of every other process of the case
	isParent bool           // the target launched another process of the chain
	isRoot   bool           // the target is the root of the chain
}

func newSubjects(c Case, pid uint32) subjects {
	s := subjects{target: identRe(processIdents(c, pid)), isRoot: pid == c.Chain().ID}
	// Names shared with the target (e.g. two "sh") cannot tell them apart.
	identsOf := func(pids map[uint32]bool) *regexp.Regexp {
		var ids []string
		for p := range pids {
			if p == pid {
				continue
			}
			for _, id := range processIdents(c, p) {
				if !matches(s.target, strings.ToLower(id)) {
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
		s.isParent = s.isParent || a.Ppid == pid && a.Pid != pid
	}
	s.chain, s.others = identsOf(chain), identsOf(casePids(c))
	return s
}

// of returns the subject named in text. Parents and the rest of the recorded
// host own the text they are the subject of, but naming one ("5310, started by
// bash, is still running") does not take it away from the target.
func (s subjects) of(text string) subject {
	joint := both.MatchString(text)
	switch {
	case !joint && s.isRelative(text):
		return another
	case matches(s.target, text):
		return target
	case !joint && matches(s.others, byAgent.ReplaceAllString(text, "$1")):
		return another
	}
	return unnamed
}

// isRelative reports whether text is about a parent or child of the target:
// "the parent of process 6020", "its parent", "the parent process". It is not
// when the relative is the target itself ("the parent process 6020") or the
// target came first ("process 6020 (parent 5290)").
func (s subjects) isRelative(text string) bool {
	m := relative.FindStringSubmatchIndex(text)
	if m == nil {
		return false
	}
	before, after, parent := text[:m[0]], text[m[1]:], text[m[2]:m[3]] == "parent"
	if possessive.MatchString(before) {
		return true
	}
	if of := ofPhrase.FindStringSubmatchIndex(after); of != nil {
		if loc := s.target.FindStringIndex(" " + after[of[1]:]); loc != nil && loc[0] == 0 {
			return true
		}
		if generic.MatchString(after[of[2]:of[3]]) && !matches(s.target, after) {
			return true
		}
	}
	switch {
	case matches(s.target, before), matches(s.target, after):
		return false
	case itsRelative.MatchString(before):
		return true
	}
	// Bare "the parent process", "the child process": the target is the child
	// of its launcher, unless it launched another process of the chain itself.
	if parent {
		return !s.isParent && !generic.MatchString(before)
	}
	return s.isParent && s.isRoot
}

// lastNamed returns the process named last in text: the one a following
// "which is still running" refers to.
func (s subjects) lastNamed(text string) subject {
	last, who := -1, unnamed
	for subj, re := range map[subject]*regexp.Regexp{target: s.target, another: s.others} {
		if re == nil {
			continue
		}
		if all := re.FindAllStringIndex(text, -1); len(all) > 0 && all[len(all)-1][0] > last {
			last, who = all[len(all)-1][0], subj
		}
	}
	return who
}

// runningClaims counts the statements of the findings that say pid is running
// (pos) or not running (neg).
func runningClaims(c Case, pid uint32, answer string) (pos, neg int) {
	s := newSubjects(c, pid)
	for _, sent := range sentences(strings.ToLower(findings(answer))) {
		sent = notExited.ReplaceAllString(sent, "is still running")
		sent = notRunningAs.ReplaceAllString(sent, " ")
		for _, running := range s.claims(sent) {
			if running {
				pos++
			} else {
				neg++
			}
		}
	}
	return pos, neg
}

// claims returns the states that a sentence gives to the target.
func (s subjects) claims(sent string) []bool {
	var out []bool
	// Without another process of the chain to confuse it with, "the process"
	// is the target; otherwise only if the sentence names the target alone.
	sentTarget := matches(s.target, sent)
	onlyTarget := sentTarget && !matches(s.chain, sent)
	alone := !sentTarget && s.chain == nil

	// current is the subject that a clause without one goes on talking about
	// ("5310, a child of bash, is still running").
	current, asked := unnamed, false
	for _, seg := range segmentSplit.Split(sent, -1) {
		opening, segAsked, prev := true, false, ""
		for _, cl := range clauseSplit.Split(seg, -1) {
			if strings.HasPrefix(strings.TrimSpace(cl), "and ") {
				opening = true
			}
			states := stateClaims(cl)
			from := 0
			for i, st := range states {
				head, tailEnd := cl[from:st.start], len(cl)
				if i+1 < len(states) {
					tailEnd = states[i+1].start
				}
				goesOn := continuation.MatchString(head)
				if !segAsked && !goesOn {
					asked = false
				}
				if question.MatchString(head) {
					segAsked, asked = true, true
				}
				subj := s.of(head)
				if subj != unnamed && (opening || i > 0) {
					current, opening = subj, false
				}
				if subj == unnamed && whichClause.MatchString(head) {
					subj = s.lastNamed(prev)
				}
				if subj == unnamed && goesOn {
					subj = current
				}
				if subj == unnamed {
					subj = s.of(cl[from:tailEnd])
				}
				if subj == unnamed && (onlyTarget || alone && (generic.MatchString(cl) || goesOn && generic.MatchString(seg))) {
					subj = target
				}
				if subj == target && !asked && !possibility.MatchString(head) {
					out = append(out, st.running)
				}
				from = st.end
			}
			if len(states) == 0 {
				if subj := s.of(cl); subj != unnamed && opening {
					current, opening = subj, false
				}
			}
			if question.MatchString(cl[from:]) {
				segAsked, asked = true, true
			}
			prev = cl
		}
	}
	return out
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
	ips := map[string]bool{}
	for _, ip := range ipv4.FindAllString(obs, -1) {
		ips[ip] = true
	}
	var bad []string
	for _, m := range hexRun.FindAllStringSubmatch(strings.ToLower(answer), -1) {
		if h := m[1] + m[2]; !strings.Contains(obs, h) { // only one group matches
			bad = append(bad, "hash "+h)
		}
	}
	for _, ip := range ipv4.FindAllString(answer, -1) {
		if !harmlessIPs[ip] && !ips[ip] {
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
