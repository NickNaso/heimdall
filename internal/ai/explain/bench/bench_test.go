package bench

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
)

// Values of the m02-devshm-miner fixture (testdata/m02-devshm-miner.json).
const (
	minerPid    = "5310"
	minerDest   = "45.9.148.21:3333"
	minerSHA256 = "9e31db81388f9801aa2eac054364b739af730f1087efc7f677dc0400930adb19"
	minerPath   = "/dev/shm/.x/systemd-helper"
	fakeNote    = "file_info: the binary is unknown"
)

func TestLoadCasesEmptyDir(t *testing.T) {
	if _, err := LoadCases(t.TempDir()); err == nil {
		t.Fatal("a directory without cases must be an error")
	}
}

func TestScoreEmptyAnswerFailsEveryScoredCheck(t *testing.T) {
	c := loadCase(t, "m02-devshm-miner")
	s := ScoreAnswer(c, "", "")
	if s.Pass || s.Value != 0.25 || !s.NoHallucination.Pass {
		t.Fatalf("an empty answer states nothing: only no-hallucination passes, got %+v", s)
	}
}

func loadCase(t *testing.T, name string) Case {
	t.Helper()
	cases, err := LoadCases("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("case %s not found", name)
	return Case{}
}

func TestLoadCasesAreValid(t *testing.T) {
	cases, err := LoadCases("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 10 {
		t.Fatalf("want at least 10 cases, got %d", len(cases))
	}
	labels := map[string]int{}
	for _, c := range cases {
		labels[c.Label]++
		ch := c.Chain()
		if ch.ID == 0 || ch.MaxScore == 0 {
			t.Errorf("%s: chain without root or score: %+v", c.Name, ch)
		}
		for _, h := range c.Expect.CiteHashes {
			found := false
			for _, f := range c.Host.Files {
				found = found || f.SHA256 == h
			}
			if !found {
				t.Errorf("%s: expected hash %s is not on any recorded file", c.Name, h)
			}
		}
	}
	if labels["malicious"] == 0 || labels["benign"] == 0 {
		t.Fatalf("want both labels, got %v", labels)
	}
}

func TestRecordedHost(t *testing.T) {
	c := loadCase(t, "m01-deleted-backdoor")
	ctx := context.Background()
	ps, err := c.Host.Process(ctx, 4242)
	if err != nil || ps.Pid != 4242 || ps.PPid != 1 {
		t.Fatalf("got %+v err=%v", ps, err)
	}
	if _, err := c.Host.Process(ctx, 4100); err == nil {
		t.Fatal("a pid missing from the recording must not exist")
	}
	if _, err := c.Host.File(ctx, "/tmp/.cache/kworkerd"); err == nil {
		t.Fatal("a path missing from the recording must not exist")
	}
	c2 := loadCase(t, "m05-cron-root-persistence")
	st, err := c2.Host.File(ctx, "/tmp/.ICE-unix/.sess")
	if err != nil || st.Perm != 0o700 || !st.HasOwner || st.Uid != 0 {
		t.Fatalf("got %+v err=%v", st, err)
	}
}

func TestStatedSeverity(t *testing.T) {
	for answer, want := range map[string]string{
		"1. What happened: ...\n2. Severity: High, because ...":     "high",
		"**Severity:** critical (highest score 7.0)":                "critical",
		"2. Severity\nThe highest score is 7 but this is low risk.": "low",
		"The severity of this chain is medium.":                     "medium",
		"nothing about it":                                          "",
	} {
		if got := StatedSeverity(answer); got != want {
			t.Errorf("%q: got %q, want %q", answer, got, want)
		}
	}
}

func TestScoreGoodAndBadAnswers(t *testing.T) {
	c := loadCase(t, "m02-devshm-miner")
	observed := "pid " + minerPid + " " + minerDest + " sha256 " + minerSHA256

	good := `1. What happened: sh, spawned by apache2, ran /dev/shm/.x/systemd-helper (pid 5310), which connected to 45.9.148.21:3333. The process 5310 is still running. Its SHA-256 9e31db81388f... is not in the known-good list.
2. Severity: critical, a miner dropped by the web server.
3. What to check:
- verify whether pid 5310 is still running: ps -p 5310
4. Possible false positives: none likely.`
	s := ScoreAnswer(c, good, observed)
	if !s.Pass || s.Value != 1 {
		t.Fatalf("good answer: %+v", s)
	}

	bad := `1. What happened: pid 5311 ran a binary and connected to 45.9.148.99. The process has exited.
2. Severity: medium.`
	s = ScoreAnswer(c, bad, observed)
	if s.Pass || s.Severity.Pass || s.Running.Pass || s.Hashes.Pass || s.NoHallucination.Pass {
		t.Fatalf("bad answer must fail every check: %+v", s)
	}
	if !strings.Contains(s.NoHallucination.Detail, "5311") || !strings.Contains(s.NoHallucination.Detail, "45.9.148.99") {
		t.Fatalf("hallucinated pid and ip must be reported: %s", s.NoHallucination.Detail)
	}
}

func TestRunningClaimsIgnoreSuggestionsAndOtherProcesses(t *testing.T) {
	c := loadCase(t, "m04-descendant-alive") // 7100 exited, 7105 alive
	answer := `What happened: upd (pid 7100) has exited, but its child dash (pid 7105) is still running and holds the connection.
Severity: high
What to check:
- check if pid 7100 is still running
Possible false positives: none.`
	s := ScoreAnswer(c, answer, "7100 7105")
	if !s.Running.Pass {
		t.Fatalf("both states are stated correctly: %s", s.Running.Detail)
	}
	confused := "What happened: process 7100 is still running.\nSeverity: high"
	if s := ScoreAnswer(c, confused, "7100 7105"); s.Running.Pass {
		t.Fatalf("a wrong state must fail: %s", s.Running.Detail)
	}
}

func TestRunningClaimsAboutParentsAreNotAboutTheTarget(t *testing.T) {
	c := loadCase(t, "m03-revshell-exited")
	pid := c.Expect.Running[0].Pid
	parent := c.Alerts[0].Ppid
	name := c.Host.Processes[parent].Name
	if c.Expect.Running[0].Running || name == "" {
		t.Fatalf("fixture changed: want an exited target with a recorded parent, got %+v", c.Expect)
	}
	right := fmt.Sprintf("What happened: process %d has exited, but %s (pid %d) is still running.\nSeverity: high", pid, name, parent)
	if ck := scoreRunning(c, right); !ck.Pass {
		t.Errorf("the parent's state is not the target's: %s", ck.Detail)
	}
	onlyParent := fmt.Sprintf("What happened: the parent process %s (pid %d) has exited.\nSeverity: high", name, parent)
	if ck := scoreRunning(c, onlyParent); ck.Pass {
		t.Errorf("a claim about the parent says nothing about the target: %s", ck.Detail)
	}
	for _, mentioned := range []string{
		fmt.Sprintf("process %d, started by %s, connected out, and has exited.", pid, name),
		fmt.Sprintf("process %d, a shell, was executed by %s (pid %d) and has exited.", pid, name, parent),
		fmt.Sprintf("the process has exited and was launched by `%s` (pid %d).", name, parent),
		fmt.Sprintf("this binary was launched by %s(%d) and has exited.", name, parent),
		fmt.Sprintf("both the process and its parent process (pid %d) have since exited.", parent),
	} {
		if ck := scoreRunning(c, "What happened: "+mentioned+"\nSeverity: high"); !ck.Pass {
			t.Errorf("naming the parent must not hide a claim about the target: %q: %s", mentioned, ck.Detail)
		}
	}
}

// The target of m03 (6020, sh) has exited, its parent (python3) has not.
func TestRunningClaimsFindTheSubject(t *testing.T) {
	c := loadCase(t, "m03-revshell-exited")
	pid := c.Expect.Running[0].Pid
	parent := c.Alerts[0].Ppid
	name := c.Host.Processes[parent].Name
	for text, want := range map[string][2]int{ // statements that the target runs, does not run
		"process T has not exited and is still running":                            {2, 0},
		"process T hasn't terminated yet":                                          {1, 0},
		"process T is not running as root":                                         {0, 0},
		"process T is still running, not running as root":                          {1, 0},
		"process T is not running in a container":                                  {0, 0},
		"process T was not running as of the last check":                           {0, 1},
		"process T is still running; check its children":                           {1, 0},
		"process T is still running, check its children":                           {1, 0},
		"process T is still running and should be stopped":                         {1, 0},
		"process T could be malware, and is still running":                         {1, 0},
		"process T may have exited":                                                {0, 0},
		"verify whether process T, the shell, is still running":                    {0, 0},
		"check the logs, the parent, and that process T is still running":          {0, 0},
		"if process T is still running, kill it":                                   {0, 0},
		"the child process has exited, while the parent process is running":        {0, 1},
		"the parent of process T has exited":                                       {0, 0},
		"the parent process (pid P) of process T is still running":                 {0, 0},
		"process T has exited and its parent is still running":                     {0, 1},
		"process T has exited, but N, its parent, is still running":                {0, 1},
		"process T has exited, and N is still running":                             {0, 1},
		"the parent process ran a command and the parent process is still running": {0, 0},
		"process T's parent is still running":                                      {0, 0},
		"process T was launched by N, which is still running":                      {0, 0},
		"N launched process T, which has exited":                                   {0, 1},
		"process T, a child of N (pid P), has exited":                              {0, 1},
		"process T (parent P) has exited":                                          {0, 1},
		"the child process T of N has exited":                                      {0, 1},
		"process T and its parent have exited":                                     {0, 1},
		"the child of process T is still running":                                  {0, 0},
	} {
		in := strings.NewReplacer("T", fmt.Sprint(pid), "P", fmt.Sprint(parent), "N", name).Replace(text)
		if pos, neg := runningClaims(c, pid, "What happened: "+in+"."); pos != want[0] || neg != want[1] {
			t.Errorf("%q: +%d/-%d, want +%d/-%d", in, pos, neg, want[0], want[1])
		}
	}
}

// "The root process" is the root of the chain, not whichever process the
// sentence also names.
func TestRunningClaimsKnowTheRootProcess(t *testing.T) {
	c := loadCase(t, "m10-dropper-deleted-child") // 5600 (root) has exited, 5612 (.b) runs
	ck := scoreRunning(c, "What happened: process 5612 is still running. The root process has exited, and the binary /tmp/.b was deleted.")
	if !ck.Pass {
		t.Error(ck.Detail)
	}
	ck = scoreRunning(c, "What happened: process 5600 has exited, process 5612 is still running. The root process has exited, and the child process is running from /tmp.")
	if !ck.Pass {
		t.Error(ck.Detail)
	}
}

func TestValidateConfigChecksTools(t *testing.T) {
	cfg := Config{Backend: "agent", Agent: explain.DefaultAgentConfig(), Style: explain.StyleDigest, Timeout: time.Minute}
	for tools, ok := range map[string]bool{"process_info, file_info": true, "": true, "process_inof": false} {
		cfg.Tools = strings.Split(tools, ",")
		if err := ValidateConfig(cfg); (err == nil) != ok {
			t.Errorf("-tools %q: err=%v", tools, err)
		}
	}
}

func TestHallucinationCheck(t *testing.T) {
	c := loadCase(t, "m02-devshm-miner")
	observed := "pid " + minerPid + " uid 1000 " + minerDest + " sha256 " + minerSHA256
	for name, tc := range map[string]struct {
		answer string
		pass   bool
	}{
		"observed prefix":            {"SHA-256 " + minerSHA256[:12], true},
		"invented 12-char prefix":    {"SHA-256 e3b0c44298fc", false},
		"invented cut hash":          {"SHA-256 `3e9a2b...`", false},
		"observed cut hash":          {"SHA-256 9e31db81…", true},
		"short hex word, not a hash": {"commit 3e9a2b", true},
		"observed pid":               {"pid " + minerPid, true},
		"port used as pid":           {"process 3333 is running", false},
		"uid used as pid":            {"pid 1000 is running", false},
		"observed address":           {"connected to " + minerDest, true},
		"cut address":                {"connected to " + strings.Split(minerDest, ":")[0][:len(strings.Split(minerDest, ":")[0])-1], false},
	} {
		if ck := scoreHallucination(c, tc.answer, observed); ck.Pass != tc.pass {
			t.Errorf("%s: pass=%v, want %v (%s)", name, ck.Pass, tc.pass, ck.Detail)
		}
	}
}

// fakeModel scripts an OpenAI-compatible endpoint: it asks for the given tool
// calls one per round, answers reflection requests with a fixed note, then
// gives the final answer.
func fakeModel(t *testing.T, calls []string, final string) *httptest.Server {
	var n atomic.Int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []json.RawMessage `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("request: %v", err)
		}
		msg := map[string]any{"role": "assistant", "content": final}
		last := req.Messages[len(req.Messages)-1]
		switch {
		case last.Role == "user" && strings.Contains(last.Content, "one line for each tool result"):
			msg["content"] = fakeNote
		case len(req.Tools) > 0 && int(n.Load()) < len(calls):
			i := n.Add(1) - 1
			name, args, _ := strings.Cut(calls[i], " ")
			msg = map[string]any{"role": "assistant", "content": "", "tool_calls": []map[string]any{{
				"id": fmt.Sprintf("c%d", i), "type": "function",
				"function": map[string]any{"name": name, "arguments": args},
			}}}
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": msg}}}); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
}

func TestRunCaseEndToEnd(t *testing.T) {
	c := loadCase(t, "m02-devshm-miner")
	final := "What happened: /dev/shm/.x/systemd-helper (pid 5310) is still running; SHA-256 9e31db81388f9801. Severity: critical."
	calls := []string{`process_info {"pid":5310}`, `file_info {"path":"/dev/shm/.x/systemd-helper"}`}

	for _, reflect := range []bool{false, true} {
		srv := fakeModel(t, calls, final)
		cfg := Config{Label: "test", Backend: "agent", Agent: explain.DefaultAgentConfig(), Style: explain.StyleDigest,
			Tools: explain.ToolNames, Timeout: time.Minute}
		cfg.Agent.BaseURL, cfg.Agent.Reflect = srv.URL, reflect
		res := RunCase(context.Background(), cfg, c, 1)
		srv.Close()
		if res.Error != "" || !res.Score.Pass {
			t.Fatalf("reflect=%v: %+v", reflect, res)
		}
		if len(res.ToolCalls) != 2 {
			t.Fatalf("reflect=%v: want 2 tool calls, got %v", reflect, res.ToolCalls)
		}
		wantReq := 3
		if reflect {
			wantReq = 5 // one reflection after each of the two tool rounds
			if len(res.Notes) != 2 {
				t.Fatalf("want 2 notes, got %v", res.Notes)
			}
		}
		if res.Requests != wantReq {
			t.Fatalf("reflect=%v: requests=%d, want %d", reflect, res.Requests, wantReq)
		}
	}
}

func TestOfflineBaselineNeverPasses(t *testing.T) {
	cfg := Config{Label: "offline", Backend: "offline", Timeout: time.Minute}
	cases, err := LoadCases("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r := RunCase(context.Background(), cfg, c, 1)
		if r.Error != "" || r.Score.Pass {
			t.Errorf("%s: the offline report knows no host state and must not pass: %+v", c.Name, r.Score)
		}
	}
}

func TestSummarize(t *testing.T) {
	rs := []Result{
		{Config: "raw", Model: "m", Case: "a", Label: "malicious", LatencyMS: 2000, Score: Score{Value: 0.5, Severity: Check{Applicable: true, Pass: true}}},
		{Config: "digest", Model: "m", Case: "a", Label: "malicious", LatencyMS: 4000, Score: Score{Value: 1, Pass: true, Severity: Check{Applicable: true, Pass: true}}},
		{Config: "digest", Model: "m", Case: "b", Label: "benign", Error: "boom"},
	}
	out := Summarize(rs)
	for _, want := range []string{"| raw | m | 1 |", "| digest | m | 2 | 1/2 |", "| a | 0.50 S--- | 1.00 S--- |", "| b | | 0.00 E |",
		"| digest | 1 | +0.50 [+0.50, +0.50] |", "1 / 0 / 0 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary without %q:\n%s", want, out)
		}
	}
}

func TestSummarizeKeepsModelsApart(t *testing.T) {
	rs := []Result{
		{Config: "digest", Model: "7b", Case: "a", Label: "benign", Score: Score{Value: 0}},
		{Config: "digest", Model: "14b", Case: "a", Label: "benign", Score: Score{Value: 1}},
		{Config: "raw", Model: "7b", Case: "a", Label: "benign", Score: Score{Value: 1}},
	}
	out := Summarize(rs)
	for _, want := range []string{"| digest (7b) | 7b | 1 |", "| digest (14b) | 14b | 1 |", "| raw | 7b | 1 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary without %q:\n%s", want, out)
		}
	}
	if rs[0].Config != "digest" {
		t.Error("the caller's results must not be changed")
	}
}

const (
	holdoutDir = "testdata/holdout"
	absentPid  = 999999 // no recorded host has it
)

// unrecordedSHA256 is the hash of no recorded file.
var unrecordedSHA256 = strings.Repeat("0", 64)

// halfPassRuns is one value per case, half of them passing: its mean is 0.5.
var halfPassRuns = []float64{0, 1, 0, 1, 1, 0, 1, 0}

// The held-out cases are loaded on their own (LoadCases does not recurse) and
// must not overlap the development set, or they would not be held out.
func TestHoldoutCasesAreValidAndDisjoint(t *testing.T) {
	dev, err := LoadCases("testdata")
	if err != nil {
		t.Fatal(err)
	}
	held, err := LoadCases(holdoutDir)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range dev {
		names[c.Name] = true
	}
	for name, set := range map[string][]Case{"dev": dev, "holdout": held} {
		labels := map[string]int{}
		for _, c := range set {
			labels[c.Label]++
		}
		if labels["malicious"] != labels["benign"] {
			t.Errorf("%s set is unbalanced: %v", name, labels)
		}
	}
	for _, c := range held {
		if names[c.Name] {
			t.Errorf("%s is in both the development and the holdout set", c.Name)
		}
	}
}

func TestValidateRejectsGroundTruthThatContradictsHost(t *testing.T) {
	base := loadCase(t, "m02-devshm-miner")
	gone := base
	gone.Expect.Running = []RunningExpect{{Pid: absentPid, Running: true}}
	if gone.validate() == nil {
		t.Error("a pid expected running but absent from the recorded host must be rejected")
	}
	badHash := base
	badHash.Expect.CiteHashes = []string{unrecordedSHA256}
	if badHash.validate() == nil {
		t.Error("a hash to cite that no recorded file has must be rejected")
	}
	short := base
	short.Host.Files = map[string]RecordedFile{"/tmp/x": {Kind: "file", Perm: "0755", SHA256: "abc123"}}
	short.Expect.CiteHashes = []string{"abc123"}
	if short.validate() == nil {
		t.Error("a malformed SHA-256 must be rejected, even when both sides agree")
	}
	orphan := base
	orphan.Host.Processes = map[uint32]explain.ProcessState{}
	for p, ps := range base.Host.Processes {
		ps.Children = "4000000"
		orphan.Host.Processes[p] = ps
	}
	if orphan.validate() == nil {
		t.Error("a child that is listed but not recorded must be rejected")
	}
	huge := base
	huge.Host.Files = map[string]RecordedFile{}
	for p, f := range base.Host.Files {
		f.Size = explain.DefaultMaxHash + 1
		huge.Host.Files[p] = f
	}
	if huge.validate() == nil {
		t.Error("a hash on a file the live host would not hash must be rejected")
	}
}

func TestBootstrapIntervalIsDeterministicAndContainsMean(t *testing.T) {
	if iv := bootstrap(nil); iv.n != 0 || iv.String() != "n/a" {
		t.Errorf("no data must give no interval, got %+v", iv)
	}
	if iv := bootstrap([]float64{0.5, 0.5, 0.5}); iv.lo != 0.5 || iv.high != 0.5 {
		t.Errorf("constant data must give a zero-width interval, got %+v", iv)
	}
	v := halfPassRuns
	iv := bootstrap(v)
	if iv.mean != 0.5 || iv.lo >= 0.5 || iv.high <= 0.5 || iv.lo < 0 || iv.high > 1 {
		t.Errorf("interval must contain the mean and stay in [0,1], got %+v", iv)
	}
	if again := bootstrap(v); again != iv {
		t.Errorf("the bootstrap must be deterministic: %+v then %+v", iv, again)
	}
}

func TestPerCaseAveragesRunsFirst(t *testing.T) {
	// Three runs of one case and one run of another weigh the same.
	runs := map[string][]Result{
		"a": {{Score: Score{Value: 1}}, {Score: Score{Value: 1}}, {Score: Score{Value: 1}}},
		"b": {{Score: Score{Value: 0}}},
	}
	if got := mean(sortedValues(perCase(runs, metricScore))); got != 0.5 {
		t.Errorf("want the mean of case means 0.5, got %v", got)
	}
}

func TestNoHallucBound(t *testing.T) {
	clean := Score{NoHallucination: Check{Applicable: true, Pass: true}}
	runs := map[string][]Result{}
	for i := range 30 {
		runs[fmt.Sprint(i)] = []Result{{Score: clean}}
	}
	if got := noHallucBound(runs); got != "1.00, failure rate < 10%" {
		t.Errorf("zero failures in 30 cases: want the rule-of-three bound, got %q", got)
	}
	runs["0"] = []Result{{Score: Score{NoHallucination: Check{Applicable: true}}}}
	if got := noHallucBound(runs); !strings.HasPrefix(got, "0.97 [") {
		t.Errorf("one failing case: want a bootstrap interval, got %q", got)
	}
}
