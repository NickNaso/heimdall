package explain

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/NickNaso/heimdall/internal/alert"
)

const (
	digestPid    uint32 = 4242
	digestParent uint32 = 4100
	digestPath          = "/tmp/.cache/kworkerd"
	knownSum            = "a53cbf738270532735e0996068b39df80e6310fc32af2ac21cdd88fb3f93ecd6"
	unknownSum          = "9e31db81388f9801aa2eac054364b739af730f1087efc7f677dc0400930adb19"
)

// mapHost is an in-memory Host for the digest tests.
type mapHost struct {
	procs map[uint32]ProcessState
	files map[string]FileState
}

func (h mapHost) Process(_ context.Context, pid uint32) (ProcessState, error) {
	p, ok := h.procs[pid]
	if !ok {
		return ProcessState{}, fmt.Errorf("%d: %w", pid, fs.ErrNotExist)
	}
	p.Pid = pid
	return p, nil
}

func (h mapHost) File(_ context.Context, path string) (FileState, error) {
	f, ok := h.files[path]
	if !ok {
		return FileState{}, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	f.Path = path
	return f, nil
}

func digestChainFixture() Chain {
	return Chain{ID: digestPid, MaxScore: 7, Alerts: []alert.Alert{
		{Kind: alert.NovelExec, Score: 4, Pid: digestPid, Ppid: digestParent, Path: digestPath, Signals: alert.SignalNewBinary | alert.SignalSuspiciousPath},
		{Kind: alert.NovelConnect, Score: 7, Pid: digestPid, RootPid: digestPid, Comm: "kworkerd", Dest: "185.220.101.7:4444", Signals: alert.SignalNewDestPort},
	}}
}

func runDigest(t *testing.T, tool Tool, args string) map[string]any {
	t.Helper()
	out, err := tool.Run(context.Background(), digestChainFixture(), json.RawMessage(args))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("digest output is not JSON: %v\n%s", err, out)
	}
	return m
}

func facts(m map[string]any) string {
	var parts []string
	for _, f := range m["facts"].([]any) {
		parts = append(parts, f.(string))
	}
	return strings.Join(parts, " | ")
}

func TestDigestProcessDeletedAndReparented(t *testing.T) {
	h := mapHost{procs: map[uint32]ProcessState{
		digestPid: {PPid: 1, Name: "kworkerd", Uid: "1000", Exe: digestPath + " (deleted)"},
		1:         {Name: "systemd"},
	}}
	m := runDigest(t, processInfoTool{host: h, style: StyleDigest}, fmt.Sprintf(`{"pid":%d}`, digestPid))
	if m["still_running"] != true || m["executable_deleted"] != true || m["reparented_to_init"] != true || m["role_in_chain"] != "root" {
		t.Fatalf("unexpected digest: %v", m)
	}
	f := facts(m)
	for _, want := range []string{"STILL RUNNING", "DELETED", "re-parented to init", "is not known", `"systemd(1)"`} {
		if !strings.Contains(f, want) {
			t.Errorf("facts without %q: %s", want, f)
		}
	}
}

func TestDigestProcessGone(t *testing.T) {
	m := runDigest(t, processInfoTool{host: mapHost{}, style: StyleDigest}, fmt.Sprintf(`{"pid":%d}`, digestPid))
	if m["still_running"] != false || !strings.Contains(facts(m), "NOT running") {
		t.Fatalf("unexpected digest: %v", m)
	}
}

func TestDigestFileHashVerdicts(t *testing.T) {
	file := func(sum string) mapHost {
		return mapHost{files: map[string]FileState{digestPath: {Kind: "file", Perm: 0o755, Size: 10, ModTime: time.Unix(0, 0), SHA256: sum}}}
	}
	known := KnownHashes{knownSum: {"/usr/bin/nc.openbsd (netcat-openbsd)"}}
	for _, tc := range []struct {
		name, sum string
		known     KnownHashes
		verdict   string
		renamed   bool
		fact      string
	}{
		{"unknown", unknownSum, known, "no", false, "NOT in the known-good list"},
		{"renamed known", knownSum, known, "yes", true, "renamed"},
		{"one of several names", knownSum, KnownHashes{knownSum: {"/usr/bin/sh", "/usr/bin/kworkerd"}}, "yes", false, `MATCHES the known-good file "/usr/bin/kworkerd" (and 1 more`},
		{"no list", unknownSum, nil, "not_checked", false, "cannot be judged"},
	} {
		m := runDigest(t, fileInfoTool{host: file(tc.sum), style: StyleDigest, known: tc.known}, `{"path":"`+digestPath+`"}`)
		if m["hash_known"] != tc.verdict || m["renamed_known_binary"] != tc.renamed || !strings.Contains(facts(m), tc.fact) {
			t.Errorf("%s: unexpected digest: %v", tc.name, m)
		}
		if prefix := "starting " + tc.sum[:hashPrefixLen]; !strings.Contains(facts(m), prefix) {
			t.Errorf("%s: facts must lead with the hash prefix to quote (%q): %s", tc.name, prefix, facts(m))
		}
	}
	m := runDigest(t, fileInfoTool{host: mapHost{}, style: StyleDigest}, `{"path":"`+digestPath+`"}`)
	if m["exists"] != false || !strings.Contains(facts(m), "NO LONGER EXISTS") || !strings.Contains(facts(m), "is not known") {
		t.Errorf("missing file: %v", m)
	}
}

// The raw style must carry the same evidence as the digest, or comparing the
// two would compare what the model knows, not how it is presented.
func TestRawFileInfoReportsHashVerdict(t *testing.T) {
	h := mapHost{files: map[string]FileState{digestPath: {Kind: "file", ModTime: time.Unix(0, 0), SHA256: knownSum}}}
	for name, tc := range map[string]struct {
		known KnownHashes
		want  string
	}{
		"renamed":     {KnownHashes{knownSum: {"/usr/bin/sh"}}, `known_good=yes known_as="/usr/bin/sh" other_known_names=0 renamed=true`},
		"same name":   {KnownHashes{knownSum: {"/usr/bin/sh", "/usr/bin/kworkerd"}}, `known_good=yes known_as="/usr/bin/kworkerd" other_known_names=1 renamed=false`},
		"unknown":     {KnownHashes{unknownSum: {"/usr/bin/sh"}}, "known_good=no\n"},
		"not checked": {nil, "known_good=not_checked\n"},
	} {
		out, err := runTool(t, fileInfoTool{host: h, style: StyleRaw, known: tc.known}, digestChainFixture(), `{"path":"`+digestPath+`"}`)
		if err != nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: want %q, got %q err=%v", name, tc.want, out, err)
		}
	}
}

func TestExitedProcessIsNotRunning(t *testing.T) {
	for name, tc := range map[string]struct {
		state   string
		threads int
		running bool
	}{
		"zombie":                           {"Z (zombie)", 1, false},
		"dead":                             {"X (dead)", 0, false},
		"sleeping":                         {"S (sleeping)", 1, true},
		"main thread gone, others running": {"Z (zombie)", 3, true},
	} {
		h := mapHost{procs: map[uint32]ProcessState{digestPid: {PPid: digestParent, Name: "kworkerd", State: tc.state, Threads: tc.threads, Uid: "0"}}}
		m := runDigest(t, processInfoTool{host: h, style: StyleDigest}, pidArgs(digestPid))
		if m["still_running"] != tc.running || strings.Contains(facts(m), "STILL RUNNING") != tc.running {
			t.Errorf("%s: digest says %v", name, m)
		}
		out, err := runTool(t, processInfoTool{host: h, style: StyleRaw}, digestChainFixture(), pidArgs(digestPid))
		if err != nil || strings.Contains(out, "running=yes") != tc.running {
			t.Errorf("%s: raw says %q err=%v", name, out, err)
		}
	}
}

func TestRelativesAreVerifiedAndReportedInBothStyles(t *testing.T) {
	h := mapHost{procs: map[uint32]ProcessState{
		digestPid:    {PPid: digestParent, Name: "kworkerd", State: "S (sleeping)", Uid: "0", Children: "5001 5002 5003"},
		digestParent: {PPid: 880, Name: "sh"},
		880:          {PPid: 1, Name: "apache2"},
		1:            {Name: "systemd"},
		5001:         {PPid: digestPid, Name: "curl", State: "S (sleeping)", Threads: 1},
		5002:         {PPid: digestPid, Name: "curl", State: "Z (zombie)", Threads: 1},
		// 5003 exited between the two reads.
	}}
	f := facts(runDigest(t, processInfoTool{host: h, style: StyleDigest}, pidArgs(digestPid)))
	for _, want := range []string{"1 running child process(es): [5001]", "2 child process(es) have already exited: [5002 5003]", `"sh(4100)" <- "apache2(880)" <- "systemd(1)"`} {
		if !strings.Contains(f, want) {
			t.Errorf("digest without %q: %s", want, f)
		}
	}
	out, err := runTool(t, processInfoTool{host: h, style: StyleRaw}, digestChainFixture(), pidArgs(digestPid))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"children_running=5001\n", "children_exited=5002 5003\n", `ancestry="sh(4100)" <- "apache2(880)" <- "systemd(1)"`} {
		if !strings.Contains(out, want) {
			t.Errorf("raw without %q: %s", want, out)
		}
	}
}

func TestChildChecksAreBounded(t *testing.T) {
	var kids []string
	for i := range maxChildChecks + 3 {
		kids = append(kids, itoa(uint32(6000+i)))
	}
	r := relativesOf(context.Background(), mapHost{}, ProcessState{Children: strings.Join(kids, " ")})
	if len(r.Exited) != maxChildChecks || len(r.Unverified) != 3 {
		t.Errorf("checked %d children, left %d", len(r.Exited), len(r.Unverified))
	}
}

func TestRootVerdictUsesEffectiveUid(t *testing.T) {
	for name, tc := range map[string]struct {
		uid, euid string
		root      bool
	}{
		"setuid root":         {"1000", "0", true},
		"dropped privileges":  {"0", "33", false},
		"plain root":          {"0", "0", true},
		"euid not recorded":   {"0", "", true},
		"plain ordinary user": {"1000", "1000", false},
	} {
		h := mapHost{procs: map[uint32]ProcessState{digestPid: {Name: "x", State: "S (sleeping)", Uid: tc.uid, EUid: tc.euid}}}
		m := runDigest(t, processInfoTool{host: h, style: StyleDigest}, pidArgs(digestPid))
		if m["runs_as_root"] != tc.root || strings.Contains(facts(m), "runs as root") != tc.root {
			t.Errorf("%s: got %v", name, m)
		}
	}
}

func TestDigestChainClassifiesDestinations(t *testing.T) {
	m := runDigest(t, chainAlertsTool{style: StyleDigest}, `{}`)
	if f := facts(m); !strings.Contains(f, "a public address") || !strings.Contains(f, "volatile") {
		t.Fatalf("unexpected facts: %s", f)
	}
	for dest, want := range map[string]string{"127.0.0.1:80": "loopback", "10.1.2.3:22": "private", "8.8.8.8:53": "public", "bogus": "unknown"} {
		if got := destScope(dest); got != want {
			t.Errorf("%s: got %s, want %s", dest, got, want)
		}
	}
}

func TestLoadKnownHashes(t *testing.T) {
	k, err := LoadKnownHashes(strings.NewReader("# comment\n\n" + strings.ToUpper(knownSum) + " */usr/bin/nc.openbsd\n"))
	if err != nil || len(k[knownSum]) != 1 || k[knownSum][0] != "/usr/bin/nc.openbsd" {
		t.Fatalf("got %v err=%v", k, err)
	}
	k, err = LoadKnownHashes(strings.NewReader(knownSum + "  /usr/bin/dash\n" + knownSum + "  /usr/bin/sh\n"))
	if err != nil || len(k[knownSum]) != 2 {
		t.Fatalf("identical files must all be kept: got %v err=%v", k, err)
	}
	if _, err := LoadKnownHashes(strings.NewReader("abc /bin/x\n")); err == nil {
		t.Fatal("a malformed hash must be an error")
	}
	if k, err := LoadKnownHashes(strings.NewReader("")); err != nil || len(k) != 0 {
		t.Fatalf("empty input: got %v err=%v", k, err)
	}
}

func TestNewToolsStyle(t *testing.T) {
	if _, err := NewTools(ToolNames, ToolOptions{Style: "fancy"}); err == nil {
		t.Fatal("an unknown style must be an error")
	}
	tools, err := NewTools([]string{"chain_alerts"}, ToolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tools[0].Run(context.Background(), digestChainFixture(), json.RawMessage(`{}`))
	if err != nil || !strings.HasPrefix(out, `{"tool":"chain_alerts"`) {
		t.Fatalf("the default style must be digest, got %q err=%v", out, err)
	}
}
