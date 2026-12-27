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
	for _, want := range []string{"STILL RUNNING", "DELETED", "re-parented to init", `"systemd(1)"`} {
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
	known := KnownHashes{knownSum: "/usr/bin/nc.openbsd (netcat-openbsd)"}
	for _, tc := range []struct {
		name, sum string
		known     KnownHashes
		verdict   string
		renamed   bool
		fact      string
	}{
		{"unknown", unknownSum, known, "no", false, "NOT in the known-good list"},
		{"renamed known", knownSum, known, "yes", true, "renamed"},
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
	if m["exists"] != false || !strings.Contains(facts(m), "NO LONGER EXISTS") {
		t.Errorf("missing file: %v", m)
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
	if err != nil || k[knownSum] != "/usr/bin/nc.openbsd" {
		t.Fatalf("got %v err=%v", k, err)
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
