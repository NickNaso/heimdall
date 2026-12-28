// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NickNaso/heimdall/internal/alert"
)

const (
	testMaxHash  int64  = 1 << 20 // hash limit in ordinary tests
	grandChild   uint32 = 7777    // child of the child: not named in the chain
	unrelatedPid uint32 = 4242    // unrelated process, child of init
	missingPid   uint32 = 99      // neither in the chain nor in the fake /proc
)

func pidArgs(pid uint32) string { return `{"pid":` + strconv.FormatUint(uint64(pid), 10) + `}` }

func chainWithPath(path string) Chain {
	return Chain{ID: rootPid, MaxScore: 4, Alerts: []alert.Alert{
		{Kind: alert.NovelExec, Score: 4, Pid: rootPid, Ppid: 1, Path: path,
			StartNs: fakeStart(rootPid), PpidStartNs: fakeStart(1)},
	}}
}

func runTool(t *testing.T, tool Tool, ch Chain, args string) (string, error) {
	t.Helper()
	return tool.Run(context.Background(), ch, json.RawMessage(args))
}

func TestFileInfoHashesChainFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "payload")
	content := []byte("test payload")
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	out, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath(p), `{"path":"`+filepath.ToSlash(p)+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "sha256="+hex.EncodeToString(sum[:])) || !strings.Contains(out, "type=file") {
		t.Fatalf("unexpected output: %s", out)
	}
	if strings.Contains(out, string(content)) {
		t.Fatal("the file contents must never be returned")
	}
}

func TestFileInfoHashesEmptyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(nil)
	out, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath(p), `{"path":"`+filepath.ToSlash(p)+`"}`)
	if err != nil || !strings.Contains(out, "size=0") || !strings.Contains(out, "sha256="+hex.EncodeToString(sum[:])) {
		t.Fatalf("got %q err=%v", out, err)
	}
}

func TestFileInfoRejectsPathsOutsideChain(t *testing.T) {
	for name, args := range map[string]string{
		"outside the chain": `{"path":"/etc/shadow"}`,
		"empty":             `{"path":""}`,
		"missing":           `{}`,
		"relative":          `{"path":"payload"}`,
		"unknown field":     `{"path":"/tmp/payload","follow":true}`,
		"invalid json":      `{"path":`,
	} {
		if _, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath("/tmp/payload"), args); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestFileInfoReportsDeletedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gone")
	out, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath(p), `{"path":"`+filepath.ToSlash(p)+`"}`)
	if err != nil || !strings.Contains(out, "no longer exists") {
		t.Fatalf("got %q err=%v", out, err)
	}
}

func TestFileInfoHashLimitBoundary(t *testing.T) {
	const limit = 16
	for _, tc := range []struct {
		size   int
		hashed bool
	}{{limit, true}, {limit + 1, false}} {
		p := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(p, make([]byte, tc.size), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runTool(t, fileInfoTool{maxHash: limit}, chainWithPath(p), `{"path":"`+filepath.ToSlash(p)+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out, "sha256="); got != tc.hashed {
			t.Errorf("size %d with limit %d: hashed=%v, want %v\n%s", tc.size, limit, got, tc.hashed, out)
		}
	}
}

func TestFileInfoDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not supported here: %v", err)
	}
	out, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath(link), `{"path":"`+filepath.ToSlash(link)+`"}`)
	if err != nil || !strings.Contains(out, "not followed") || strings.Contains(out, "sha256=") {
		t.Fatalf("got %q err=%v", out, err)
	}
}

// fakeStart is when a process of fakeProc started, as the sensor reports it.
func fakeStart(pid uint32) uint64 { return uint64(pid)*nsPerTick + 7 }

// writeStat writes /proc/<pid>/stat for a process with that start.
func writeStat(t *testing.T, root string, pid uint32, startNs uint64) {
	t.Helper()
	stat := itoa(pid) + " (a) b) S" + strings.Repeat(" 0", 18) + " " + strconv.FormatUint(startNs/nsPerTick, 10) + " 0\n"
	if err := os.WriteFile(filepath.Join(root, itoa(pid), "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeProc builds a minimal /proc in a temporary directory.
func fakeProc(t *testing.T, procs map[uint32]uint32) string {
	t.Helper()
	root := t.TempDir()
	for pid, ppid := range procs {
		dir := filepath.Join(root, itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := "Name:\tcurl\nState:\tS (sleeping)\nPPid:\t" + itoa(ppid) + "\nUid:\t0\t0\t0\t0\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte("curl\x00-s\x00http://x\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		writeStat(t, root, pid, fakeStart(pid))
	}
	return root
}

func itoa(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

func TestProcessInfoForChainAndChildren(t *testing.T) {
	root := fakeProc(t, map[uint32]uint32{rootPid: 1, childPid: rootPid, grandChild: childPid, unrelatedPid: 1})
	tool := processInfoTool{procRoot: root}
	ch := chainWithPath("/tmp/payload") // names only rootPid (and its parent 1)

	out, err := runTool(t, tool, ch, pidArgs(rootPid))
	if err != nil || !strings.Contains(out, "running=yes") || !strings.Contains(out, `command="curl -s http://x"`) {
		t.Fatalf("root: got %q err=%v", out, err)
	}
	if _, err := runTool(t, tool, ch, pidArgs(childPid)); err != nil {
		t.Fatalf("a direct child of the root must be allowed: %v", err)
	}
	if _, err := runTool(t, tool, ch, pidArgs(grandChild)); err == nil {
		t.Fatal("a grandchild not named in the chain must not be inspected")
	}
	if _, err := runTool(t, tool, ch, pidArgs(unrelatedPid)); err == nil {
		t.Fatal("a sibling of the root (another child of its parent) must not be inspected")
	}
}

func TestProcessInfoAllowsParentButNotItsChildren(t *testing.T) {
	const parentPid uint32 = 1200 // the shell that launched the root
	root := fakeProc(t, map[uint32]uint32{parentPid: 1, rootPid: parentPid, unrelatedPid: parentPid})
	tool := processInfoTool{procRoot: root}
	ch := Chain{ID: rootPid, Alerts: []alert.Alert{{Kind: alert.NovelExec, Pid: rootPid, Ppid: parentPid,
		StartNs: fakeStart(rootPid), PpidStartNs: fakeStart(parentPid)}}}
	if _, err := runTool(t, tool, ch, pidArgs(parentPid)); err != nil {
		t.Fatalf("the root's parent is named in the chain and must be inspectable: %v", err)
	}
	if _, err := runTool(t, tool, ch, pidArgs(unrelatedPid)); err == nil {
		t.Fatal("another child of the parent does not belong to the chain")
	}
}

func TestProcessInfoReportsExitedChainProcess(t *testing.T) {
	tool := processInfoTool{procRoot: fakeProc(t, nil)}
	out, err := runTool(t, tool, chainWithPath("/tmp/payload"), pidArgs(rootPid))
	if err != nil || !strings.Contains(out, "no longer running") {
		t.Fatalf("got %q err=%v", out, err)
	}
	if _, err := runTool(t, tool, chainWithPath("/tmp/payload"), pidArgs(missingPid)); err == nil {
		t.Fatal("unrelated, missing pid: want an error")
	}
}

func TestProcessInfoRejectsBadPid(t *testing.T) {
	tool := processInfoTool{procRoot: fakeProc(t, nil)}
	for _, args := range []string{`{"pid":0}`, `{"pid":-1}`, `{"pid":99999999}`, `{"pid":"1"}`, `{}`} {
		if _, err := runTool(t, tool, chainWithPath("/x"), args); err == nil {
			t.Errorf("%s: want an error", args)
		}
	}
}

func TestChainAlertsToolReturnsChain(t *testing.T) {
	out, err := runTool(t, chainAlertsTool{}, testChain(), `{}`)
	if err != nil || !strings.Contains(out, "127.0.0.1:4444") {
		t.Fatalf("got %q err=%v", out, err)
	}
}

func TestToolsByName(t *testing.T) {
	all, err := ToolsByName(ToolNames)
	if err != nil || len(all) != 3 {
		t.Fatalf("all tools: got %d err=%v", len(all), err)
	}
	none, err := ToolsByName([]string{""})
	if err != nil || len(none) != 0 {
		t.Fatalf("empty list: got %d err=%v", len(none), err)
	}
	dedup, err := ToolsByName([]string{"file_info", " file_info "})
	if err != nil || len(dedup) != 1 {
		t.Fatalf("duplicates: got %d err=%v", len(dedup), err)
	}
	if _, err := ToolsByName([]string{"shell"}); err == nil {
		t.Fatal("unknown tool: want an error")
	}
}

// Nothing about a process that reuses a pid of the chain may reach the model,
// whether the pid is named as a process, as a root or only as a parent, and
// however soon after the alert it was reused.
func TestProcessInfoDoesNotDiscloseReusedPids(t *testing.T) {
	const parentPid uint32 = 1200
	ch := Chain{ID: rootPid, Alerts: []alert.Alert{
		{Kind: alert.NovelExec, Pid: rootPid, Ppid: parentPid, StartNs: fakeStart(rootPid), PpidStartNs: fakeStart(parentPid)},
		{Kind: alert.NovelConnect, Pid: childPid, RootPid: rootPid, StartNs: fakeStart(childPid), RootStartNs: fakeStart(rootPid)},
	}}
	for _, pid := range []uint32{parentPid, rootPid, childPid} {
		root := fakeProc(t, map[uint32]uint32{pid: 1})
		tool := processInfoTool{procRoot: root}
		if out, err := runTool(t, tool, ch, pidArgs(pid)); err != nil || !strings.Contains(out, "running=yes") {
			t.Errorf("pid %d, same process: got %q err=%v", pid, out, err)
		}
		writeStat(t, root, pid, fakeStart(pid)+nsPerTick)
		if out, err := runTool(t, tool, ch, pidArgs(pid)); err != nil || !strings.Contains(out, "reused") || strings.Contains(out, "curl") {
			t.Errorf("pid %d, reused: got %q err=%v", pid, out, err)
		}
	}
}

func TestProcessInfoRejectsChildrenOfAReusedPid(t *testing.T) {
	root := fakeProc(t, map[uint32]uint32{rootPid: 1, childPid: rootPid})
	writeStat(t, root, rootPid, fakeStart(rootPid)+nsPerTick)
	if out, err := runTool(t, processInfoTool{procRoot: root}, chainWithPath("/tmp/p"), pidArgs(childPid)); err == nil {
		t.Fatalf("a child of the replacement does not belong to the chain, got %q", out)
	}
}

func TestProcessInfoNeedsAStartTime(t *testing.T) {
	root := fakeProc(t, map[uint32]uint32{rootPid: 1})
	ch := Chain{ID: rootPid, Alerts: []alert.Alert{{Kind: alert.NovelExec, Pid: rootPid}}}
	if out, err := runTool(t, processInfoTool{procRoot: root}, ch, pidArgs(rootPid)); err == nil {
		t.Fatalf("an unverifiable process must not be disclosed, got %q", out)
	}
}

// The real /proc agrees with the format of fakeProc.
func TestStartedAtReadsProc(t *testing.T) {
	dir, err := os.OpenRoot("/proc/self")
	if err != nil {
		t.Skip("no /proc here")
	}
	defer dir.Close()
	stat, err := readLimited(dir, "stat", 4<<10)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	ticks, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !startedAt(dir, []uint64{1, ticks*nsPerTick + 3}) || startedAt(dir, []uint64{(ticks + 1) * nsPerTick}) || startedAt(dir, nil) {
		t.Fatal("start time not recognized")
	}
}
