// SPDX-License-Identifier: Apache-2.0

//go:build linux

package probe

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
)

// Run as root to check that the kernel accepts the programs and resolves paths:
//
//	go test -exec sudo -count=1 -v ./internal/probe
func TestExecPathsFromKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load eBPF programs")
	}
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rd, err := ringbuf.NewReader(p.Events())
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	// TempDir is usually below a tmpfs mount, which exercises mount crossing.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "heimdalltest"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("./heimdalltest")
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}

	rd.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("exec event not received: %v", err)
		}
		if len(rec.RawSample) < int(unsafe.Sizeof(ExecEvent{})) {
			continue
		}
		ev := (*ExecEvent)(unsafe.Pointer(&rec.RawSample[0]))
		if ev.Kind != EventExec || int(ev.Pid) != cmd.Process.Pid {
			continue
		}
		want := filepath.Join(dir, "heimdalltest")
		if got := joinNames(t, ev.Exe[:], ev.ExeLen); got != want {
			t.Errorf("exe = %q, want %q", got, want)
		}
		fi, err := os.Stat(want)
		if err != nil {
			t.Fatal(err)
		}
		if ino := fi.Sys().(*syscall.Stat_t).Ino; ev.ExeId.Ino != ino || ev.PexeId.Ino == 0 || ev.StartNs == 0 {
			t.Errorf("exe_id=%+v pexe_id=%+v start=%d, want inode %d", ev.ExeId, ev.PexeId, ev.StartNs, ino)
		}
		di, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if ino := di.Sys().(*syscall.Stat_t).Ino; ev.CwdId.Ino != ino {
			t.Errorf("cwd_id = %+v, want inode %d", ev.CwdId, ino)
		}
		if got := joinNames(t, ev.Cwd[:], ev.CwdLen); got != dir {
			t.Errorf("cwd = %q, want %q", got, dir)
		}
		return
	}
}

const execHelperEnv = "HEIMDALL_EXEC_FROM_THREAD"

// The helper execs from a thread other than the main one, which kills the main
// thread while the process lives on.
func init() {
	if os.Getenv(execHelperEnv) == "" {
		return
	}
	runtime.LockOSThread() // keeps the main thread busy with this goroutine
	if _, err := os.Stdin.Read(make([]byte, 1)); err != nil {
		os.Exit(2)
	}
	go func() {
		runtime.LockOSThread()
		_ = syscall.Exec("/bin/true", []string{"true"}, nil)
		os.Exit(2)
	}()
	select {}
}

func TestTaintSurvivesExecFromAThread(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load eBPF programs")
	}
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rd, err := ringbuf.NewReader(p.Events())
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), execHelperEnv+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(cmd.Process.Pid)
	start := waitExec(t, rd, pid, "").StartNs
	if err := p.Taint(pid, start); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}

	ev := waitExec(t, rd, pid, "true")
	if ev.RootPid != pid || ev.RootStartNs != start {
		t.Fatalf("root = %d started at %d, want %d at %d: the mark was lost", ev.RootPid, ev.RootStartNs, pid, start)
	}
}

// waitExec returns the exec event of a process; comm "" accepts any program.
func waitExec(t *testing.T, rd *ringbuf.Reader, pid uint32, comm string) *ExecEvent {
	t.Helper()
	rd.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("exec event not received: %v", err)
		}
		if len(rec.RawSample) < int(unsafe.Sizeof(ExecEvent{})) {
			continue
		}
		ev := (*ExecEvent)(unsafe.Pointer(&rec.RawSample[0]))
		if ev.Kind == EventExec && ev.Pid == pid && (comm == "" || cString(ev.Comm[:]) == comm) {
			return ev
		}
	}
}

// A child inherits the mark with the identity of its root, but only from the
// process that was marked, not from another one holding the same pid.
func TestTaintFollowsTheProcessNotThePid(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load eBPF programs")
	}
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rd, err := ringbuf.NewReader(p.Events())
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	for name, stale := range map[string]uint64{"marked": 0, "pid reused": 1} {
		// The shell waits for a line, then runs a child and prints its pid.
		cmd := exec.Command("/bin/sh", "-c", "read x; /bin/true & echo $!; wait")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := uint32(cmd.Process.Pid)
		start := waitExec(t, rd, pid, "").StartNs
		// heimdall-explain compares start_ns with field 22 of this file.
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/stat")
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if want := strconv.FormatUint(start/uint64(time.Second/100), 10); f[19] != want {
			t.Errorf("start in /proc = %s ticks, start_ns says %s", f[19], want)
		}
		if err := p.Taint(pid, start-stale); err != nil {
			t.Fatal(err)
		}
		if _, err := in.Write([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		child, err := strconv.ParseUint(strings.TrimSpace(out.String()), 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		ev := waitExec(t, rd, uint32(child), "")
		wantPid, wantStart := pid, start
		if stale != 0 {
			wantPid, wantStart = 0, 0
		}
		if ev.RootPid != wantPid || ev.RootStartNs != wantStart {
			t.Errorf("%s: root = %d started at %d, want %d at %d", name, ev.RootPid, ev.RootStartNs, wantPid, wantStart)
		}
		if ev.Ppid != pid || ev.PstartNs != start {
			t.Errorf("%s: parent = %d started at %d, want %d at %d", name, ev.Ppid, ev.PstartNs, pid, start)
		}
	}
}

func cString(b []int8) string {
	s := unsafe.String((*byte)(unsafe.Pointer(&b[0])), len(b))
	s, _, _ = strings.Cut(s, "\x00")
	return s
}

func joinNames(t *testing.T, buf []int8, n uint32) string {
	t.Helper()
	if int(n) > len(buf) {
		t.Fatalf("path not resolved: length %#x", n)
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), n)
	names := strings.Split(string(bytes.TrimSuffix(b, []byte{0})), "\x00")
	slices.Reverse(names)
	return "/" + strings.Join(names, "/")
}
