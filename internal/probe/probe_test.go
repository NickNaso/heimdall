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
	if err := p.Taint(pid); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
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
		if ev.Kind != EventExec || ev.Pid != pid || cString(ev.Comm[:]) != "true" {
			continue
		}
		if ev.RootPid != pid {
			t.Fatalf("root_pid = %d, want %d: the mark was lost", ev.RootPid, pid)
		}
		return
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
