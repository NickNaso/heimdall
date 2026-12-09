//go:build linux

package probe

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
		if got := joinNames(t, ev.Cwd[:], ev.CwdLen); got != dir {
			t.Errorf("cwd = %q, want %q", got, dir)
		}
		return
	}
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
