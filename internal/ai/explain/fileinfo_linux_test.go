// SPDX-License-Identifier: Apache-2.0

//go:build linux

package explain

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// mkfifoKept creates a FIFO at path plus a second name for the same inode, so
// a test can still reach the FIFO (and unblock a reader) after path has been
// replaced.
func mkfifoKept(t *testing.T, path string) (keep string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("mkfifo not supported here: %v", err)
	}
	keep = path + ".keep"
	if err := os.Link(path, keep); err != nil {
		t.Fatalf("link: %v", err)
	}
	return keep
}

// unblockFIFO opens the FIFO for writing, which releases a reader blocked in
// open(2). It is how a failing test gets its goroutine back.
func unblockFIFO(t *testing.T, keep string) {
	t.Helper()
	f, err := os.OpenFile(keep, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Logf("unblocking the FIFO: %v", err)
		return
	}
	if err := f.Close(); err != nil {
		t.Logf("closing the FIFO writer: %v", err)
	}
}

type toolResult struct {
	out string
	err error
}

// fileInfoWithin runs file_info on path and fails the test if it does not
// return within limit.
func fileInfoWithin(t *testing.T, path, keep string, limit time.Duration) toolResult {
	t.Helper()
	done := make(chan toolResult, 1)
	go func() {
		out, err := runTool(t, fileInfoTool{maxHash: testMaxHash}, chainWithPath(path), `{"path":"`+path+`"}`)
		done <- toolResult{out, err}
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(limit):
		unblockFIFO(t, keep)
		<-done
		t.Fatalf("file_info on %s blocked for more than %s", path, limit)
		return toolResult{}
	}
}

func TestFileInfoDoesNotOpenFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "payload")
	keep := mkfifoKept(t, p)
	r := fileInfoWithin(t, p, keep, time.Second)
	if r.err != nil || !strings.Contains(r.out, "type=special") || strings.Contains(r.out, "sha256=") {
		t.Fatalf("got %q err=%v", r.out, r.err)
	}
}

// TestFileInfoFIFOSwappedAfterLstat places a FIFO on the path exactly between
// the Lstat and the open: the open must not block and nothing is hashed.
func TestFileInfoFIFOSwappedAfterLstat(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "payload")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	keep := mkfifoKept(t, fifo)

	beforeOpen = func() {
		if err := os.Rename(fifo, p); err != nil {
			t.Errorf("swap: %v", err)
		}
	}
	t.Cleanup(func() { beforeOpen = nil })

	r := fileInfoWithin(t, p, keep, time.Second)
	if r.err != nil || strings.Contains(r.out, "sha256=") || !strings.Contains(r.out, "changed during inspection") {
		t.Fatalf("got %q err=%v", r.out, r.err)
	}
}

// TestFileInfoSwapRaceNeverBlocks is the reporter's experiment: a goroutine
// keeps renaming a regular file and a FIFO onto the chain path while file_info
// runs in a loop. No call may block.
func TestFileInfoSwapRaceNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "payload")
	reg, fifo := filepath.Join(dir, "reg"), filepath.Join(dir, "fifo")
	keep := mkfifoKept(t, fifo)
	if err := os.WriteFile(reg, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Hard links keep both inodes reachable under reg and keep while the
	// swapper moves fresh links onto p.
	var stop atomic.Bool
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		tmp := filepath.Join(dir, "tmp")
		for i := 0; !stop.Load(); i++ {
			src := reg
			if i%2 == 1 {
				src = keep
			}
			if err := os.Link(src, tmp); err != nil {
				t.Errorf("link: %v", err)
				return
			}
			if err := os.Rename(tmp, p); err != nil {
				t.Errorf("rename: %v", err)
				return
			}
		}
	}()
	defer func() {
		stop.Store(true)
		<-swapped
	}()

	deadline := time.Now().Add(time.Second)
	calls := 0
	for time.Now().Before(deadline) {
		r := fileInfoWithin(t, p, keep, 2*time.Second)
		if r.err != nil {
			t.Fatalf("call %d: %v", calls, r.err)
		}
		calls++
	}
	t.Logf("%d file_info calls during the swap race, none blocked", calls)
}
