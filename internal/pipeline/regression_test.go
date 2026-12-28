// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pipeline

import (
	"testing"
	"time"
	"unsafe"

	"github.com/NickNaso/heimdall/internal/probe"
)

func TestDecodeClearsStaleStringTails(t *testing.T) {
	var src probe.ExecEvent
	src.Kind = probe.EventExec
	for _, b := range [][]int8{src.Filename[:], src.Pcomm[:]} {
		for i := range b {
			b[i] = 'z'
		}
		b[1] = 0
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&src)), unsafe.Sizeof(src))
	var ev Event
	if !decode(raw, &ev) {
		t.Fatal("decode failed")
	}
	if ev.Exec.Filename[2] != 0 || ev.Exec.Pcomm[2] != 0 {
		t.Fatal("bytes after the NUL must be zeroed")
	}
}

func TestTruncatedCwdKeyIgnoresStaleBytes(t *testing.T) {
	a := &Analyzer{}
	key := func(junk int8) binaryKey {
		ev := mkEvent("bash", "x", "./x", 0)
		for i := range ev.Cwd {
			ev.Cwd[i] = junk
		}
		ev.CwdLen = kernelNames(ev.Cwd[:], "/deep/dir") | pathTruncated
		return a.binaryKey(ev)
	}
	if key(1) != key(2) {
		t.Fatal("stale bytes past cwd_len changed the key")
	}
}

func TestDescendantsAreTrackedAfterTheFirstConnect(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 0), t0, c.emit)
	conn := &probe.ConnectEvent{Pid: 100, RootPid: 100, Dport: 443, Family: 2}
	a.ObserveConnect(conn, t0, c.emit)
	child := mkEvent("payload", "sh", "/usr/bin/sh", 0)
	child.Pid, child.RootPid = 101, 100
	a.ObserveExec(child, t0, c.emit)
	last := c.alerts[len(c.alerts)-1]
	if !last.Signals.Has(SignalDescendant) || last.RootPid != 100 {
		t.Fatalf("got %+v", last)
	}
}

func TestReusedPidIsNotCorrelated(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "payload", "/tmp/payload", 0)
	ev.StartNs = 1
	a.ObserveExec(ev, t0, c.emit)
	a.ObserveConnect(&probe.ConnectEvent{Pid: 100, StartNs: 2, Dport: 443, Family: 2}, t0, c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("a new process inherited the old exec: %+v", last)
	}
}

func TestReExecKeepsTheHigherScore(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 0), t0, c.emit)
	high := a.recent[procID{Pid: 100}]
	a.ObserveExec(mkEvent("bash", "other", "/usr/bin/other", 0), t0, c.emit)
	if got := a.recent[procID{Pid: 100}]; got.score != high.score || got.path != high.path {
		t.Fatalf("got %+v, want score and path of %+v", got, high)
	}
}

func TestCommCannotImpersonateAnotherExecutable(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	conn := &probe.ConnectEvent{Pid: 1, Dport: 443, Family: 2}
	fill(conn.Comm[:], "firefox")
	conn.ExeId.Ino = 1
	a.ObserveConnect(conn, t0, c.emit)
	conn.ExeId.Ino = 2
	a.ObserveConnect(conn, t0.Add(2*time.Minute), c.emit)
	if c.count(AlertNovelConnect) != 1 {
		t.Fatalf("got %+v", c.alerts)
	}
}

// A replaced executable (an upgrade) is a new lineage: the price of not
// trusting comm.
func TestReplacedParentExecutableIsANewLineage(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	ev := mkEvent("bash", "ls", "/usr/bin/ls", 0)
	ev.PexeId.Ino = 1
	a.ObserveExec(ev, t0, c.emit)
	ev.PexeId.Ino = 2
	a.ObserveExec(ev, t0.Add(2*time.Minute), c.emit)
	if al := onlyNovel(t, &c); al.Signals != SignalNewLineage {
		t.Fatalf("got %+v", al)
	}
}

// A root exits, its marked child lives on and the pid goes to a new root: each
// process stays with its own chain.
func TestDescendantsOfAReusedRootPid(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	last := func() Alert { return c.alerts[len(c.alerts)-1] }
	for start, path := range []string{1: "/tmp/old", 2: "/usr/bin/new"} {
		if path == "" {
			continue
		}
		ev := mkEvent("bash", "root", path, 0)
		ev.StartNs = uint64(start)
		a.ObserveExec(ev, t0, c.emit)
		if al := last(); al.StartNs != uint64(start) || al.Signals.Has(SignalDescendant) {
			t.Fatalf("got %+v", al)
		}
	}

	child := mkEvent("root", "sh", "/usr/bin/sh", 0)
	child.Pid, child.StartNs, child.RootPid, child.RootStartNs = 200, 5, 100, 1
	a.ObserveExec(child, t0, c.emit)
	if al := last(); al.RootPath != "/tmp/old" || al.RootStartNs != 1 {
		t.Errorf("exec of the old child: %+v", al)
	}
	conn := &probe.ConnectEvent{Pid: 200, StartNs: 5, RootPid: 100, RootStartNs: 1, Dport: 443, Family: 2}
	a.ObserveConnect(conn, t0, c.emit)
	if al := last(); al.RootPath != "/tmp/old" || !al.Signals.Has(SignalAfterNovelExec) {
		t.Errorf("connect of the old child: %+v", al)
	}
	// The old child did not use up the correlation of the new root.
	a.ObserveConnect(&probe.ConnectEvent{Pid: 100, StartNs: 2, Dport: 444, Family: 2}, t0, c.emit)
	if al := last(); al.RootPath != "/usr/bin/new" || !al.Signals.Has(SignalAfterNovelExec) {
		t.Errorf("connect of the new root: %+v", al)
	}
	// A root nobody remembers is no chain, whoever holds its pid now.
	conn = &probe.ConnectEvent{Pid: 201, StartNs: 6, RootPid: 100, RootStartNs: 9, Dport: 445, Family: 2}
	a.ObserveConnect(conn, t0, c.emit)
	if al := last(); al.RootPid != 0 || al.Signals.Has(SignalAfterNovelExec) {
		t.Errorf("connect of an unknown chain: %+v", al)
	}
}

// A symlink to an executable nested too deep to resolve must not hide /tmp.
func TestUnresolvableExecutableIsSuspicious(t *testing.T) {
	ev := mkEvent("bash", "link", "/home/user/link", 0)
	ev.ExeLen = kernelNames(ev.Exe[:], "/d/d/d/payload") | pathTruncated
	if al := observeOne(t, ev); al.Path != "/home/user/link" || !al.Signals.Has(SignalSuspiciousPath) {
		t.Fatalf("got %+v", al)
	}
}

// Two deep directories whose recorded names are the same are still two.
func TestTruncatedCwdKeyDependsOnTheDirectory(t *testing.T) {
	a := &Analyzer{}
	key := func(ino uint64) binaryKey {
		ev := mkEvent("bash", "x", "./x", 0)
		ev.CwdLen = kernelNames(ev.Cwd[:], "/deep/dir") | pathTruncated
		ev.CwdId.Ino = ino
		return a.binaryKey(ev)
	}
	if key(1) == key(2) || key(1) != key(1) {
		t.Fatal("the key must depend on the identity of the directory")
	}
}
