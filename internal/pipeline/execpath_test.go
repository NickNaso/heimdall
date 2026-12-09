// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pipeline

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NickNaso/heimdall/internal/probe"
)

// kernelNames encodes an absolute path as the kernel records it.
func kernelNames(dst []int8, p string) uint32 {
	names := strings.Split(strings.Trim(p, "/"), "/")
	slices.Reverse(names)
	n := 0
	for _, name := range names {
		if name == "" {
			continue
		}
		for _, c := range []byte(name + "\x00") {
			dst[n] = int8(c)
			n++
		}
	}
	return uint32(n)
}

func setExe(ev *probe.ExecEvent, p string) { ev.ExeLen = kernelNames(ev.Exe[:], p) }

func mkRelative(cwd, name, exe string) *probe.ExecEvent {
	ev := mkEvent("bash", "payload", name, 1000)
	ev.CwdLen = kernelNames(ev.Cwd[:], cwd)
	setExe(ev, exe)
	return ev
}

func observeOne(t *testing.T, ev *probe.ExecEvent) Alert {
	t.Helper()
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(ev, t0, c.emit)
	return onlyNovel(t, &c)
}

func TestAnalyzerResolvesExecPath(t *testing.T) {
	script := mkEvent("bash", "x.sh", "/tmp/x.sh", 1000)
	setExe(script, "/usr/bin/bash")
	memfd := mkEvent("bash", "3", "/proc/1/fd/3", 1000)
	memfd.ExeLen = kernelNames(memfd.Exe[:], "memfd:evil") | pathDetached

	for name, tc := range map[string]struct {
		ev         *probe.ExecEvent
		path       string
		suspicious bool
	}{
		"relative":          {mkRelative("/tmp", "./payload", "/tmp/payload"), "/tmp/payload", true},
		"relative from /":   {mkRelative("/", "tmp/payload", "/tmp/payload"), "/tmp/payload", true},
		"relative script":   {mkRelative("/tmp", "x.sh", "/usr/bin/bash"), "/tmp/x.sh", true},
		"double slash":      {mkEvent("bash", "p", "//tmp//payload", 1000), "/tmp/payload", true},
		"dot":               {mkEvent("bash", "p", "/./tmp/./payload", 1000), "/tmp/payload", true},
		"dot dot":           {mkEvent("bash", "p", "/var/../tmp/payload", 1000), "/var/../tmp/payload", true},
		"absolute script":   {script, "/tmp/x.sh", true},
		"symlink into /tmp": {mkRelative("/home/u", "link", "/tmp/payload"), "/tmp/payload", true},
		"memfd":             {memfd, "memfd:evil", true},
		"system binary":     {mkRelative("/usr/bin", "./ls", "/usr/bin/ls"), "/usr/bin/ls", false},
	} {
		al := observeOne(t, tc.ev)
		if al.Path != tc.path || al.Signals.Has(SignalSuspiciousPath) != tc.suspicious {
			t.Errorf("%s: got path=%q signals=%v, want path=%q suspicious=%v",
				name, al.Path, al.Signals, tc.path, tc.suspicious)
		}
	}
}

func TestAnalyzerSpellingsOfOnePathAreOneBinary(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	for _, ev := range []*probe.ExecEvent{
		mkRelative("/tmp", "./payload", "/tmp/payload"),
		mkRelative("/", "tmp/payload", "/tmp/payload"),
		mkEvent("bash", "payload", "//tmp/./payload", 1000),
	} {
		a.ObserveExec(ev, t0.Add(2*time.Minute), c.emit)
	}
	if len(c.alerts) != 0 {
		t.Fatalf("want one known binary, got %+v", c.alerts)
	}
}

// The same relative name in another directory is another binary, including
// when the directory cannot be resolved.
func TestAnalyzerRelativeNameDependsOnDirectory(t *testing.T) {
	deep := func(dir string) *probe.ExecEvent {
		ev := mkRelative(dir, "./x", "/usr/bin/x")
		ev.CwdLen |= pathTruncated
		return ev
	}
	for name, evs := range map[string][2]*probe.ExecEvent{
		"resolved":   {mkRelative("/opt/a", "./x", "/opt/a/x"), mkRelative("/opt/b", "./x", "/opt/b/x")},
		"unresolved": {deep("/opt/a"), deep("/opt/b")},
	} {
		t0 := time.Unix(0, 0)
		a := newTestAnalyzer(t, time.Minute, t0)
		var c collector
		a.ObserveExec(evs[0], t0, c.emit)
		a.ObserveExec(evs[1], t0.Add(2*time.Minute), c.emit)
		if al := onlyNovel(t, &c); !al.Signals.Has(SignalNewBinary) {
			t.Errorf("%s: want a new binary, got %v", name, al.Signals)
		}
	}
}

// Nesting directories beyond what the kernel walks must not hide /tmp.
func TestAnalyzerUnresolvableDirectoryIsSuspicious(t *testing.T) {
	ev := mkEvent("bash", "payload", "./payload", 1000)
	ev.CwdLen = pathTruncated
	al := observeOne(t, ev)
	if al.Path != "payload" || !al.Signals.Has(SignalSuspiciousPath) {
		t.Fatalf("got %+v", al)
	}
}

func TestAnalyzerRelativeKnownExecZeroAlloc(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Hour, t0)
	var c collector
	ev := mkRelative("/usr/bin", "./ls", "/usr/bin/ls")
	a.ObserveExec(ev, t0, c.emit)
	if allocs := testing.AllocsPerRun(1000, func() { a.ObserveExec(ev, t0, c.emit) }); allocs != 0 {
		t.Fatalf("Observe on a known relative exec allocates %v times", allocs)
	}
}
