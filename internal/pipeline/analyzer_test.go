//go:build linux

package pipeline

import (
	"errors"
	"testing"
	"time"
	"unsafe"

	"github.com/NickNaso/heimdall/internal/probe"
)

func fill(dst []int8, s string) {
	for i := range dst {
		dst[i] = 0
	}
	for i := 0; i < len(s) && i < len(dst)-1; i++ {
		dst[i] = int8(s[i])
	}
}

func mkEvent(parent, comm, path string, uid uint32) *probe.ExecEvent {
	var ev probe.ExecEvent
	fill(ev.Pcomm[:], parent)
	fill(ev.Comm[:], comm)
	fill(ev.Filename[:], path)
	ev.Uid, ev.Pid, ev.Ppid = uid, 100, 1
	return &ev
}

type collector struct{ alerts []Alert }

func (c *collector) emit(a Alert) { c.alerts = append(c.alerts, a) }

func (c *collector) count(k AlertKind) int {
	n := 0
	for _, a := range c.alerts {
		if a.Kind == k {
			n++
		}
	}
	return n
}

func newTestAnalyzer(t *testing.T, learn time.Duration, t0 time.Time) *Analyzer {
	t.Helper()
	cfg := DefaultAnalyzerConfig()
	cfg.Learn = learn
	a, err := NewAnalyzer(cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAnalyzerLearningSuppressesNovelty(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "ls", "/usr/bin/ls", 1000), t0.Add(time.Second), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("want no alert during learning, got %+v", c.alerts)
	}
	// After learning, the same binary and lineage are already known.
	a.ObserveExec(mkEvent("bash", "ls", "/usr/bin/ls", 1000), t0.Add(2*time.Minute), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("a learned binary must not raise an alert, got %+v", c.alerts)
	}
}

// onlyNovel checks that exactly one novel_exec alert arrived and returns it.
func onlyNovel(t *testing.T, c *collector) Alert {
	t.Helper()
	if len(c.alerts) != 1 || c.alerts[0].Kind != AlertNovelExec {
		t.Fatalf("want a single novel_exec alert, got %+v", c.alerts)
	}
	return c.alerts[0]
}

func TestAnalyzerCorrelatesPayloadSignalsIntoOneAlert(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	al := onlyNovel(t, &c)
	want := SignalNewBinary | SignalSuspiciousPath | SignalNewLineage
	if al.Signals != want || al.Score != 4 {
		t.Fatalf("payload in /tmp: want signals %v and score 4, got %v score=%v", want, al.Signals, al.Score)
	}
}

func TestAnalyzerNewBinaryInSystemPathHasLowScore(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "vim", "/usr/bin/vim", 1000), t0, c.emit) // learned: bash→vim
	a.ObserveExec(mkEvent("bash", "vim", "/usr/local/bin/vim", 1000), t0.Add(2*time.Minute), c.emit)
	al := onlyNovel(t, &c)
	if al.Signals != SignalNewBinary || al.Score != 1 {
		t.Fatalf("new binary only: want score 1 and the binary signal, got %v score=%v", al.Signals, al.Score)
	}
}

func TestAnalyzerFlagsNewLineageAlone(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "sh", "/usr/bin/sh", 33), t0, c.emit)
	a.ObserveExec(mkEvent("nginx", "sh", "/usr/bin/sh", 33), t0.Add(2*time.Minute), c.emit)
	al := onlyNovel(t, &c)
	if al.Signals != SignalNewLineage || al.Score != 1 {
		t.Fatalf("want only the nginx→sh lineage, got %v score=%v", al.Signals, al.Score)
	}
}

func TestAnalyzerKnownBinaryInTmpIsQuiet(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	ev := mkEvent("make", "cc1", "/tmp/build/cc1", 1000)
	a.ObserveExec(ev, t0, c.emit)
	a.ObserveExec(ev, t0.Add(2*time.Minute), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("a binary in /tmp already learned must stay quiet, got %+v", c.alerts)
	}
}

func TestSignalScoreAndString(t *testing.T) {
	for _, tc := range []struct {
		sig   Signal
		score float64
		text  string
	}{
		{0, 0, ""},
		{SignalNewBinary, 1, "new binary"},
		{SignalNewLineage, 1, "new lineage"},
		{SignalNewBinary | SignalSuspiciousPath, 3, "new binary, volatile path"},
		{SignalNewBinary | SignalSuspiciousPath | SignalNewLineage, 4, "new binary, volatile path, new lineage"},
	} {
		if got := tc.sig.Score(); got != tc.score {
			t.Errorf("%08b: score %v, want %v", tc.sig, got, tc.score)
		}
		if got := tc.sig.String(); got != tc.text {
			t.Errorf("%08b: text %q, want %q", tc.sig, got, tc.text)
		}
	}
}

func TestAnalyzerRateSpikeAfterWarmup(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "curl", "/usr/bin/curl", 1000)
	for w := range 10 {
		for range 2 + w%2 {
			a.ObserveExec(ev, t0, c.emit)
		}
		a.CloseWindow(t0, c.emit)
	}
	if n := c.count(AlertRateSpike); n != 0 {
		t.Fatalf("want no spike with steady traffic, got %d", n)
	}
	for range 60 {
		a.ObserveExec(ev, t0, c.emit)
	}
	st := a.CloseWindow(t0, c.emit)
	if c.count(AlertRateSpike) != 1 {
		t.Fatalf("want one rate_spike, got %+v", c.alerts)
	}
	if st.Events != 60 || st.Keys != 1 {
		t.Fatalf("window stats: %+v", st)
	}
	if st2 := a.CloseWindow(t0, c.emit); st2.Events != 0 || st2.Keys != 0 {
		t.Fatalf("the next window must start empty, got %+v", st2)
	}
}

func TestAnalyzerRejectsNegativeLearn(t *testing.T) {
	cfg := DefaultAnalyzerConfig()
	cfg.Learn = -time.Second
	if _, err := NewAnalyzer(cfg, time.Now()); err == nil {
		t.Fatal("want an error with a negative learn")
	}
}

func TestAnalyzerObserveKnownEventZeroAlloc(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "ls", "/usr/bin/ls", 1000)
	a.ObserveExec(ev, t0, c.emit) // first pass: stores keys and novelties
	if allocs := testing.AllocsPerRun(1000, func() { a.ObserveExec(ev, t0, c.emit) }); allocs != 0 {
		t.Fatalf("Observe on a known event allocates %v times", allocs)
	}
}

func TestSuspiciousPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/tmp/x": true, "/dev/shm/a": true, "/var/tmp/b": true, "memfd:evil": true,
		"/usr/bin/ls": false, "/tmpfoo": false, "": false,
	} {
		if got := suspiciousPath(p); got != want {
			t.Errorf("suspiciousPath(%q)=%v, want %v", p, got, want)
		}
	}
}

func TestCStringStopsAtNul(t *testing.T) {
	var b [8]int8
	fill(b[:], "abc")
	if got := CString(b[:]); got != "abc" {
		t.Fatalf("got %q", got)
	}
	full := []int8{'a', 'b'}
	if got := CString(full); got != "ab" {
		t.Fatalf("no NUL: got %q", got)
	}
	var zeros [16]int8
	if got := CString(zeros[:]); got != "" {
		t.Fatalf("all-NUL buffer: got %q", got)
	}
	if got := CString(nil); got != "" {
		t.Fatalf("empty buffer: got %q", got)
	}
}

// With a constant baseline the std equals MinStd=1, so the z=4 threshold
// falls exactly at mean+4: mean+3 must stay quiet, mean+4 must fire.
func TestAnalyzerRateSpikeThresholdBoundary(t *testing.T) {
	for _, tc := range []struct {
		burst int
		want  int
	}{{5 + 3, 0}, {5 + 4, 1}} {
		t0 := time.Unix(0, 0)
		a := newTestAnalyzer(t, 0, t0)
		var c collector
		ev := mkEvent("bash", "curl", "/usr/bin/curl", 1000)
		for range 10 {
			for range 5 {
				a.ObserveExec(ev, t0, c.emit)
			}
			a.CloseWindow(t0, c.emit)
		}
		for range tc.burst {
			a.ObserveExec(ev, t0, c.emit)
		}
		a.CloseWindow(t0, c.emit)
		if got := c.count(AlertRateSpike); got != tc.want {
			t.Errorf("burst=%d: rate_spike=%d, want %d", tc.burst, got, tc.want)
		}
	}
}

func mkConnect(comm string, pid uint32, ip [4]byte, port uint16) *probe.ConnectEvent {
	var ev probe.ConnectEvent
	fill(ev.Comm[:], comm)
	ev.Kind, ev.Pid, ev.Uid, ev.Family, ev.Dport = probe.EventConnect, pid, 1000, 2, port
	copy(ev.Daddr[:], ip[:])
	return &ev
}

func TestAnalyzerCorrelatesConnectWithRecentNovelExec(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit) // pid 100, score 4
	a.ObserveConnect(mkConnect("payload", 100, [4]byte{10, 0, 0, 9}, 4444), t0.Add(time.Second), c.emit)
	if len(c.alerts) != 2 || c.alerts[1].Kind != AlertNovelConnect {
		t.Fatalf("want novel_exec + novel_connect, got %+v", c.alerts)
	}
	al := c.alerts[1]
	if want := SignalNewDestPort | SignalAfterNovelExec; al.Signals != want || al.Score != 1+2+4 {
		t.Fatalf("correlated connect: want %v and score 7, got %v score=%v", want, al.Signals, al.Score)
	}
	// The correlation is consumed: a second connection from the same pid is not correlated.
	a.ObserveConnect(mkConnect("payload", 100, [4]byte{10, 0, 0, 9}, 4445), t0.Add(2*time.Second), c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals != SignalNewDestPort || last.Score != 1 {
		t.Fatalf("second connect: want only the new port, got %v score=%v", last.Signals, last.Score)
	}
}

func TestAnalyzerConnectAfterCorrelationWindowIsNotCorrelated(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	late := t0.Add(DefaultAnalyzerConfig().Correlate + time.Second)
	a.ObserveConnect(mkConnect("payload", 100, [4]byte{10, 0, 0, 9}, 4444), late, c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("must not correlate past the correlation window, got %v", last.Signals)
	}
}

func TestAnalyzerConnectFromOtherPidIsNotCorrelated(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit) // pid 100
	a.ObserveConnect(mkConnect("curl", 200, [4]byte{1, 1, 1, 1}, 443), t0, c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("a different pid must not correlate, got %v", last.Signals)
	}
}

func TestAnalyzerKnownDestinationIsQuiet(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	ev := mkConnect("curl", 200, [4]byte{1, 1, 1, 1}, 443)
	a.ObserveConnect(ev, t0, c.emit)
	a.ObserveConnect(ev, t0.Add(2*time.Minute), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("a learned port must stay quiet, got %+v", c.alerts)
	}
}

func TestAnalyzerCloseWindowExpiresRecentExecs(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	if st := a.CloseWindow(t0.Add(time.Second), c.emit); st.Recent != 1 {
		t.Fatalf("a recent exec must stay open, recent=%d", st.Recent)
	}
	if st := a.CloseWindow(t0.Add(DefaultAnalyzerConfig().Correlate+time.Second), c.emit); st.Recent != 0 {
		t.Fatalf("an expired exec must be removed, recent=%d", st.Recent)
	}
}

func TestAnalyzerRecentExecsAreBounded(t *testing.T) {
	t0 := time.Unix(0, 0)
	cfg := DefaultAnalyzerConfig()
	cfg.Learn, cfg.MaxRecent = 0, 1
	a, err := NewAnalyzer(cfg, t0)
	if err != nil {
		t.Fatal(err)
	}
	var c collector
	first := mkEvent("bash", "a", "/tmp/a", 1000)
	second := mkEvent("bash", "b", "/tmp/b", 1000)
	second.Pid = 101
	a.ObserveExec(first, t0, c.emit)
	a.ObserveExec(second, t0, c.emit)
	if st := a.CloseWindow(t0, c.emit); st.Recent != 1 || st.Overflowed == 0 {
		t.Fatalf("want 1 open exec and overflow > 0, got %+v", st)
	}
}

func TestAnalyzerRejectsBadCorrelationConfig(t *testing.T) {
	for name, mutate := range map[string]func(*AnalyzerConfig){
		"negative correlate": func(c *AnalyzerConfig) { c.Correlate = -time.Second },
		"zero maxRecent":     func(c *AnalyzerConfig) { c.MaxRecent = 0 },
	} {
		cfg := DefaultAnalyzerConfig()
		mutate(&cfg)
		if _, err := NewAnalyzer(cfg, time.Now()); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestAnalyzerObserveDispatchesByKind(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.Observe(&Event{Kind: probe.EventConnect, Connect: *mkConnect("nc", 300, [4]byte{127, 0, 0, 1}, 9)}, t0, c.emit)
	a.Observe(&Event{Kind: 99}, t0, c.emit) // unknown kind: ignored
	if len(c.alerts) != 1 || c.alerts[0].Kind != AlertNovelConnect {
		t.Fatalf("want a single novel_connect, got %+v", c.alerts)
	}
}

// Pids used in the chain tests: mkEvent always assigns rootPid to the process.
const (
	rootPid  uint32 = 100
	childPid uint32 = 200
	otherPid uint32 = 300
)

func TestAnalyzerWithoutTainterStillCorrelatesByPid(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0) // no SetTainter
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	a.ObserveConnect(mkConnect("payload", rootPid, [4]byte{10, 0, 0, 9}, 4444), t0, c.emit)
	if al := c.alerts[len(c.alerts)-1]; !al.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("without a tainter, correlation by pid must still work, got %+v", al)
	}
}

func TestAnalyzerRootPidZeroIsNotADescendant(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "", "/usr/bin/x", 1000) // empty comm: a valid key like any other
	ev.Pid, ev.RootPid = otherPid, 0
	a.ObserveExec(ev, t0, c.emit)
	if len(c.alerts) != 1 || c.alerts[0].Signals.Has(SignalDescendant) {
		t.Fatalf("root_pid 0 does not denote a chain, got %+v", c.alerts)
	}
}

type fakeTainter struct {
	pids []uint32
	err  error
}

func (f *fakeTainter) Taint(pid uint32) error {
	f.pids = append(f.pids, pid)
	return f.err
}

func TestAnalyzerTaintsNewRootOnNovelExec(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	ft := &fakeTainter{}
	a.SetTainter(ft)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	if len(ft.pids) != 1 || ft.pids[0] != rootPid {
		t.Fatalf("want pid %d tainted, got %v", rootPid, ft.pids)
	}
}

func TestAnalyzerCountsTaintErrors(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	a.SetTainter(&fakeTainter{err: errors.New("map full")})
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	if st := a.CloseWindow(t0, c.emit); st.TaintErrors != 1 {
		t.Fatalf("want 1 taint error, got %d", st.TaintErrors)
	}
	if len(c.alerts) != 1 {
		t.Fatalf("the alert must be emitted even when tainting fails, got %+v", c.alerts)
	}
}

func TestAnalyzerFlagsDescendantExecWithoutNewRoot(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	ft := &fakeTainter{}
	a.SetTainter(ft)
	var c collector
	// Learned: payload→sh and /usr/bin/sh, so the child has no novelty of its own.
	learned := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	a.ObserveExec(learned, t0, c.emit)

	t1 := t0.Add(2 * time.Minute)
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t1, c.emit) // root pid 100
	child := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	child.Pid, child.Ppid, child.RootPid = childPid, rootPid, rootPid
	a.ObserveExec(child, t1.Add(time.Second), c.emit)

	if len(c.alerts) != 2 {
		t.Fatalf("want 2 alerts (root + descendant), got %+v", c.alerts)
	}
	if al := c.alerts[1]; al.Signals != SignalDescendant || al.Score != 2 {
		t.Fatalf("descendant: want only the descendant signal (score 2), got %v score=%v", al.Signals, al.Score)
	}
	if len(ft.pids) != 1 || ft.pids[0] != rootPid {
		t.Fatalf("the descendant must not become a new root, tainted %v", ft.pids)
	}
}

func TestAnalyzerIgnoresDescendantOfExpiredRoot(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("payload", "sh", "/usr/bin/sh", 1000), t0, c.emit) // learned
	t1 := t0.Add(2 * time.Minute)
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t1, c.emit)
	child := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	child.Pid, child.RootPid = childPid, rootPid
	a.ObserveExec(child, t1.Add(DefaultAnalyzerConfig().Correlate+time.Second), c.emit)
	if len(c.alerts) != 1 {
		t.Fatalf("expired root: want only the root's alert, got %+v", c.alerts)
	}
}

func TestAnalyzerCorrelatesConnectFromDescendant(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit) // root 100, score 4
	conn := mkConnect("curl", otherPid, [4]byte{10, 0, 0, 9}, 4444)
	conn.RootPid = rootPid
	a.ObserveConnect(conn, t0.Add(time.Second), c.emit)
	al := c.alerts[len(c.alerts)-1]
	if al.Kind != AlertNovelConnect || !al.Signals.Has(SignalAfterNovelExec) || al.Score != 1+2+4 {
		t.Fatalf("descendant's connect: want correlation with the root (score 7), got %+v", al)
	}
}

func TestDestString(t *testing.T) {
	v4 := mkConnect("x", 1, [4]byte{192, 168, 1, 10}, 443)
	if got := DestString(v4); got != "192.168.1.10:443" {
		t.Fatalf("IPv4: got %q", got)
	}
	v6 := mkConnect("x", 1, [4]byte{}, 8080)
	v6.Family = 10
	v6.Daddr = [16]uint8{15: 1} // ::1
	if got := DestString(v6); got != "[::1]:8080" {
		t.Fatalf("IPv6: got %q", got)
	}
}

func TestDecodeByKind(t *testing.T) {
	var ev Event
	for name, raw := range map[string][]byte{
		"empty":             nil,
		"too short":         {1, 0},
		"truncated exec":    append([]byte{1, 0, 0, 0}, make([]byte, 10)...),
		"truncated connect": append([]byte{2, 0, 0, 0}, make([]byte, 10)...),
		"unknown kind":      append([]byte{9, 0, 0, 0}, make([]byte, 400)...),
	} {
		if decode(raw, &ev) {
			t.Errorf("%s: decode should have failed", name)
		}
	}
	conn := mkConnect("curl", 42, [4]byte{1, 2, 3, 4}, 80)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(conn)), connectEventSize)
	if !decode(raw, &ev) || ev.Kind != probe.EventConnect || ev.Connect.Pid != 42 || ev.Connect.Dport != 80 {
		t.Fatalf("valid connect not decoded: %+v", ev.Connect)
	}
	exec := mkEvent("bash", "ls", "/usr/bin/ls", 1000)
	exec.Kind = probe.EventExec
	raw = unsafe.Slice((*byte)(unsafe.Pointer(exec)), execEventSize)
	if !decode(raw, &ev) || ev.Kind != probe.EventExec || CString(ev.Exec.Comm[:]) != "ls" {
		t.Fatalf("valid exec not decoded: %+v", ev.Exec)
	}
}
