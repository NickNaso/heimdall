//go:build linux

package pipeline

import (
	"testing"
	"time"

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
	a.Observe(mkEvent("bash", "ls", "/usr/bin/ls", 1000), t0.Add(time.Second), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("nessun alert atteso durante l'apprendimento, got %+v", c.alerts)
	}
	// Dopo l'apprendimento lo stesso binario e la stessa discendenza sono già noti.
	a.Observe(mkEvent("bash", "ls", "/usr/bin/ls", 1000), t0.Add(2*time.Minute), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("binario appreso non deve generare alert, got %+v", c.alerts)
	}
}

// onlyNovel verifica che sia arrivato esattamente un alert novel_exec e lo restituisce.
func onlyNovel(t *testing.T, c *collector) Alert {
	t.Helper()
	if len(c.alerts) != 1 || c.alerts[0].Kind != AlertNovelExec {
		t.Fatalf("atteso un solo alert novel_exec, got %+v", c.alerts)
	}
	return c.alerts[0]
}

func TestAnalyzerCorrelatesPayloadSignalsIntoOneAlert(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.Observe(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	al := onlyNovel(t, &c)
	want := SignalNewBinary | SignalSuspiciousPath | SignalNewLineage
	if al.Signals != want || al.Score != 4 {
		t.Fatalf("payload in /tmp: attesi segnali %v e score 4, got %v score=%v", want, al.Signals, al.Score)
	}
}

func TestAnalyzerNewBinaryInSystemPathHasLowScore(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.Observe(mkEvent("bash", "vim", "/usr/bin/vim", 1000), t0, c.emit) // appresa: bash→vim
	a.Observe(mkEvent("bash", "vim", "/usr/local/bin/vim", 1000), t0.Add(2*time.Minute), c.emit)
	al := onlyNovel(t, &c)
	if al.Signals != SignalNewBinary || al.Score != 1 {
		t.Fatalf("solo binario nuovo: attesi score 1 e segnale binario, got %v score=%v", al.Signals, al.Score)
	}
}

func TestAnalyzerFlagsNewLineageAlone(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.Observe(mkEvent("bash", "sh", "/usr/bin/sh", 33), t0, c.emit)
	a.Observe(mkEvent("nginx", "sh", "/usr/bin/sh", 33), t0.Add(2*time.Minute), c.emit)
	al := onlyNovel(t, &c)
	if al.Signals != SignalNewLineage || al.Score != 1 {
		t.Fatalf("attesa solo discendenza nginx→sh, got %v score=%v", al.Signals, al.Score)
	}
}

func TestAnalyzerKnownBinaryInTmpIsQuiet(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	ev := mkEvent("make", "cc1", "/tmp/build/cc1", 1000)
	a.Observe(ev, t0, c.emit)
	a.Observe(ev, t0.Add(2*time.Minute), c.emit)
	if len(c.alerts) != 0 {
		t.Fatalf("binario in /tmp già appreso non deve segnalare, got %+v", c.alerts)
	}
}

func TestSignalScoreAndString(t *testing.T) {
	for _, tc := range []struct {
		sig   Signal
		score float64
		text  string
	}{
		{0, 0, ""},
		{SignalNewBinary, 1, "binario nuovo"},
		{SignalNewLineage, 1, "discendenza nuova"},
		{SignalNewBinary | SignalSuspiciousPath, 3, "binario nuovo, percorso volatile"},
		{SignalNewBinary | SignalSuspiciousPath | SignalNewLineage, 4, "binario nuovo, percorso volatile, discendenza nuova"},
	} {
		if got := tc.sig.Score(); got != tc.score {
			t.Errorf("%08b: score %v, atteso %v", tc.sig, got, tc.score)
		}
		if got := tc.sig.String(); got != tc.text {
			t.Errorf("%08b: testo %q, atteso %q", tc.sig, got, tc.text)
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
			a.Observe(ev, t0, c.emit)
		}
		a.CloseWindow(c.emit)
	}
	if n := c.count(AlertRateSpike); n != 0 {
		t.Fatalf("nessun picco atteso con traffico regolare, got %d", n)
	}
	for range 60 {
		a.Observe(ev, t0, c.emit)
	}
	st := a.CloseWindow(c.emit)
	if c.count(AlertRateSpike) != 1 {
		t.Fatalf("atteso un rate_spike, got %+v", c.alerts)
	}
	if st.Events != 60 || st.Keys != 1 {
		t.Fatalf("stats finestra: %+v", st)
	}
	if st2 := a.CloseWindow(c.emit); st2.Events != 0 || st2.Keys != 0 {
		t.Fatalf("la finestra successiva deve partire vuota, got %+v", st2)
	}
}

func TestAnalyzerRejectsNegativeLearn(t *testing.T) {
	cfg := DefaultAnalyzerConfig()
	cfg.Learn = -time.Second
	if _, err := NewAnalyzer(cfg, time.Now()); err == nil {
		t.Fatal("atteso errore con learn negativo")
	}
}

func TestAnalyzerObserveKnownEventZeroAlloc(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "ls", "/usr/bin/ls", 1000)
	a.Observe(ev, t0, c.emit) // primo passaggio: memorizza chiavi e novità
	if allocs := testing.AllocsPerRun(1000, func() { a.Observe(ev, t0, c.emit) }); allocs != 0 {
		t.Fatalf("Observe su evento noto alloca %v volte", allocs)
	}
}

func TestSuspiciousPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/tmp/x": true, "/dev/shm/a": true, "/var/tmp/b": true, "memfd:evil": true,
		"/usr/bin/ls": false, "/tmpfoo": false, "": false,
	} {
		if got := suspiciousPath(p); got != want {
			t.Errorf("suspiciousPath(%q)=%v, atteso %v", p, got, want)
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
		t.Fatalf("senza NUL: got %q", got)
	}
	var zeros [16]int8
	if got := CString(zeros[:]); got != "" {
		t.Fatalf("buffer tutto NUL: got %q", got)
	}
	if got := CString(nil); got != "" {
		t.Fatalf("buffer vuoto: got %q", got)
	}
}

// Con baseline costante la std vale MinStd=1, quindi la soglia z=4 cade
// esattamente a media+4: media+3 non deve segnalare, media+4 sì.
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
				a.Observe(ev, t0, c.emit)
			}
			a.CloseWindow(c.emit)
		}
		for range tc.burst {
			a.Observe(ev, t0, c.emit)
		}
		a.CloseWindow(c.emit)
		if got := c.count(AlertRateSpike); got != tc.want {
			t.Errorf("burst=%d: rate_spike=%d, atteso %d", tc.burst, got, tc.want)
		}
	}
}
