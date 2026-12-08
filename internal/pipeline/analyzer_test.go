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
		t.Fatalf("nessun alert atteso durante l'apprendimento, got %+v", c.alerts)
	}
	// Dopo l'apprendimento lo stesso binario e la stessa discendenza sono già noti.
	a.ObserveExec(mkEvent("bash", "ls", "/usr/bin/ls", 1000), t0.Add(2*time.Minute), c.emit)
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
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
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
	a.ObserveExec(mkEvent("bash", "vim", "/usr/bin/vim", 1000), t0, c.emit) // appresa: bash→vim
	a.ObserveExec(mkEvent("bash", "vim", "/usr/local/bin/vim", 1000), t0.Add(2*time.Minute), c.emit)
	al := onlyNovel(t, &c)
	if al.Signals != SignalNewBinary || al.Score != 1 {
		t.Fatalf("solo binario nuovo: attesi score 1 e segnale binario, got %v score=%v", al.Signals, al.Score)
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
		t.Fatalf("attesa solo discendenza nginx→sh, got %v score=%v", al.Signals, al.Score)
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
			a.ObserveExec(ev, t0, c.emit)
		}
		a.CloseWindow(t0, c.emit)
	}
	if n := c.count(AlertRateSpike); n != 0 {
		t.Fatalf("nessun picco atteso con traffico regolare, got %d", n)
	}
	for range 60 {
		a.ObserveExec(ev, t0, c.emit)
	}
	st := a.CloseWindow(t0, c.emit)
	if c.count(AlertRateSpike) != 1 {
		t.Fatalf("atteso un rate_spike, got %+v", c.alerts)
	}
	if st.Events != 60 || st.Keys != 1 {
		t.Fatalf("stats finestra: %+v", st)
	}
	if st2 := a.CloseWindow(t0, c.emit); st2.Events != 0 || st2.Keys != 0 {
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
	a.ObserveExec(ev, t0, c.emit) // primo passaggio: memorizza chiavi e novità
	if allocs := testing.AllocsPerRun(1000, func() { a.ObserveExec(ev, t0, c.emit) }); allocs != 0 {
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
				a.ObserveExec(ev, t0, c.emit)
			}
			a.CloseWindow(t0, c.emit)
		}
		for range tc.burst {
			a.ObserveExec(ev, t0, c.emit)
		}
		a.CloseWindow(t0, c.emit)
		if got := c.count(AlertRateSpike); got != tc.want {
			t.Errorf("burst=%d: rate_spike=%d, atteso %d", tc.burst, got, tc.want)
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
		t.Fatalf("attesi novel_exec + novel_connect, got %+v", c.alerts)
	}
	al := c.alerts[1]
	if want := SignalNewDestPort | SignalAfterNovelExec; al.Signals != want || al.Score != 1+2+4 {
		t.Fatalf("connect correlata: attesi %v e score 7, got %v score=%v", want, al.Signals, al.Score)
	}
	// La correlazione si consuma: una seconda connessione dello stesso pid no.
	a.ObserveConnect(mkConnect("payload", 100, [4]byte{10, 0, 0, 9}, 4445), t0.Add(2*time.Second), c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals != SignalNewDestPort || last.Score != 1 {
		t.Fatalf("seconda connect: atteso solo porta nuova, got %v score=%v", last.Signals, last.Score)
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
		t.Fatalf("oltre la finestra di correlazione non deve correlare, got %v", last.Signals)
	}
}

func TestAnalyzerConnectFromOtherPidIsNotCorrelated(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit) // pid 100
	a.ObserveConnect(mkConnect("curl", 200, [4]byte{1, 1, 1, 1}, 443), t0, c.emit)
	if last := c.alerts[len(c.alerts)-1]; last.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("pid diverso non deve correlare, got %v", last.Signals)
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
		t.Fatalf("porta appresa non deve segnalare, got %+v", c.alerts)
	}
}

func TestAnalyzerCloseWindowExpiresRecentExecs(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	if st := a.CloseWindow(t0.Add(time.Second), c.emit); st.Recent != 1 {
		t.Fatalf("exec recente deve restare aperta, recent=%d", st.Recent)
	}
	if st := a.CloseWindow(t0.Add(DefaultAnalyzerConfig().Correlate+time.Second), c.emit); st.Recent != 0 {
		t.Fatalf("exec scaduta deve essere rimossa, recent=%d", st.Recent)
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
		t.Fatalf("attesi 1 exec aperta e overflow > 0, got %+v", st)
	}
}

func TestAnalyzerRejectsBadCorrelationConfig(t *testing.T) {
	for name, mutate := range map[string]func(*AnalyzerConfig){
		"correlate negativo": func(c *AnalyzerConfig) { c.Correlate = -time.Second },
		"maxRecent zero":     func(c *AnalyzerConfig) { c.MaxRecent = 0 },
	} {
		cfg := DefaultAnalyzerConfig()
		mutate(&cfg)
		if _, err := NewAnalyzer(cfg, time.Now()); err == nil {
			t.Errorf("%s: atteso errore", name)
		}
	}
}

func TestAnalyzerObserveDispatchesByKind(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.Observe(&Event{Kind: probe.EventConnect, Connect: *mkConnect("nc", 300, [4]byte{127, 0, 0, 1}, 9)}, t0, c.emit)
	a.Observe(&Event{Kind: 99}, t0, c.emit) // tipo sconosciuto: ignorato
	if len(c.alerts) != 1 || c.alerts[0].Kind != AlertNovelConnect {
		t.Fatalf("atteso un solo novel_connect, got %+v", c.alerts)
	}
}

// Pid usati nei test di catena: mkEvent assegna sempre rootPid al processo.
const (
	rootPid  uint32 = 100
	childPid uint32 = 200
	otherPid uint32 = 300
)

func TestAnalyzerWithoutTainterStillCorrelatesByPid(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0) // nessun SetTainter
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	a.ObserveConnect(mkConnect("payload", rootPid, [4]byte{10, 0, 0, 9}, 4444), t0, c.emit)
	if al := c.alerts[len(c.alerts)-1]; !al.Signals.Has(SignalAfterNovelExec) {
		t.Fatalf("senza tainter la correlazione per pid deve funzionare, got %+v", al)
	}
}

func TestAnalyzerRootPidZeroIsNotADescendant(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	ev := mkEvent("bash", "", "/usr/bin/x", 1000) // comm vuoto: chiave valida come le altre
	ev.Pid, ev.RootPid = otherPid, 0
	a.ObserveExec(ev, t0, c.emit)
	if len(c.alerts) != 1 || c.alerts[0].Signals.Has(SignalDescendant) {
		t.Fatalf("root_pid 0 non indica una catena, got %+v", c.alerts)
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
	if len(ft.pids) != 1 || ft.pids[0] != 100 {
		t.Fatalf("attesa marcatura del pid 100, got %v", ft.pids)
	}
}

func TestAnalyzerCountsTaintErrors(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	a.SetTainter(&fakeTainter{err: errors.New("map piena")})
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit)
	if st := a.CloseWindow(t0, c.emit); st.TaintErrors != 1 {
		t.Fatalf("atteso 1 errore di marcatura, got %d", st.TaintErrors)
	}
	if len(c.alerts) != 1 {
		t.Fatalf("l'alert deve uscire anche se la marcatura fallisce, got %+v", c.alerts)
	}
}

func TestAnalyzerFlagsDescendantExecWithoutNewRoot(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	ft := &fakeTainter{}
	a.SetTainter(ft)
	var c collector
	// Appresi: payload→sh e /usr/bin/sh, così il figlio non ha novità proprie.
	learned := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	a.ObserveExec(learned, t0, c.emit)

	t1 := t0.Add(2 * time.Minute)
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t1, c.emit) // radice pid 100
	child := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	child.Pid, child.Ppid, child.RootPid = 200, 100, 100
	a.ObserveExec(child, t1.Add(time.Second), c.emit)

	if len(c.alerts) != 2 {
		t.Fatalf("attesi 2 alert (radice + discendente), got %+v", c.alerts)
	}
	if al := c.alerts[1]; al.Signals != SignalDescendant || al.Score != 2 {
		t.Fatalf("discendente: atteso solo il segnale discendente (score 2), got %v score=%v", al.Signals, al.Score)
	}
	if len(ft.pids) != 1 || ft.pids[0] != 100 {
		t.Fatalf("il discendente non deve diventare una nuova radice, marcati %v", ft.pids)
	}
}

func TestAnalyzerIgnoresDescendantOfExpiredRoot(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, time.Minute, t0)
	var c collector
	a.ObserveExec(mkEvent("payload", "sh", "/usr/bin/sh", 1000), t0, c.emit) // appreso
	t1 := t0.Add(2 * time.Minute)
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t1, c.emit)
	child := mkEvent("payload", "sh", "/usr/bin/sh", 1000)
	child.Pid, child.RootPid = 200, 100
	a.ObserveExec(child, t1.Add(DefaultAnalyzerConfig().Correlate+time.Second), c.emit)
	if len(c.alerts) != 1 {
		t.Fatalf("radice scaduta: atteso solo l'alert della radice, got %+v", c.alerts)
	}
}

func TestAnalyzerCorrelatesConnectFromDescendant(t *testing.T) {
	t0 := time.Unix(0, 0)
	a := newTestAnalyzer(t, 0, t0)
	var c collector
	a.ObserveExec(mkEvent("bash", "payload", "/tmp/payload", 1000), t0, c.emit) // radice 100, score 4
	conn := mkConnect("curl", 300, [4]byte{10, 0, 0, 9}, 4444)
	conn.RootPid = 100
	a.ObserveConnect(conn, t0.Add(time.Second), c.emit)
	al := c.alerts[len(c.alerts)-1]
	if al.Kind != AlertNovelConnect || !al.Signals.Has(SignalAfterNovelExec) || al.Score != 1+2+4 {
		t.Fatalf("connect del discendente: attesa correlazione con la radice (score 7), got %+v", al)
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
		"vuoto":            nil,
		"troppo corto":     {1, 0},
		"exec troncato":    append([]byte{1, 0, 0, 0}, make([]byte, 10)...),
		"connect troncato": append([]byte{2, 0, 0, 0}, make([]byte, 10)...),
		"tipo sconosciuto": append([]byte{9, 0, 0, 0}, make([]byte, 400)...),
	} {
		if decode(raw, &ev) {
			t.Errorf("%s: decode doveva fallire", name)
		}
	}
	conn := mkConnect("curl", 42, [4]byte{1, 2, 3, 4}, 80)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(conn)), connectEventSize)
	if !decode(raw, &ev) || ev.Kind != probe.EventConnect || ev.Connect.Pid != 42 || ev.Connect.Dport != 80 {
		t.Fatalf("connect valido non decodificato: %+v", ev.Connect)
	}
	exec := mkEvent("bash", "ls", "/usr/bin/ls", 1000)
	exec.Kind = probe.EventExec
	raw = unsafe.Slice((*byte)(unsafe.Pointer(exec)), execEventSize)
	if !decode(raw, &ev) || ev.Kind != probe.EventExec || CString(ev.Exec.Comm[:]) != "ls" {
		t.Fatalf("exec valido non decodificato: %+v", ev.Exec)
	}
}
