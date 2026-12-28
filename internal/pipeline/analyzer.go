// SPDX-License-Identifier: Apache-2.0

//go:build linux

package pipeline

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/NickNaso/heimdall/internal/ai"
	"github.com/NickNaso/heimdall/internal/alert"
	"github.com/NickNaso/heimdall/internal/probe"
)

// Aliases to internal/alert, which defines the format shared with the cold path.
type (
	AlertKind = alert.Kind
	Signal    = alert.Signal
	Alert     = alert.Alert
)

const (
	AlertRateSpike      = alert.RateSpike
	AlertNovelExec      = alert.NovelExec
	AlertNovelConnect   = alert.NovelConnect
	AlertSensorDegraded = alert.SensorDegraded

	SignalNewBinary      = alert.SignalNewBinary
	SignalSuspiciousPath = alert.SignalSuspiciousPath
	SignalNewLineage     = alert.SignalNewLineage
	SignalNewDestPort    = alert.SignalNewDestPort
	SignalAfterNovelExec = alert.SignalAfterNovelExec
	SignalDescendant     = alert.SignalDescendant
)

// Tainter marks a process as the root of a suspicious chain, so that the
// kernel propagates the mark to its children (implemented by probe.Probe).
type Tainter interface {
	Taint(pid uint32, startNs uint64) error
}

// AnalyzerConfig tunes windows, learning, baseline and correlation.
type AnalyzerConfig struct {
	// Learn is the initial period during which binaries, lineages and ports
	// are only recorded: without it, every program at startup would look "new".
	Learn    time.Duration
	Baseline ai.BaselineConfig
	MaxNovel int // capacity of the novelty sets (bounded memory)

	// Correlate is how long a novel_exec stays "open": a connection from the
	// same chain within this interval is correlated with it.
	Correlate time.Duration
	MaxRecent int // processes with a recent novel_exec kept in memory
}

func DefaultAnalyzerConfig() AnalyzerConfig {
	return AnalyzerConfig{
		Learn:     5 * time.Minute,
		Baseline:  ai.DefaultBaselineConfig(),
		MaxNovel:  65536,
		Correlate: 2 * time.Minute,
		MaxRecent: 4096,
	}
}

// Keys use the C arrays exactly as they come from the kernel: they are
// comparable, so they work as map keys without converting to string.
type rateKey struct {
	Comm [16]int8
	Uid  uint32
}

// The executable identities keep a process from passing for another by
// taking its comm (prctl, or a file with the same name).
type lineageKey struct {
	Parent    [16]int8
	Child     [16]int8
	ParentExe fileID
	ChildExe  fileID
}

type destKey struct {
	Comm [16]int8
	Exe  fileID
	Port uint16
}

type fileID struct {
	Ino uint64
	Dev uint32
}

// procID identifies a process: a pid alone may be reused.
type procID struct {
	Pid     uint32
	StartNs uint64
}

// recentExec remembers a novel_exec to correlate it with later events.
type recentExec struct {
	at      time.Time
	score   float64
	signals Signal
	path    string
	// connected: a connection was already correlated with this exec. The entry
	// stays, so that later descendants are still recognized.
	connected bool
}

// Analyzer aggregates events over tumbling windows and scores them.
// Use it from a single goroutine: ObserveExec/ObserveConnect for every event,
// CloseWindow on every tick.
type Analyzer struct {
	cfg      AnalyzerConfig
	learnEnd time.Time

	counts   map[rateKey]uint64
	rates    *ai.Baseline[rateKey]
	devs     []ai.Deviation[rateKey]
	binaries *ai.Novelty[binaryKey]
	lineages *ai.Novelty[lineageKey]
	dests    *ai.Novelty[destKey]

	// degraded marks the novelty sets that already raised sensor_degraded:
	// one alert per set is enough, Evicted keeps counting in the stats.
	degraded      [numNoveltySets]bool
	ratesDegraded bool

	recent         map[procID]recentExec // chain root → recent novel_exec
	recentOverflow uint64

	tainter     Tainter
	taintErrors uint64

	windowEvents uint64

	pathBuf []byte // scratch space for the binary key, reused across events
}

// SetTainter wires up taint marking in the kernel. Without it, correlation
// is limited to the single pid.
func (a *Analyzer) SetTainter(t Tainter) { a.tainter = t }

// TaintErrors counts the kernel taint operations that failed on the user-space side.
func (a *Analyzer) TaintErrors() uint64 { return a.taintErrors }

// recentRoot returns the open novel_exec for the given root, if it exists
// and is still within the correlation window.
func (a *Analyzer) recentRoot(root procID, now time.Time) (recentExec, bool) {
	if root.Pid == 0 {
		return recentExec{}, false
	}
	r, ok := a.recent[root]
	if !ok || now.Sub(r.at) > a.cfg.Correlate {
		return recentExec{}, false
	}
	return r, true
}

func NewAnalyzer(cfg AnalyzerConfig, now time.Time) (*Analyzer, error) {
	switch {
	case cfg.Learn < 0:
		return nil, fmt.Errorf("analyzer: negative learn %v", cfg.Learn)
	case cfg.Correlate < 0:
		return nil, fmt.Errorf("analyzer: negative correlate %v", cfg.Correlate)
	case cfg.MaxRecent <= 0:
		return nil, fmt.Errorf("analyzer: maxRecent %d must be > 0", cfg.MaxRecent)
	case cfg.MaxNovel < 2:
		return nil, fmt.Errorf("analyzer: maxNovel %d must be >= 2", cfg.MaxNovel)
	}
	rates, err := ai.NewBaseline[rateKey](cfg.Baseline)
	if err != nil {
		return nil, fmt.Errorf("analyzer: %w", err)
	}
	return &Analyzer{
		cfg:      cfg,
		learnEnd: now.Add(cfg.Learn),
		counts:   make(map[rateKey]uint64),
		rates:    rates,
		binaries: ai.NewNovelty[binaryKey](cfg.MaxNovel),
		lineages: ai.NewNovelty[lineageKey](cfg.MaxNovel),
		dests:    ai.NewNovelty[destKey](cfg.MaxNovel),
		recent:   make(map[procID]recentExec),
	}, nil
}

// Learning reports whether the analyzer is still in its learning period.
func (a *Analyzer) Learning(now time.Time) bool { return now.Before(a.learnEnd) }

// Observe dispatches a decoded event to the handler for its kind.
func (a *Analyzer) Observe(ev *Event, now time.Time, emit func(Alert)) {
	switch ev.Kind {
	case probe.EventExec:
		a.ObserveExec(&ev.Exec, now, emit)
	case probe.EventConnect:
		a.ObserveConnect(&ev.Connect, now, emit)
	}
}

// ObserveExec updates the current window and reports novelties right away.
// It takes a pointer to avoid copying the large event.
func (a *Analyzer) ObserveExec(ev *probe.ExecEvent, now time.Time, emit func(Alert)) {
	a.counts[rateKey{Comm: ev.Comm, Uid: ev.Uid}]++
	a.windowEvents++

	newBinary := a.binaries.Observe(a.binaryKey(ev))
	newLineage := a.lineages.Observe(lineageKey{
		Parent: ev.Pcomm, Child: ev.Comm,
		ParentExe: fileID{ev.PexeId.Ino, ev.PexeId.Dev},
		ChildExe:  fileID{ev.ExeId.Ino, ev.ExeId.Dev},
	})
	a.checkNovelty(setBinaries, a.binaries.Evicted(), now, emit)
	a.checkNovelty(setLineages, a.lineages.Evicted(), now, emit)
	if a.Learning(now) {
		return
	}

	// Descendant of a novel_exec that is still open (mark propagated by the kernel).
	var root recentExec
	descendant := false
	self := procID{ev.Pid, ev.StartNs}
	if id := (procID{ev.RootPid, ev.RootStartNs}); id != self {
		root, descendant = a.recentRoot(id, now)
	}
	if !newBinary && !newLineage && !descendant {
		return // common case: no string is built
	}

	var sig Signal
	execPath := a.resolveExec(ev)
	if newBinary {
		sig |= SignalNewBinary
		// The path only counts when the binary is new: an executable in /tmp
		// already seen during learning is part of the host's normal behaviour.
		if execPath.suspicious {
			sig |= SignalSuspiciousPath
		}
	}
	path := execPath.path
	if newLineage {
		sig |= SignalNewLineage
	}
	score := sig.Score()
	origin := ""
	if descendant {
		sig |= SignalDescendant
		score = sig.Score()
		origin = fmt.Sprintf(" ← root pid=%d %s", ev.RootPid, root.path)
	} else {
		// New root: remember it for correlation and mark it in the kernel,
		// which follows its children from here on. A descendant instead stays
		// tied to the original root.
		// Only a remembered root is marked: the kernel mark of a root user
		// space forgot could never be correlated.
		if a.remember(self, recentExec{at: now, score: score, signals: sig, path: path}) && a.tainter != nil {
			if err := a.tainter.Taint(ev.Pid, ev.StartNs); err != nil {
				a.taintErrors++
			}
		}
	}
	al := Alert{
		Time: now, Kind: AlertNovelExec, Score: score, Signals: sig,
		Pid: ev.Pid, Ppid: ev.Ppid, Uid: ev.Uid,
		Parent: CString(ev.Pcomm[:]), Comm: CString(ev.Comm[:]), Path: path,
		StartNs: ev.StartNs, PpidStartNs: ev.PstartNs,
	}
	if descendant {
		al.RootPid, al.RootStartNs, al.RootPath = ev.RootPid, ev.RootStartNs, root.path
	}
	al.Message = fmt.Sprintf("%s → %s %s [%s]%s (pid=%d ppid=%d uid=%d)",
		al.Parent, al.Comm, path, sig, origin, ev.Pid, ev.Ppid, ev.Uid)
	emit(al)
}

// The novelty sets, for sensor_degraded alerts.
const (
	setBinaries = iota
	setLineages
	setDests
	numNoveltySets
)

var noveltySetNames = [numNoveltySets]string{"binaries", "lineages", "destination ports"}

// sensorDegradedScore puts the alert at the top of the scale: it may mean
// that someone is flooding the sensor to make room for a payload.
const sensorDegradedScore = 9

// checkNovelty raises sensor_degraded the first time a novelty set evicts.
// It is emitted during learning too: filling the sets while the sensor learns
// is the cheapest moment to hide a payload. The hot path pays one comparison.
func (a *Analyzer) checkNovelty(set int, evicted uint64, now time.Time, emit func(Alert)) {
	if evicted == 0 || a.degraded[set] {
		return
	}
	a.degraded[set] = true
	emit(Alert{Time: now, Kind: AlertSensorDegraded, Score: sensorDegradedScore,
		Message: fmt.Sprintf("novelty set %q is full (%d entries): the oldest entries are being evicted and will be reported as new again. "+
			"A flood of new %s may be in progress; raise -max-novel if this host is simply busy",
			noveltySetNames[set], a.cfg.MaxNovel, noveltySetNames[set])})
}

// remember records the novel_exec of a root and reports whether there was room.
// A root that execs again while still open keeps its higher score and the path
// that earned it.
func (a *Analyzer) remember(id procID, r recentExec) bool {
	old, ok := a.recent[id]
	switch {
	case !ok && len(a.recent) >= a.cfg.MaxRecent:
		a.recentOverflow++
		return false
	case ok && r.at.Sub(old.at) <= a.cfg.Correlate:
		if old.score >= r.score {
			r.score, r.path = old.score, old.path
		}
		r.signals |= old.signals
		r.connected = old.connected
	}
	a.recent[id] = r
	return true
}

// ObserveConnect scores an outgoing TCP connection: a port never used by
// that program and, above all, a connection from a chain just reported as
// novel_exec. In that case the alert inherits the exec's score.
func (a *Analyzer) ObserveConnect(ev *probe.ConnectEvent, now time.Time, emit func(Alert)) {
	a.windowEvents++
	newDest := a.dests.Observe(destKey{Comm: ev.Comm, Exe: fileID{ev.ExeId.Ino, ev.ExeId.Dev}, Port: ev.Dport})
	a.checkNovelty(setDests, a.dests.Evicted(), now, emit)
	if a.Learning(now) {
		return
	}

	var sig Signal
	if newDest {
		sig |= SignalNewDestPort
	}
	// The root is the process itself or, when the kernel marked it as a
	// descendant, the root of its chain.
	self := procID{ev.Pid, ev.StartNs}
	key := self
	if ev.RootPid != 0 {
		key = procID{ev.RootPid, ev.RootStartNs}
	}
	rec, open := a.recentRoot(key, now)
	// One correlation per chain: later connections from the same root do not
	// repeat the alert.
	correlated := open && !rec.connected
	if correlated {
		sig |= SignalAfterNovelExec
		marked := rec
		marked.connected = true
		a.recent[key] = marked
	}
	if sig == 0 {
		return
	}

	score := sig.Score()
	origin := ""
	if correlated {
		score += rec.score
		via := ""
		if key != self {
			via = fmt.Sprintf(" root pid=%d", key.Pid)
		}
		origin = fmt.Sprintf(" ← exec%s %s [%s]", via, rec.path, rec.signals)
	}
	al := Alert{
		Time: now, Kind: AlertNovelConnect, Score: score, Signals: sig,
		Pid: ev.Pid, Uid: ev.Uid, Comm: CString(ev.Comm[:]), Dest: DestString(ev),
		StartNs: ev.StartNs,
	}
	if open {
		al.RootPid, al.RootStartNs, al.RootPath = key.Pid, key.StartNs, rec.path
	}
	al.Message = fmt.Sprintf("%s → %s [%s]%s (pid=%d uid=%d)",
		al.Comm, al.Dest, sig, origin, ev.Pid, ev.Uid)
	emit(al)
}

// DestString formats address and port; IPv6 in square brackets.
func DestString(ev *probe.ConnectEvent) string {
	var addr netip.Addr
	if ev.Family == 2 { // AF_INET
		addr = netip.AddrFrom4([4]byte(ev.Daddr[:4]))
	} else {
		addr = netip.AddrFrom16(ev.Daddr)
	}
	return netip.AddrPortFrom(addr, ev.Dport).String()
}

// WindowStats summarizes the window just closed.
type WindowStats struct {
	Events      uint64 // exec + connect
	Keys        int    // distinct keys in the window
	Tracked     int    // keys with a baseline
	Recent      int    // novel_execs still open for correlation
	Overflowed  uint64 // keys ignored because of memory limits
	Evicted     uint64 // novelty keys forgotten to stay bounded (cumulative): they alert again if seen
	TaintErrors uint64 // failed kernel taint operations (cumulative)
}

// CloseWindow scores the window's counts against the baseline, reports
// spikes, drops expired novel_execs and prepares the next window by reusing
// the map (no reallocation).
func (a *Analyzer) CloseWindow(now time.Time, emit func(Alert)) WindowStats {
	a.devs = a.rates.Observe(a.counts, a.devs[:0])
	for i := range a.devs {
		d := &a.devs[i]
		comm := CString(d.Key.Comm[:])
		emit(Alert{Time: now, Kind: AlertRateSpike, Score: d.Z, Uid: d.Key.Uid, Comm: comm,
			Message: fmt.Sprintf("%s (uid=%d): %.0f execs in the window, expected %.1f±%.1f (z=%.1f)",
				comm, d.Key.Uid, d.Value, d.Mean, d.Std, d.Z)})
	}
	// A full baseline is as blinding as a flooded novelty set: say so once.
	if a.rates.Overflow() > 0 && !a.ratesDegraded {
		a.ratesDegraded = true
		emit(Alert{Time: now, Kind: AlertSensorDegraded, Score: sensorDegradedScore,
			Message: fmt.Sprintf("rate baseline is full (%d keys): new programs get no rate_spike detection until idle ones are forgotten", a.rates.Keys())})
	}
	for id, r := range a.recent {
		if now.Sub(r.at) > a.cfg.Correlate {
			delete(a.recent, id)
		}
	}

	st := WindowStats{
		Events:      a.windowEvents,
		Keys:        len(a.counts),
		Tracked:     a.rates.Keys(),
		Recent:      len(a.recent),
		Overflowed:  a.rates.Overflow() + a.recentOverflow,
		Evicted:     a.binaries.Evicted() + a.lineages.Evicted() + a.dests.Evicted(),
		TaintErrors: a.taintErrors,
	}
	clear(a.counts)
	a.windowEvents = 0
	return st
}

// Prefixes of world-writable or in-memory paths: a new executable launched
// from here is a classic indicator of downloaded or fileless payloads.
var suspiciousPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/fd/", "/proc/self/fd/", "memfd:"}

func suspiciousPath(p string) bool {
	for _, pre := range suspiciousPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// CString converts a NUL-terminated kernel char[] (int8 in Go) to a string.
func CString(b []int8) string { return string(cBytes(b)) }

// cBytes returns the bytes of a kernel char[] up to the NUL, without copying.
func cBytes(b []int8) []byte {
	bs := asBytes(b)
	if i := bytes.IndexByte(bs, 0); i >= 0 {
		bs = bs[:i]
	}
	return bs
}
