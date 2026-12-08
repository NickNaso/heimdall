//go:build linux

package pipeline

import (
	"bytes"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/NickNaso/heimdall/internal/ai"
	"github.com/NickNaso/heimdall/internal/probe"
)

// AlertKind classifica il tipo di anomalia.
type AlertKind string

const (
	AlertRateSpike AlertKind = "rate_spike" // un programma esegue molto più del solito
	AlertNovelExec AlertKind = "novel_exec" // una singola exec con uno o più segnali di novità
)

// Signal è un indicatore elementare. Una exec può accenderne più d'uno:
// vengono correlati in un solo alert invece di produrne uno per segnale.
type Signal uint8

const (
	SignalNewBinary      Signal = 1 << iota // eseguibile mai visto dopo l'apprendimento
	SignalSuspiciousPath                    // ...lanciato da un percorso scrivibile/volatile
	SignalNewLineage                        // coppia padre→figlio mai vista
)

// Pesi dei segnali nel punteggio di una novel_exec. Additivi: il caso tipico
// di un payload (binario nuovo in /tmp con discendenza nuova) vale 1+2+1 = 4.
var signalWeights = [...]struct {
	sig    Signal
	weight float64
	label  string
}{
	{SignalNewBinary, 1, "binario nuovo"},
	{SignalSuspiciousPath, 2, "percorso volatile"},
	{SignalNewLineage, 1, "discendenza nuova"},
}

// Has indica se s contiene tutti i segnali di other.
func (s Signal) Has(other Signal) bool { return s&other == other }

// Score è la somma dei pesi dei segnali accesi.
func (s Signal) Score() float64 {
	var total float64
	for _, w := range signalWeights {
		if s.Has(w.sig) {
			total += w.weight
		}
	}
	return total
}

func (s Signal) String() string {
	var b strings.Builder
	for _, w := range signalWeights {
		if s.Has(w.sig) {
			if b.Len() > 0 {
				b.WriteString(", ")
			}
			b.WriteString(w.label)
		}
	}
	return b.String()
}

// Alert è un'anomalia pronta per l'output. Viene costruita solo quando scatta,
// quindi le allocazioni delle stringhe non stanno sull'hot path.
type Alert struct {
	Kind    AlertKind
	Score   float64
	Signals Signal // solo per novel_exec
	Message string
}

// AnalyzerConfig regola finestre, apprendimento e baseline.
type AnalyzerConfig struct {
	// Learn è il periodo iniziale in cui binari e coppie padre→figlio vengono
	// solo memorizzati: senza, ogni programma all'avvio sembrerebbe "nuovo".
	Learn    time.Duration
	Baseline ai.BaselineConfig
	MaxNovel int // capacità degli insiemi di novità (memoria limitata)
}

func DefaultAnalyzerConfig() AnalyzerConfig {
	return AnalyzerConfig{Learn: 5 * time.Minute, Baseline: ai.DefaultBaselineConfig(), MaxNovel: 65536}
}

// rateKey e lineageKey usano gli array C così come arrivano dal kernel:
// sono comparabili, quindi fanno da chiave di mappa senza convertire in string.
type rateKey struct {
	Comm [16]int8
	Uid  uint32
}

type lineageKey struct {
	Parent [16]int8
	Child  [16]int8
}

// Analyzer aggrega gli eventi exec su finestre a cascata (tumbling) e li valuta.
// Va usato da una sola goroutine: Observe per ogni evento, CloseWindow a ogni tick.
type Analyzer struct {
	cfg      AnalyzerConfig
	learnEnd time.Time

	counts   map[rateKey]uint64
	rates    *ai.Baseline[rateKey]
	devs     []ai.Deviation[rateKey]
	binaries *ai.Novelty[[256]int8]
	lineages *ai.Novelty[lineageKey]

	windowEvents uint64
}

func NewAnalyzer(cfg AnalyzerConfig, now time.Time) (*Analyzer, error) {
	if cfg.Learn < 0 {
		return nil, fmt.Errorf("analyzer: learn %v negativo", cfg.Learn)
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
		binaries: ai.NewNovelty[[256]int8](cfg.MaxNovel),
		lineages: ai.NewNovelty[lineageKey](cfg.MaxNovel),
	}, nil
}

// Learning indica se l'analizzatore è ancora nel periodo di apprendimento.
func (a *Analyzer) Learning(now time.Time) bool { return now.Before(a.learnEnd) }

// Observe aggiorna la finestra corrente e segnala subito le novità.
// Prende un puntatore per non copiare i 320 byte dell'evento.
func (a *Analyzer) Observe(ev *probe.ExecEvent, now time.Time, emit func(Alert)) {
	a.counts[rateKey{Comm: ev.Comm, Uid: ev.Uid}]++
	a.windowEvents++

	newBinary := a.binaries.Observe(ev.Filename)
	newLineage := a.lineages.Observe(lineageKey{Parent: ev.Pcomm, Child: ev.Comm})
	if a.Learning(now) {
		return
	}

	if !newBinary && !newLineage {
		return // caso comune: nessuna stringa costruita
	}

	var sig Signal
	path := CString(ev.Filename[:])
	if newBinary {
		sig |= SignalNewBinary
		// Il percorso conta solo se il binario è nuovo: un eseguibile in /tmp
		// già visto durante l'apprendimento fa parte della normalità dell'host.
		if suspiciousPath(path) {
			sig |= SignalSuspiciousPath
		}
	}
	if newLineage {
		sig |= SignalNewLineage
	}
	emit(Alert{Kind: AlertNovelExec, Score: sig.Score(), Signals: sig, Message: fmt.Sprintf(
		"%s → %s %s [%s] (pid=%d ppid=%d uid=%d)",
		CString(ev.Pcomm[:]), CString(ev.Comm[:]), path, sig, ev.Pid, ev.Ppid, ev.Uid)})
}

// WindowStats riassume la finestra appena chiusa.
type WindowStats struct {
	Events     uint64
	Keys       int    // chiavi distinte nella finestra
	Tracked    int    // chiavi con baseline
	Overflowed uint64 // chiavi ignorate per limite di memoria (baseline + novità)
}

// CloseWindow valuta i conteggi della finestra contro la baseline, segnala i
// picchi e prepara la finestra successiva riusando la mappa (niente riallocazione).
func (a *Analyzer) CloseWindow(emit func(Alert)) WindowStats {
	a.devs = a.rates.Observe(a.counts, a.devs[:0])
	for i := range a.devs {
		d := &a.devs[i]
		emit(Alert{Kind: AlertRateSpike, Score: d.Z, Message: fmt.Sprintf(
			"%s (uid=%d): %.0f exec nella finestra, attese %.1f±%.1f (z=%.1f)",
			CString(d.Key.Comm[:]), d.Key.Uid, d.Value, d.Mean, d.Std, d.Z)})
	}

	st := WindowStats{
		Events:     a.windowEvents,
		Keys:       len(a.counts),
		Tracked:    a.rates.Keys(),
		Overflowed: a.rates.Overflow() + a.binaries.Overflow() + a.lineages.Overflow(),
	}
	clear(a.counts)
	a.windowEvents = 0
	return st
}

// Prefissi di percorsi scrivibili da chiunque o in memoria: un eseguibile nuovo
// lanciato da qui è un indicatore classico di payload scaricati o fileless.
var suspiciousPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/fd/", "/proc/self/fd/", "memfd:"}

func suspiciousPath(p string) bool {
	for _, pre := range suspiciousPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// CString converte un char[] NUL-terminated del kernel (int8 in Go) in string.
func CString(b []int8) string {
	bs := unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(b))), len(b))
	if i := bytes.IndexByte(bs, 0); i >= 0 {
		bs = bs[:i]
	}
	return string(bs)
}
