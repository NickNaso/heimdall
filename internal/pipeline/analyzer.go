//go:build linux

package pipeline

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"github.com/NickNaso/heimdall/internal/ai"
	"github.com/NickNaso/heimdall/internal/probe"
)

// AlertKind classifica il tipo di anomalia.
type AlertKind string

const (
	AlertRateSpike    AlertKind = "rate_spike"    // un programma esegue molto più del solito
	AlertNovelExec    AlertKind = "novel_exec"    // una singola exec con uno o più segnali di novità
	AlertNovelConnect AlertKind = "novel_connect" // una connessione in uscita con segnali di novità
)

// Signal è un indicatore elementare. Un evento può accenderne più d'uno:
// vengono correlati in un solo alert invece di produrne uno per segnale.
type Signal uint8

const (
	SignalNewBinary      Signal = 1 << iota // eseguibile mai visto dopo l'apprendimento
	SignalSuspiciousPath                    // ...lanciato da un percorso scrivibile/volatile
	SignalNewLineage                        // coppia padre→figlio mai vista
	SignalNewDestPort                       // programma che si connette a una porta mai vista
	SignalAfterNovelExec                    // connessione dalla catena di una novel_exec recente
	SignalDescendant                        // exec di un discendente di una novel_exec recente
)

// Pesi dei segnali nel punteggio. Additivi: un payload (binario nuovo in /tmp
// con discendenza nuova) vale 1+2+1 = 4; se poi si connette, la novel_connect
// eredita quel punteggio e aggiunge i propri segnali.
var signalWeights = [...]struct {
	sig    Signal
	weight float64
	label  string
}{
	{SignalNewBinary, 1, "binario nuovo"},
	{SignalSuspiciousPath, 2, "percorso volatile"},
	{SignalNewLineage, 1, "discendenza nuova"},
	{SignalNewDestPort, 1, "porta di destinazione nuova"},
	{SignalAfterNovelExec, 2, "dopo exec anomala"},
	{SignalDescendant, 2, "discendente di exec anomala"},
}

// Tainter marca un processo come radice di una catena sospetta, così che il
// kernel propaghi la marcatura ai figli (implementato da probe.Probe).
type Tainter interface {
	Taint(pid uint32) error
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
	Signals Signal // per novel_exec e novel_connect
	Message string
}

// AnalyzerConfig regola finestre, apprendimento, baseline e correlazione.
type AnalyzerConfig struct {
	// Learn è il periodo iniziale in cui binari, discendenze e porte vengono
	// solo memorizzati: senza, ogni programma all'avvio sembrerebbe "nuovo".
	Learn    time.Duration
	Baseline ai.BaselineConfig
	MaxNovel int // capacità degli insiemi di novità (memoria limitata)

	// Correlate è per quanto tempo una novel_exec resta "aperta": una
	// connessione dello stesso processo entro questo intervallo viene correlata.
	Correlate time.Duration
	MaxRecent int // processi con novel_exec recente tenuti in memoria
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

// Le chiavi usano gli array C così come arrivano dal kernel: sono comparabili,
// quindi fanno da chiave di mappa senza convertire in string.
type rateKey struct {
	Comm [16]int8
	Uid  uint32
}

type lineageKey struct {
	Parent [16]int8
	Child  [16]int8
}

type destKey struct {
	Comm [16]int8
	Port uint16
}

// recentExec ricorda una novel_exec per correlarla con le connessioni successive.
type recentExec struct {
	at      time.Time
	score   float64
	signals Signal
	path    string
}

// Analyzer aggrega gli eventi su finestre a cascata (tumbling) e li valuta.
// Va usato da una sola goroutine: ObserveExec/ObserveConnect per ogni evento,
// CloseWindow a ogni tick.
type Analyzer struct {
	cfg      AnalyzerConfig
	learnEnd time.Time

	counts   map[rateKey]uint64
	rates    *ai.Baseline[rateKey]
	devs     []ai.Deviation[rateKey]
	binaries *ai.Novelty[[256]int8]
	lineages *ai.Novelty[lineageKey]
	dests    *ai.Novelty[destKey]

	recent         map[uint32]recentExec // pid (tgid) della radice → novel_exec recente
	recentOverflow uint64

	tainter     Tainter
	taintErrors uint64

	windowEvents uint64
}

// SetTainter collega la marcatura nel kernel. Senza, la correlazione resta
// limitata al singolo pid.
func (a *Analyzer) SetTainter(t Tainter) { a.tainter = t }

// TaintErrors conta le marcature nel kernel fallite lato user space.
func (a *Analyzer) TaintErrors() uint64 { return a.taintErrors }

// recentRoot restituisce la novel_exec aperta per la radice indicata, se esiste
// ed è ancora entro la finestra di correlazione.
func (a *Analyzer) recentRoot(root uint32, now time.Time) (recentExec, bool) {
	if root == 0 {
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
		return nil, fmt.Errorf("analyzer: learn %v negativo", cfg.Learn)
	case cfg.Correlate < 0:
		return nil, fmt.Errorf("analyzer: correlate %v negativo", cfg.Correlate)
	case cfg.MaxRecent <= 0:
		return nil, fmt.Errorf("analyzer: maxRecent %d deve essere > 0", cfg.MaxRecent)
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
		dests:    ai.NewNovelty[destKey](cfg.MaxNovel),
		recent:   make(map[uint32]recentExec),
	}, nil
}

// Learning indica se l'analizzatore è ancora nel periodo di apprendimento.
func (a *Analyzer) Learning(now time.Time) bool { return now.Before(a.learnEnd) }

// Observe smista un evento decodificato verso l'handler del suo tipo.
func (a *Analyzer) Observe(ev *Event, now time.Time, emit func(Alert)) {
	switch ev.Kind {
	case probe.EventExec:
		a.ObserveExec(&ev.Exec, now, emit)
	case probe.EventConnect:
		a.ObserveConnect(&ev.Connect, now, emit)
	}
}

// ObserveExec aggiorna la finestra corrente e segnala subito le novità.
// Prende un puntatore per non copiare i 328 byte dell'evento.
func (a *Analyzer) ObserveExec(ev *probe.ExecEvent, now time.Time, emit func(Alert)) {
	a.counts[rateKey{Comm: ev.Comm, Uid: ev.Uid}]++
	a.windowEvents++

	newBinary := a.binaries.Observe(ev.Filename)
	newLineage := a.lineages.Observe(lineageKey{Parent: ev.Pcomm, Child: ev.Comm})
	if a.Learning(now) {
		return
	}

	// Discendente di una novel_exec ancora aperta (marcatura propagata dal kernel).
	var root recentExec
	descendant := false
	if ev.RootPid != ev.Pid {
		root, descendant = a.recentRoot(ev.RootPid, now)
	}
	if !newBinary && !newLineage && !descendant {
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
	score := sig.Score()
	origin := ""
	if descendant {
		sig |= SignalDescendant
		score = sig.Score()
		origin = fmt.Sprintf(" ← radice pid=%d %s", ev.RootPid, root.path)
	} else {
		// Nuova radice: la ricordiamo per la correlazione e la marchiamo nel
		// kernel, che da qui segue i suoi figli. Un discendente resta invece
		// legato alla radice originale.
		a.remember(ev.Pid, recentExec{at: now, score: score, signals: sig, path: path})
		if a.tainter != nil {
			if err := a.tainter.Taint(ev.Pid); err != nil {
				a.taintErrors++
			}
		}
	}
	emit(Alert{Kind: AlertNovelExec, Score: score, Signals: sig, Message: fmt.Sprintf(
		"%s → %s %s [%s]%s (pid=%d ppid=%d uid=%d)",
		CString(ev.Pcomm[:]), CString(ev.Comm[:]), path, sig, origin, ev.Pid, ev.Ppid, ev.Uid)})
}

func (a *Analyzer) remember(pid uint32, r recentExec) {
	if _, ok := a.recent[pid]; !ok && len(a.recent) >= a.cfg.MaxRecent {
		a.recentOverflow++
		return
	}
	a.recent[pid] = r
}

// ObserveConnect valuta una connessione TCP in uscita: porta mai vista per quel
// programma e, soprattutto, connessione da un processo appena segnalato come
// novel_exec. In quel caso l'alert eredita il punteggio della exec.
func (a *Analyzer) ObserveConnect(ev *probe.ConnectEvent, now time.Time, emit func(Alert)) {
	a.windowEvents++
	newDest := a.dests.Observe(destKey{Comm: ev.Comm, Port: ev.Dport})
	if a.Learning(now) {
		return
	}

	var sig Signal
	if newDest {
		sig |= SignalNewDestPort
	}
	// La radice è il processo stesso o, se il kernel l'ha marcato come
	// discendente, la radice della sua catena.
	key := ev.Pid
	if ev.RootPid != 0 {
		key = ev.RootPid
	}
	rec, correlated := a.recentRoot(key, now)
	if correlated {
		sig |= SignalAfterNovelExec
		// Una sola correlazione per catena: le connessioni successive della
		// stessa radice non ripetono l'alert.
		delete(a.recent, key)
	}
	if sig == 0 {
		return
	}

	score := sig.Score()
	origin := ""
	if correlated {
		score += rec.score
		via := ""
		if key != ev.Pid {
			via = fmt.Sprintf(" radice pid=%d", key)
		}
		origin = fmt.Sprintf(" ← exec%s %s [%s]", via, rec.path, rec.signals)
	}
	emit(Alert{Kind: AlertNovelConnect, Score: score, Signals: sig, Message: fmt.Sprintf(
		"%s → %s [%s]%s (pid=%d uid=%d)",
		CString(ev.Comm[:]), DestString(ev), sig, origin, ev.Pid, ev.Uid)})
}

// DestString formatta indirizzo e porta; IPv6 tra parentesi quadre.
func DestString(ev *probe.ConnectEvent) string {
	var addr netip.Addr
	if ev.Family == 2 { // AF_INET
		addr = netip.AddrFrom4([4]byte(ev.Daddr[:4]))
	} else {
		addr = netip.AddrFrom16(ev.Daddr)
	}
	return netip.AddrPortFrom(addr, ev.Dport).String()
}

// WindowStats riassume la finestra appena chiusa.
type WindowStats struct {
	Events      uint64 // exec + connect
	Keys        int    // chiavi distinte nella finestra
	Tracked     int    // chiavi con baseline
	Recent      int    // novel_exec ancora aperte per la correlazione
	Overflowed  uint64 // chiavi ignorate per limite di memoria
	TaintErrors uint64 // marcature nel kernel fallite (cumulativo)
}

// CloseWindow valuta i conteggi della finestra contro la baseline, segnala i
// picchi, scarta le novel_exec scadute e prepara la finestra successiva
// riusando la mappa (niente riallocazione).
func (a *Analyzer) CloseWindow(now time.Time, emit func(Alert)) WindowStats {
	a.devs = a.rates.Observe(a.counts, a.devs[:0])
	for i := range a.devs {
		d := &a.devs[i]
		emit(Alert{Kind: AlertRateSpike, Score: d.Z, Message: fmt.Sprintf(
			"%s (uid=%d): %.0f exec nella finestra, attese %.1f±%.1f (z=%.1f)",
			CString(d.Key.Comm[:]), d.Key.Uid, d.Value, d.Mean, d.Std, d.Z)})
	}
	for pid, r := range a.recent {
		if now.Sub(r.at) > a.cfg.Correlate {
			delete(a.recent, pid)
		}
	}

	st := WindowStats{
		Events:  a.windowEvents,
		Keys:    len(a.counts),
		Tracked: a.rates.Keys(),
		Recent:  len(a.recent),
		Overflowed: a.rates.Overflow() + a.binaries.Overflow() + a.lineages.Overflow() +
			a.dests.Overflow() + a.recentOverflow,
		TaintErrors: a.taintErrors,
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
