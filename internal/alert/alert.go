// Package alert definisce gli alert di Heimdall e il loro formato JSON: è il
// contratto tra l'hot path (heimdall) e il cold path (heimdall-explain).
package alert

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Kind classifica il tipo di anomalia.
type Kind string

const (
	RateSpike    Kind = "rate_spike"    // un programma esegue molto più del solito
	NovelExec    Kind = "novel_exec"    // una singola exec con uno o più segnali di novità
	NovelConnect Kind = "novel_connect" // una connessione in uscita con segnali di novità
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
// name è l'identificatore stabile usato nel JSON, label il testo per l'operatore.
var signals = [...]struct {
	sig    Signal
	weight float64
	name   string
	label  string
}{
	{SignalNewBinary, 1, "new_binary", "binario nuovo"},
	{SignalSuspiciousPath, 2, "suspicious_path", "percorso volatile"},
	{SignalNewLineage, 1, "new_lineage", "discendenza nuova"},
	{SignalNewDestPort, 1, "new_dest_port", "porta di destinazione nuova"},
	{SignalAfterNovelExec, 2, "after_novel_exec", "dopo exec anomala"},
	{SignalDescendant, 2, "descendant", "discendente di exec anomala"},
}

// Has indica se s contiene tutti i segnali di other.
func (s Signal) Has(other Signal) bool { return s&other == other }

// Score è la somma dei pesi dei segnali accesi.
func (s Signal) Score() float64 {
	var total float64
	for _, w := range signals {
		if s.Has(w.sig) {
			total += w.weight
		}
	}
	return total
}

// String elenca le etichette leggibili, separate da virgola.
func (s Signal) String() string {
	var b strings.Builder
	for _, w := range signals {
		if s.Has(w.sig) {
			if b.Len() > 0 {
				b.WriteString(", ")
			}
			b.WriteString(w.label)
		}
	}
	return b.String()
}

// Names elenca gli identificatori stabili dei segnali accesi.
func (s Signal) Names() []string {
	var out []string
	for _, w := range signals {
		if s.Has(w.sig) {
			out = append(out, w.name)
		}
	}
	return out
}

// MarshalJSON scrive i segnali come lista di nomi: leggibile e stabile anche
// se in futuro cambia l'ordine dei bit.
func (s Signal) MarshalJSON() ([]byte, error) {
	names := s.Names()
	if names == nil {
		names = []string{}
	}
	return json.Marshal(names)
}

func (s *Signal) UnmarshalJSON(b []byte) error {
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return fmt.Errorf("signals: %w", err)
	}
	var out Signal
	for _, n := range names {
		found := false
		for _, w := range signals {
			if w.name == n {
				out |= w.sig
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("signals: segnale sconosciuto %q", n)
		}
	}
	*s = out
	return nil
}

// Alert è un'anomalia pronta per l'output. Viene costruita solo quando scatta,
// quindi le allocazioni non stanno sull'hot path.
type Alert struct {
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	Score    float64   `json:"score"`
	Signals  Signal    `json:"signals"`
	Pid      uint32    `json:"pid,omitempty"`
	Ppid     uint32    `json:"ppid,omitempty"`
	Uid      uint32    `json:"uid"`
	RootPid  uint32    `json:"root_pid,omitempty"` // radice della catena, se correlata
	Parent   string    `json:"parent,omitempty"`
	Comm     string    `json:"comm,omitempty"`
	Path     string    `json:"path,omitempty"`
	Dest     string    `json:"dest,omitempty"`      // ip:porta per novel_connect
	RootPath string    `json:"root_path,omitempty"` // eseguibile della radice, se correlata
	Message  string    `json:"message"`
}

// ChainID identifica la catena di processi a cui appartiene l'alert: la radice
// se nota, altrimenti il processo stesso. 0 per gli alert non legati a un
// processo (rate_spike).
func (a *Alert) ChainID() uint32 {
	if a.RootPid != 0 {
		return a.RootPid
	}
	return a.Pid
}
