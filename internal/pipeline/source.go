//go:build linux

// Package pipeline legge gli eventi dal ring buffer e li inoltra agli stage successivi.
package pipeline

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/NickNaso/heimdall/internal/probe"
)

const (
	execEventSize    = int(unsafe.Sizeof(probe.ExecEvent{}))
	connectEventSize = int(unsafe.Sizeof(probe.ConnectEvent{}))
)

// Event è un evento decodificato dal ringbuf: Kind dice quale campo è valido.
// Unione "piatta" passata per valore: niente puntatori, niente allocazioni.
type Event struct {
	Kind    uint32 // probe.EventExec o probe.EventConnect
	Exec    probe.ExecEvent
	Connect probe.ConnectEvent
}

// Stats sono i contatori della sorgente, leggibili in modo concorrente.
type Stats struct {
	Received  atomic.Uint64
	Dropped   atomic.Uint64 // canale pieno: backpressure lato user space
	Malformed atomic.Uint64 // record troppo corti o di tipo sconosciuto
}

// Source legge dal ringbuf e pubblica su out senza mai bloccarsi:
// se out è pieno l'evento viene scartato e contato, così il ringbuf
// viene drenato e i drop in-kernel restano minimi.
type Source struct {
	rd    *ringbuf.Reader
	out   chan<- Event
	Stats Stats
}

func NewSource(rd *ringbuf.Reader, out chan<- Event) *Source {
	return &Source{rd: rd, out: out}
}

// Run blocca finché il reader non viene chiuso (rd.Close() su cancellazione
// del context), poi chiude out. Restituisce nil su chiusura regolare.
func (s *Source) Run() error {
	defer close(s.out)

	// Record riusato: ReadInto riutilizza RawSample, nessuna allocazione per evento.
	var rec ringbuf.Record
	var ev Event
	for {
		if err := s.rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		if !decode(rec.RawSample, &ev) {
			s.Stats.Malformed.Add(1)
			continue
		}
		s.Stats.Received.Add(1)

		select {
		case s.out <- ev:
		default:
			s.Stats.Dropped.Add(1)
		}
	}
}

// decode interpreta raw in base al kind iniziale. Le struct sono POD senza
// padding implicito (vedi bpf/heimdall.h) con layout nativo dell'host: la
// copia via unsafe equivale a binary.Read senza reflection.
func decode(raw []byte, ev *Event) bool {
	if len(raw) < 4 {
		return false
	}
	ev.Kind = binary.NativeEndian.Uint32(raw)
	switch ev.Kind {
	case probe.EventExec:
		if len(raw) < execEventSize {
			return false
		}
		ev.Exec = *(*probe.ExecEvent)(unsafe.Pointer(&raw[0]))
	case probe.EventConnect:
		if len(raw) < connectEventSize {
			return false
		}
		ev.Connect = *(*probe.ConnectEvent)(unsafe.Pointer(&raw[0]))
	default:
		return false
	}
	return true
}
