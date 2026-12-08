//go:build linux

// Package pipeline legge gli eventi dal ring buffer e li inoltra agli stage successivi.
package pipeline

import (
	"errors"
	"fmt"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/NickNaso/heimdall/internal/probe"
)

const execEventSize = int(unsafe.Sizeof(probe.ExecEvent{}))

// Stats sono i contatori della sorgente, leggibili in modo concorrente.
type Stats struct {
	Received  atomic.Uint64
	Dropped   atomic.Uint64 // canale pieno: backpressure lato user space
	Malformed atomic.Uint64
}

// Source legge dal ringbuf e pubblica su out senza mai bloccarsi:
// se out è pieno l'evento viene scartato e contato, così il ringbuf
// viene drenato e i drop in-kernel restano minimi.
type Source struct {
	rd    *ringbuf.Reader
	out   chan<- probe.ExecEvent
	Stats Stats
}

func NewSource(rd *ringbuf.Reader, out chan<- probe.ExecEvent) *Source {
	return &Source{rd: rd, out: out}
}

// Run blocca finché il reader non viene chiuso (rd.Close() su cancellazione
// del context), poi chiude out. Restituisce nil su chiusura regolare.
func (s *Source) Run() error {
	defer close(s.out)

	// Record riusato: ReadInto riutilizza RawSample, nessuna allocazione per evento.
	var rec ringbuf.Record
	for {
		if err := s.rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		if len(rec.RawSample) < execEventSize {
			s.Stats.Malformed.Add(1)
			continue
		}
		// La struct è POD senza padding (vedi bpf/heimdall.h) e il layout è
		// nativo dell'host: la copia via unsafe equivale a binary.Read senza reflection.
		ev := *(*probe.ExecEvent)(unsafe.Pointer(&rec.RawSample[0]))
		s.Stats.Received.Add(1)

		select {
		case s.out <- ev:
		default:
			s.Stats.Dropped.Add(1)
		}
	}
}
