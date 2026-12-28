// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Package pipeline reads events from the ring buffer and forwards them to the next stages.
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

// Event is an event decoded from the ring buffer: Kind says which field is valid.
// A "flat" union passed by value: no pointers, no allocations.
type Event struct {
	Kind    uint32 // probe.EventExec or probe.EventConnect
	Exec    probe.ExecEvent
	Connect probe.ConnectEvent
}

// Stats are the source's counters, safe to read concurrently.
type Stats struct {
	Received  atomic.Uint64
	Dropped   atomic.Uint64 // channel full: user-space backpressure
	Malformed atomic.Uint64 // records too short or of an unknown kind
}

// Source reads from the ring buffer and publishes to out without ever
// blocking: if out is full the event is dropped and counted, so the ring
// buffer keeps draining and kernel-side drops stay minimal.
type Source struct {
	rd    *ringbuf.Reader
	out   chan<- Event
	Stats Stats
}

func NewSource(rd *ringbuf.Reader, out chan<- Event) *Source {
	return &Source{rd: rd, out: out}
}

// Run blocks until the reader is closed (rd.Close() when the context is
// cancelled), then closes out. It returns nil on a regular shutdown.
func (s *Source) Run() error {
	defer close(s.out)

	// Reused record: ReadInto reuses RawSample, no allocation per event.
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

// decode interprets raw according to its leading kind. The structs are POD
// with no implicit padding (see bpf/heimdall.h) in the host's native layout:
// copying through unsafe is equivalent to binary.Read without reflection.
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
		// The kernel helper stops at the NUL and ring buffer memory is not
		// zeroed: clear the tails, so that whole arrays work as map keys.
		clearAfterNul(ev.Exec.Pcomm[:])
		clearAfterNul(ev.Exec.Filename[:])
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

// clearAfterNul zeroes everything past the first NUL of a kernel char[].
func clearAfterNul(b []int8) {
	if n := len(cBytes(b)); n < len(b) {
		clear(b[n:])
	}
}
