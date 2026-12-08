//go:build linux

// Package probe carica e aggancia i programmi eBPF di Heimdall.
package probe

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64,arm64 -type exec_event exec ../../bpf/exec.bpf.c -- -I../../bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// ExecEvent è la struct generata da bpf2go, allineata a struct exec_event in bpf/heimdall.h.
type ExecEvent = execExecEvent

// Probe possiede gli oggetti eBPF caricati e il link al tracepoint.
type Probe struct {
	objs execObjects
	tp   link.Link
}

// Load carica il bytecode nel kernel e aggancia sched/sched_process_exec.
// Il chiamante deve invocare Close per il detach.
func Load() (*Probe, error) {
	// No-op su kernel >= 5.11 (memcg accounting); necessario sui più vecchi.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	p := &Probe{}
	if err := loadExecObjects(&p.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier: %+v", ve)
		}
		return nil, fmt.Errorf("load objects: %w", err)
	}

	tp, err := link.Tracepoint("sched", "sched_process_exec", p.objs.HandleExec, nil)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("attach tracepoint: %w", err), p.objs.Close())
	}
	p.tp = tp
	return p, nil
}

// Events restituisce la mappa ringbuf da passare a ringbuf.NewReader.
func (p *Probe) Events() *ebpf.Map { return p.objs.Events }

// KernelDrops somma i contatori per-CPU degli eventi scartati in-kernel.
func (p *Probe) KernelDrops() (uint64, error) {
	var perCPU []uint64
	if err := p.objs.RingbufDrops.Lookup(uint32(0), &perCPU); err != nil {
		return 0, fmt.Errorf("lookup ringbuf_drops: %w", err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum, nil
}

// Close fa il detach del tracepoint e rilascia mappe e programmi.
func (p *Probe) Close() error {
	var errs []error
	if p.tp != nil {
		errs = append(errs, p.tp.Close())
	}
	errs = append(errs, p.objs.Close())
	return errors.Join(errs...)
}
