//go:build linux

// Package probe carica e aggancia i programmi eBPF di Heimdall.
package probe

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64,arm64 -type exec_event -type connect_event heimdall ../../bpf/heimdall.bpf.c -- -I../../bpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Struct generate da bpf2go, allineate a bpf/heimdall.h.
type (
	ExecEvent    = heimdallExecEvent
	ConnectEvent = heimdallConnectEvent
)

// Valori di enum event_kind in bpf/heimdall.h: primo campo (__u32) di ogni record.
const (
	EventExec    uint32 = 1
	EventConnect uint32 = 2
)

// Probe possiede gli oggetti eBPF caricati e i link ai tracepoint.
type Probe struct {
	objs  heimdallObjects
	links []link.Link
}

// Load carica il bytecode nel kernel e aggancia i programmi: fork ed exit
// (propagazione della marcatura), exec e inet_sock_set_state (eventi).
// Il chiamante deve invocare Close per il detach.
func Load() (*Probe, error) {
	// No-op su kernel >= 5.11 (memcg accounting); necessario sui più vecchi.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	p := &Probe{}
	if err := loadHeimdallObjects(&p.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier: %+v", ve)
		}
		return nil, fmt.Errorf("load objects: %w", err)
	}

	attach := []struct {
		name string
		open func() (link.Link, error)
	}{
		// Fork ed exit prima di exec: la marcatura deve propagarsi da subito.
		{"tp_btf/sched_process_fork", func() (link.Link, error) {
			return link.AttachTracing(link.TracingOptions{Program: p.objs.HandleFork})
		}},
		{"tracepoint/sched/sched_process_exit", func() (link.Link, error) {
			return link.Tracepoint("sched", "sched_process_exit", p.objs.HandleExit, nil)
		}},
		{"tracepoint/sched/sched_process_exec", func() (link.Link, error) {
			return link.Tracepoint("sched", "sched_process_exec", p.objs.HandleExec, nil)
		}},
		{"tracepoint/sock/inet_sock_set_state", func() (link.Link, error) {
			return link.Tracepoint("sock", "inet_sock_set_state", p.objs.HandleSockState, nil)
		}},
	}
	for _, a := range attach {
		l, err := a.open()
		if err != nil {
			// Detach di quanto già agganciato prima di restituire l'errore.
			return nil, errors.Join(fmt.Errorf("attach %s: %w", a.name, err), p.Close())
		}
		p.links = append(p.links, l)
	}
	return p, nil
}

// Taint marca pid come radice di una catena sospetta: da qui in poi il kernel
// propaga la marcatura ai processi figli e la riporta negli eventi (root_pid).
func (p *Probe) Taint(pid uint32) error {
	if err := p.objs.Tainted.Update(pid, pid, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("taint pid %d: %w", pid, err)
	}
	return nil
}

// Events restituisce la mappa ringbuf da passare a ringbuf.NewReader.
func (p *Probe) Events() *ebpf.Map { return p.objs.Events }

// KernelDrops somma i contatori per-CPU degli eventi scartati in-kernel.
func (p *Probe) KernelDrops() (uint64, error) {
	return sumPerCPU(p.objs.RingbufDrops, "ringbuf_drops")
}

// KernelTaintErrors somma le propagazioni della marcatura fallite su fork.
func (p *Probe) KernelTaintErrors() (uint64, error) {
	return sumPerCPU(p.objs.TaintErrors, "taint_errors")
}

func sumPerCPU(m *ebpf.Map, name string) (uint64, error) {
	var perCPU []uint64
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return 0, fmt.Errorf("lookup %s: %w", name, err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum, nil
}

// Close fa il detach dei tracepoint e rilascia mappe e programmi.
func (p *Probe) Close() error {
	var errs []error
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	p.links = nil
	errs = append(errs, p.objs.Close())
	return errors.Join(errs...)
}
