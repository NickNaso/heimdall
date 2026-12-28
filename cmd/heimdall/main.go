// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command heimdall: eBPF events -> ring buffer -> time windows -> baseline -> alerts.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/NickNaso/heimdall/internal/pipeline"
	"github.com/NickNaso/heimdall/internal/probe"
	"github.com/NickNaso/heimdall/internal/textsafe"
	"github.com/NickNaso/heimdall/internal/version"
)

type config struct {
	queue    int
	window   time.Duration
	quiet    bool
	jsonOut  bool
	verbose  bool
	version  bool
	analyzer pipeline.AnalyzerConfig
}

func parseFlags() (config, error) {
	cfg := config{analyzer: pipeline.DefaultAnalyzerConfig()}
	flag.IntVar(&cfg.queue, "queue", 4096, "capacity of the event channel (backpressure)")
	flag.DurationVar(&cfg.window, "window", 10*time.Second, "length of the aggregation window")
	flag.DurationVar(&cfg.analyzer.Learn, "learn", cfg.analyzer.Learn, "initial learning period for binaries, lineages and ports")
	flag.Float64Var(&cfg.analyzer.Baseline.Threshold, "z", cfg.analyzer.Baseline.Threshold, "minimum z-score for a rate_spike")
	flag.Float64Var(&cfg.analyzer.Baseline.Alpha, "alpha", cfg.analyzer.Baseline.Alpha, "EWMA weight per window, in (0,1]")
	flag.Uint64Var(&cfg.analyzer.Baseline.Warmup, "warmup", cfg.analyzer.Baseline.Warmup, "minimum windows before a key can raise spikes")
	flag.DurationVar(&cfg.analyzer.Correlate, "correlate", cfg.analyzer.Correlate, "how long a novel_exec stays open for correlating later events in its chain")
	flag.IntVar(&cfg.analyzer.MaxNovel, "max-novel", cfg.analyzer.MaxNovel, "entries remembered per novelty set (binaries, lineages, ports); past it the oldest are evicted and alert again")
	flag.BoolVar(&cfg.quiet, "quiet", false, "print alerts only, not every event")
	flag.BoolVar(&cfg.jsonOut, "json", false, "stdout: alerts only, one JSON object per line (for heimdall-explain); implies -quiet")
	flag.BoolVar(&cfg.verbose, "v", false, "debug logs (per-window statistics)")
	flag.BoolVar(&cfg.version, "version", false, "print the version and exit")
	flag.Parse()
	if cfg.version {
		return cfg, nil
	}

	if cfg.jsonOut {
		cfg.quiet = true // stdout must stay valid JSON; logs go to stderr
	}

	if cfg.queue <= 0 {
		return cfg, fmt.Errorf("-queue must be > 0")
	}
	if cfg.window <= 0 {
		return cfg, fmt.Errorf("-window must be > 0")
	}
	return cfg, nil
}

func main() {
	// By default the Go runtime kills the process on a write to a closed pipe
	// on stdout or stderr. Ignored, the write returns EPIPE instead and the
	// normal shutdown path runs, final counters included.
	signal.Ignore(syscall.SIGPIPE)

	cfg, err := parseFlags()
	if err == nil && cfg.version {
		fmt.Println("heimdall", version.String())
		return
	}
	if err == nil {
		if cfg.verbose {
			slog.SetLogLoggerLevel(slog.LevelDebug)
		}
		err = run(cfg)
	}
	if err != nil {
		slog.Error("heimdall", "err", err)
		os.Exit(1)
	}
}

func run(cfg config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Validated before touching the kernel: a bad flag loads nothing.
	an, err := pipeline.NewAnalyzer(cfg.analyzer, time.Now())
	if err != nil {
		return err
	}

	p, err := probe.Load()
	if err != nil {
		return err
	}
	defer func() {
		if err := p.Close(); err != nil {
			slog.Error("detach", "err", err)
		}
	}()

	an.SetTainter(p)

	rd, err := ringbuf.NewReader(p.Events())
	if err != nil {
		return fmt.Errorf("ringbuf reader: %w", err)
	}
	// Close unblocks ReadInto. Only one close takes effect, whoever comes first
	// (signal, stdout error or defer); its error is always reported by the defer.
	closeReader := sync.OnceValue(rd.Close)
	defer func() {
		if err := closeReader(); err != nil {
			slog.Error("close ringbuf reader", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		closeReader()
	}()

	events := make(chan pipeline.Event, cfg.queue)
	src := pipeline.NewSource(rd, events)
	srcErr := make(chan error, 1)
	go func() { srcErr <- src.Run() }()

	slog.Info("probes attached: sched_process_{fork,exit,exec}, sock/inet_sock_set_state (Ctrl+C to exit)",
		"window", cfg.window, "learn", cfg.analyzer.Learn, "z", cfg.analyzer.Baseline.Threshold)

	// bufio.Writer keeps the first write error: we detect it on every Flush.
	w := bufio.NewWriterSize(os.Stdout, 64<<10)
	flush := time.NewTicker(200 * time.Millisecond)
	defer flush.Stop()
	window := time.NewTicker(cfg.window)
	defer window.Stop()

	var alerts uint64
	enc := json.NewEncoder(w)
	var encodeErrors uint64
	emit := func(a pipeline.Alert) {
		alerts++
		if cfg.jsonOut {
			// Write errors stay in the bufio.Writer (detected on Flush); only
			// serialization errors arrive here, counted and never fatal.
			if err := enc.Encode(&a); err != nil {
				encodeErrors++
			}
			return
		}
		writeAlert(w, &a)
	}
	learning := an.Learning(time.Now())
	var lastEvicted uint64
	var lastLoss lossCounters

	var outErr error
	if !cfg.quiet {
		fmt.Fprintf(w, "%-12s %-7s %-7s %-7s %-6s %-16s %-16s %s\n", "TIME(s)", "TYPE", "PID", "PPID", "UID", "PARENT", "COMM", "TARGET")
	}
loop:
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				break loop
			}
			if !cfg.quiet {
				printEvent(w, &ev)
			}
			an.Observe(&ev, time.Now(), emit)
		case now := <-window.C:
			st := an.CloseWindow(now, emit)
			slog.Debug("window", "events", st.Events, "keys", st.Keys, "tracked", st.Tracked,
				"recent", st.Recent, "overflow", st.Overflowed, "evicted", st.Evicted, "taint_errors", st.TaintErrors)
			if st.Evicted > lastEvicted {
				// Not a debug detail: evictions mean the novelty sets are full,
				// possibly because someone is flooding them.
				slog.Warn("novelty sets full: oldest entries evicted, they will alert again if seen",
					"evicted_in_window", st.Evicted-lastEvicted, "evicted_total", st.Evicted, "max_novel", cfg.analyzer.MaxNovel)
				lastEvicted = st.Evicted
			}
			// Lost events and marks are blind spots: report them while they
			// happen, not only at shutdown.
			loss := lossCounters{userDrops: src.Stats.Dropped.Load(), overflow: st.Overflowed, taint: st.TaintErrors}
			if n, err := p.KernelDrops(); err == nil {
				loss.kernelDrops = n
			}
			if n, err := p.KernelTaintErrors(); err == nil {
				loss.taint += n
			}
			if loss != lastLoss {
				slog.Warn("sensor is losing data (totals)", "dropped_userspace", loss.userDrops,
					"dropped_kernel", loss.kernelDrops, "overflow", loss.overflow, "taint_errors", loss.taint)
				lastLoss = loss
			}
			if learning && !an.Learning(now) {
				learning = false
				slog.Info("learning complete: new binaries, lineages and ports now raise alerts")
			}
		case <-flush.C:
			if err := w.Flush(); err != nil {
				// stdout not writable (e.g. closed pipe): start a clean shutdown.
				outErr = fmt.Errorf("write stdout: %w", err)
				stop()
				closeReader()
				for range events { // drain until Source closes the channel
				}
				break loop
			}
		}
	}
	if err := w.Flush(); err != nil && outErr == nil {
		outErr = fmt.Errorf("write stdout: %w", err)
	}

	kdrops, kerr := p.KernelDrops()
	if kerr != nil {
		slog.Warn("kernel drops", "err", kerr)
	}
	ktaint, terr := p.KernelTaintErrors()
	if terr != nil {
		slog.Warn("kernel taint errors", "err", terr)
	}
	slog.Info("detached",
		"received", src.Stats.Received.Load(),
		"dropped_userspace", src.Stats.Dropped.Load(),
		"dropped_kernel", kdrops,
		"malformed", src.Stats.Malformed.Load(),
		"alerts", alerts,
		"json_encode_errors", encodeErrors,
		"taint_errors_user", an.TaintErrors(),
		"taint_errors_kernel", ktaint)

	return errors.Join(outErr, <-srcErr)
}

// lossCounters are the totals of everything the sensor failed to observe.
type lossCounters struct{ userDrops, kernelDrops, overflow, taint uint64 }

// Text mode prints strings chosen by the watched processes (file names, comm):
// every one goes through textsafe, so that a newline cannot forge an ALERT
// line and escape sequences cannot rewrite the screen. JSON mode needs no
// escaping: encoding/json escapes control characters itself.

// writeAlert writes one alert line; write errors stay in the bufio.Writer and
// are detected on the next Flush.
func writeAlert(w io.Writer, a *pipeline.Alert) {
	fmt.Fprintf(w, "ALERT %-13s score=%-5.1f %s\n", a.Kind, a.Score, textsafe.Line(a.Message))
}

// printEvent writes one line per event; write errors stay in the
// bufio.Writer and are detected on the next Flush.
func printEvent(w io.Writer, ev *pipeline.Event) {
	switch ev.Kind {
	case probe.EventExec:
		e := &ev.Exec
		fmt.Fprintf(w, "%-12.6f %-7s %-7d %-7d %-6d %-16s %-16s %s\n",
			float64(e.TsNs)/1e9, "exec", e.Pid, e.Ppid, e.Uid,
			textsafe.Line(pipeline.CString(e.Pcomm[:])), textsafe.Line(pipeline.CString(e.Comm[:])),
			textsafe.Line(pipeline.CString(e.Filename[:])))
	case probe.EventConnect:
		c := &ev.Connect
		fmt.Fprintf(w, "%-12.6f %-7s %-7d %-7s %-6d %-16s %-16s %s\n",
			float64(c.TsNs)/1e9, "connect", c.Pid, "-", c.Uid,
			"-", textsafe.Line(pipeline.CString(c.Comm[:])), pipeline.DestString(c))
	}
}
