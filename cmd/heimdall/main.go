//go:build linux

// Comando heimdall: exec -> ringbuf -> finestre temporali -> baseline -> alert.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/NickNaso/heimdall/internal/pipeline"
	"github.com/NickNaso/heimdall/internal/probe"
)

type config struct {
	queue    int
	window   time.Duration
	quiet    bool
	jsonOut  bool
	verbose  bool
	analyzer pipeline.AnalyzerConfig
}

func parseFlags() (config, error) {
	cfg := config{analyzer: pipeline.DefaultAnalyzerConfig()}
	flag.IntVar(&cfg.queue, "queue", 4096, "capacità del canale eventi (backpressure)")
	flag.DurationVar(&cfg.window, "window", 10*time.Second, "durata della finestra di aggregazione")
	flag.DurationVar(&cfg.analyzer.Learn, "learn", cfg.analyzer.Learn, "periodo iniziale di apprendimento di binari e discendenze")
	flag.Float64Var(&cfg.analyzer.Baseline.Threshold, "z", cfg.analyzer.Baseline.Threshold, "z-score minimo per un rate_spike")
	flag.Float64Var(&cfg.analyzer.Baseline.Alpha, "alpha", cfg.analyzer.Baseline.Alpha, "peso EWMA per finestra, in (0,1]")
	flag.Uint64Var(&cfg.analyzer.Baseline.Warmup, "warmup", cfg.analyzer.Baseline.Warmup, "finestre minime prima che una chiave possa generare picchi")
	flag.DurationVar(&cfg.analyzer.Correlate, "correlate", cfg.analyzer.Correlate, "per quanto una novel_exec resta correlabile con le connessioni dello stesso processo")
	flag.BoolVar(&cfg.quiet, "quiet", false, "non stampare ogni evento, solo gli alert")
	flag.BoolVar(&cfg.jsonOut, "json", false, "stdout: solo alert, uno per riga in JSON (per heimdall-explain); implica -quiet")
	flag.BoolVar(&cfg.verbose, "v", false, "log di debug (statistiche di ogni finestra)")
	flag.Parse()

	if cfg.jsonOut {
		cfg.quiet = true // stdout deve restare JSON valido; i log vanno su stderr
	}

	if cfg.queue <= 0 {
		return cfg, fmt.Errorf("-queue deve essere > 0")
	}
	if cfg.window <= 0 {
		return cfg, fmt.Errorf("-window deve essere > 0")
	}
	return cfg, nil
}

func main() {
	cfg, err := parseFlags()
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

	// Validata prima di toccare il kernel: un flag sbagliato non carica nulla.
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
	// Close sblocca ReadInto. Una sola chiusura effettiva, chiunque arrivi prima
	// (signal, errore stdout o defer); l'errore viene sempre riportato dal defer.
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

	slog.Info("probe attached: sched_process_{fork,exit,exec}, sock/inet_sock_set_state (Ctrl+C per uscire)",
		"window", cfg.window, "learn", cfg.analyzer.Learn, "z", cfg.analyzer.Baseline.Threshold)

	// bufio.Writer conserva il primo errore di scrittura: lo rileviamo su ogni Flush.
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
			// Gli errori di scrittura restano nel bufio.Writer (rilevati al Flush);
			// qui arrivano solo errori di serializzazione, contati e mai fatali.
			if err := enc.Encode(&a); err != nil {
				encodeErrors++
			}
			return
		}
		fmt.Fprintf(w, "ALERT %-13s score=%-5.1f %s\n", a.Kind, a.Score, a.Message)
	}
	learning := an.Learning(time.Now())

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
				"recent", st.Recent, "overflow", st.Overflowed, "taint_errors", st.TaintErrors)
			if learning && !an.Learning(now) {
				learning = false
				slog.Info("apprendimento concluso: da ora binari e discendenze nuove generano alert")
			}
		case <-flush.C:
			if err := w.Flush(); err != nil {
				// stdout non scrivibile (es. pipe chiusa): avvia lo shutdown pulito.
				outErr = fmt.Errorf("write stdout: %w", err)
				stop()
				closeReader()
				for range events { // drena finché Source chiude il canale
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

// printEvent scrive una riga per evento; gli errori di scrittura restano nel
// bufio.Writer e vengono rilevati al Flush successivo.
func printEvent(w *bufio.Writer, ev *pipeline.Event) {
	switch ev.Kind {
	case probe.EventExec:
		e := &ev.Exec
		fmt.Fprintf(w, "%-12.6f %-7s %-7d %-7d %-6d %-16s %-16s %s\n",
			float64(e.TsNs)/1e9, "exec", e.Pid, e.Ppid, e.Uid,
			pipeline.CString(e.Pcomm[:]), pipeline.CString(e.Comm[:]), pipeline.CString(e.Filename[:]))
	case probe.EventConnect:
		c := &ev.Connect
		fmt.Fprintf(w, "%-12.6f %-7s %-7d %-7s %-6d %-16s %-16s %s\n",
			float64(c.TsNs)/1e9, "connect", c.Pid, "-", c.Uid,
			"-", pipeline.CString(c.Comm[:]), pipeline.DestString(c))
	}
}
