// Comando heimdall-explain: cold path. Legge gli alert JSON di `heimdall -json`,
// li raggruppa per catena di processi e scrive una diagnosi per ogni catena
// sopra soglia.
//
//	sudo ./bin/heimdall -json | ./bin/heimdall-explain -backend ollama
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
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
	"github.com/NickNaso/heimdall/internal/alert"
)

type config struct {
	in        string
	backend   string
	ollamaURL string
	model     string
	timeout   time.Duration
	fallback  bool
	queue     int
	collector explain.CollectorConfig
}

func parseFlags() (config, error) {
	cfg := config{collector: explain.DefaultCollectorConfig()}
	flag.StringVar(&cfg.in, "in", "-", "file di alert JSON lines (- = stdin)")
	flag.StringVar(&cfg.backend, "backend", "offline", "offline (regole, nessun modello) oppure ollama (LLM locale)")
	flag.StringVar(&cfg.ollamaURL, "ollama-url", "http://127.0.0.1:11434", "indirizzo dell'API Ollama")
	flag.StringVar(&cfg.model, "model", "llama3.2:3b", "modello Ollama")
	flag.DurationVar(&cfg.timeout, "timeout", 2*time.Minute, "tempo massimo per una diagnosi")
	flag.BoolVar(&cfg.fallback, "fallback", true, "se il modello fallisce, stampa comunque il report offline")
	flag.IntVar(&cfg.queue, "queue", 1024, "alert in attesa di essere raggruppati (oltre: scartati e contati)")
	flag.DurationVar(&cfg.collector.Settle, "settle", cfg.collector.Settle, "silenzio dopo l'ultimo alert prima di chiudere una catena")
	flag.Float64Var(&cfg.collector.MinScore, "min-score", cfg.collector.MinScore, "punteggio massimo minimo per spiegare una catena")
	flag.Parse()

	switch {
	case cfg.backend != "offline" && cfg.backend != "ollama":
		return cfg, fmt.Errorf("-backend %q non supportato (offline, ollama)", cfg.backend)
	case cfg.queue <= 0:
		return cfg, fmt.Errorf("-queue deve essere > 0")
	case cfg.timeout <= 0:
		return cfg, fmt.Errorf("-timeout deve essere > 0")
	case cfg.collector.Settle < 0:
		return cfg, fmt.Errorf("-settle non può essere negativo")
	}
	return cfg, nil
}

func main() {
	cfg, err := parseFlags()
	if err == nil {
		err = run(cfg)
	}
	if err != nil {
		slog.Error("heimdall-explain", "err", err)
		os.Exit(1)
	}
}

type counters struct {
	malformed     atomic.Uint64
	droppedAlerts atomic.Uint64
	droppedChains atomic.Uint64
	explained     atomic.Uint64
	modelErrors   atomic.Uint64
}

func run(cfg config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	in := io.Reader(os.Stdin)
	if cfg.in != "-" {
		f, err := os.Open(cfg.in)
		if err != nil {
			return fmt.Errorf("apertura input: %w", err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				slog.Warn("chiusura input", "file", cfg.in, "err", err)
			}
		}()
		in = f
	}

	var exp explain.Explainer = explain.NewOffline()
	if cfg.backend == "ollama" {
		exp = explain.NewOllama(cfg.ollamaURL, cfg.model, cfg.timeout)
	}
	slog.Info("cold path avviato", "backend", exp.Name(), "settle", cfg.collector.Settle, "min_score", cfg.collector.MinScore)

	var cnt counters

	// Il lettore non si blocca mai sul raggruppamento: così la pipe da heimdall
	// resta drenata e l'hot path non subisce backpressure dal cold path.
	alerts := make(chan alert.Alert, cfg.queue)
	readErr := make(chan error, 1)
	go func() {
		defer close(alerts)
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var a alert.Alert
			if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
				cnt.malformed.Add(1)
				continue
			}
			select {
			case alerts <- a:
			default:
				cnt.droppedAlerts.Add(1)
			}
		}
		readErr <- sc.Err()
	}()

	// Un solo worker per le diagnosi: un LLM lento accoda le catene invece di
	// moltiplicare le richieste; oltre la coda le catene vengono scartate e contate.
	jobs := make(chan explain.Chain, 64)
	var wg sync.WaitGroup
	var outErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		offline := explain.NewOffline()
		for ch := range jobs {
			if err := report(ctx, cfg, exp, offline, ch, &cnt); err != nil && outErr == nil {
				outErr = err
				stop() // stdout non scrivibile: inutile continuare
			}
		}
	}()

	enqueue := func(chains []explain.Chain) {
		for _, ch := range chains {
			select {
			case jobs <- ch:
			default:
				cnt.droppedChains.Add(1)
			}
		}
	}

	col := explain.NewCollector(cfg.collector)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	var inputErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case a, ok := <-alerts:
			if !ok {
				inputErr = <-readErr
				break loop
			}
			col.Add(a, time.Now())
		case now := <-tick.C:
			enqueue(col.Ready(now))
		}
	}
	// Fine input: le catene ancora aperte vengono spiegate comunque. Su
	// arresto esplicito (segnale) si esce senza nuove diagnosi.
	if ctx.Err() == nil {
		enqueue(col.Drain())
	}
	close(jobs)
	wg.Wait()

	slog.Info("cold path terminato",
		"explained", cnt.explained.Load(), "model_errors", cnt.modelErrors.Load(),
		"malformed", cnt.malformed.Load(), "dropped_alerts", cnt.droppedAlerts.Load()+col.Dropped(),
		"dropped_chains", cnt.droppedChains.Load(), "ignored_rate_spikes", col.Ignored())
	if inputErr != nil {
		inputErr = fmt.Errorf("lettura input: %w", inputErr)
	}
	return errors.Join(inputErr, outErr)
}

// report chiede la diagnosi e la scrive su stdout. Restituisce solo errori di
// scrittura: un errore del modello viene contato e, se previsto, sostituito dal
// report offline.
func report(ctx context.Context, cfg config, exp, offline explain.Explainer, ch explain.Chain, cnt *counters) error {
	if ctx.Err() != nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	source := exp.Name()
	text, err := exp.Explain(rctx, ch)
	if err != nil {
		cnt.modelErrors.Add(1)
		slog.Warn("diagnosi del modello fallita", "chain", ch.ID, "backend", exp.Name(), "err", err)
		if !cfg.fallback {
			return nil
		}
		if text, err = offline.Explain(ctx, ch); err != nil {
			slog.Warn("report offline fallito", "chain", ch.ID, "err", err)
			return nil
		}
		source = offline.Name() + " (ripiego)"
	}
	cnt.explained.Add(1)
	_, werr := fmt.Fprintf(os.Stdout, "=== Catena pid %d · gravità %s · punteggio %.1f · %d alert · %s ===\n%s\n\n",
		ch.ID, explain.Severity(ch.MaxScore), ch.MaxScore, len(ch.Alerts), source, text)
	if werr != nil {
		return fmt.Errorf("scrittura stdout: %w", werr)
	}
	return nil
}
