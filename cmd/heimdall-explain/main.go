// Command heimdall-explain: the cold path. It reads the JSON alerts of
// `heimdall -json`, groups them by process chain and writes a diagnosis for
// every chain above the threshold.
//
//	sudo ./bin/heimdall -json | ./bin/heimdall-explain -backend agent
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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
	"github.com/NickNaso/heimdall/internal/alert"
	"github.com/NickNaso/heimdall/internal/textsafe"
	"github.com/NickNaso/heimdall/internal/version"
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
	version   bool

	// agent backend
	agent       explain.AgentConfig
	apiKeyEnv   string
	tools       string
	toolOutput  string
	knownHashes string
}

func parseFlags() (config, error) {
	cfg := config{collector: explain.DefaultCollectorConfig(), agent: explain.DefaultAgentConfig()}
	flag.StringVar(&cfg.in, "in", "-", "file of JSON-line alerts (- = stdin)")
	flag.StringVar(&cfg.backend, "backend", "offline", "offline (rules), ollama (local LLM, static prompt) or agent (LLM with read-only tools)")
	flag.StringVar(&cfg.ollamaURL, "ollama-url", "http://127.0.0.1:11434", "Ollama API address (ollama backend)")
	flag.StringVar(&cfg.model, "model", "qwen2.5:7b", "model (ollama and agent backends)")
	flag.StringVar(&cfg.agent.BaseURL, "base-url", cfg.agent.BaseURL, "OpenAI-compatible endpoint (agent backend)")
	flag.StringVar(&cfg.apiKeyEnv, "api-key-env", "", "name of the environment variable holding the API key (agent backend); the key never goes on the command line")
	flag.StringVar(&cfg.tools, "tools", strings.Join(explain.ToolNames, ","), "tools the agent may call, comma-separated (empty = none)")
	flag.StringVar(&cfg.toolOutput, "tool-output", string(explain.StyleDigest), "how tool results reach the model: digest (fixed-schema facts) or raw (key=value text)")
	flag.BoolVar(&cfg.agent.Reflect, "reflect", false, "after every round of tool calls, make the model state in one line what each result tells it (one extra request per round)")
	flag.StringVar(&cfg.knownHashes, "known-hashes", "", "file of known-good SHA-256 in sha256sum format (e.g. sha256sum /usr/bin/* > known.txt); file_info then says whether a hash is known")
	flag.IntVar(&cfg.agent.MaxSteps, "max-steps", cfg.agent.MaxSteps, "maximum model requests per chain (agent backend)")
	flag.DurationVar(&cfg.agent.ToolTimeout, "tool-timeout", cfg.agent.ToolTimeout, "time limit for a single tool execution")
	flag.DurationVar(&cfg.timeout, "timeout", 2*time.Minute, "time limit for one diagnosis")
	flag.BoolVar(&cfg.fallback, "fallback", true, "if the model fails, print the offline report instead")
	flag.IntVar(&cfg.queue, "queue", 1024, "alerts waiting to be grouped (beyond it: dropped and counted)")
	flag.DurationVar(&cfg.collector.Settle, "settle", cfg.collector.Settle, "quiet time after a chain's last alert before it is closed")
	flag.Float64Var(&cfg.collector.MinScore, "min-score", cfg.collector.MinScore, "minimum highest score for a chain to be explained")
	flag.BoolVar(&cfg.version, "version", false, "print the version and exit")
	flag.Parse()
	if cfg.version {
		return cfg, nil
	}

	switch {
	case cfg.backend != "offline" && cfg.backend != "ollama" && cfg.backend != "agent":
		return cfg, fmt.Errorf("-backend %q not supported (offline, ollama, agent)", cfg.backend)
	case cfg.queue <= 0:
		return cfg, fmt.Errorf("-queue must be > 0")
	case cfg.timeout <= 0:
		return cfg, fmt.Errorf("-timeout must be > 0")
	case cfg.collector.Settle < 0:
		return cfg, fmt.Errorf("-settle cannot be negative")
	}
	return cfg, nil
}

func main() {
	cfg, err := parseFlags()
	if err == nil && cfg.version {
		fmt.Println("heimdall-explain", version.String())
		return
	}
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
			return fmt.Errorf("opening input: %w", err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				slog.Warn("closing input", "file", cfg.in, "err", err)
			}
		}()
		in = f
	}

	exp, err := newExplainer(cfg)
	if err != nil {
		return err
	}
	slog.Info("cold path started", "backend", exp.Name(), "settle", cfg.collector.Settle, "min_score", cfg.collector.MinScore)

	var cnt counters

	// The reader never blocks on grouping: the pipe from heimdall keeps
	// draining and the hot path never feels backpressure from the cold path.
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

	// A single diagnosis worker: a slow LLM queues chains instead of
	// multiplying requests; beyond the queue, chains are dropped and counted.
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
				stop() // stdout not writable: no point in going on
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
	// End of input: chains still open are explained anyway. On an explicit
	// stop (signal) we exit without new diagnoses.
	if ctx.Err() == nil {
		enqueue(col.Drain())
	}
	close(jobs)
	wg.Wait()

	slog.Info("cold path finished",
		"explained", cnt.explained.Load(), "model_errors", cnt.modelErrors.Load(),
		"malformed", cnt.malformed.Load(), "dropped_alerts", cnt.droppedAlerts.Load()+col.Dropped(),
		"dropped_chains", cnt.droppedChains.Load(), "ignored_rate_spikes", col.Ignored())
	if inputErr != nil {
		inputErr = fmt.Errorf("reading input: %w", inputErr)
	}
	return errors.Join(inputErr, outErr)
}

func newExplainer(cfg config) (explain.Explainer, error) {
	switch cfg.backend {
	case "ollama":
		return explain.NewOllama(cfg.ollamaURL, cfg.model, cfg.timeout), nil
	case "agent":
		ac := cfg.agent
		ac.Model, ac.HTTPTimeout = cfg.model, cfg.timeout
		if cfg.apiKeyEnv != "" {
			key, ok := os.LookupEnv(cfg.apiKeyEnv)
			if !ok || key == "" {
				return nil, fmt.Errorf("-api-key-env: variable %s is not set", cfg.apiKeyEnv)
			}
			ac.APIKey = key
		}
		style, err := explain.ParseToolStyle(cfg.toolOutput)
		if err != nil {
			return nil, fmt.Errorf("-tool-output: %w", err)
		}
		opts := explain.ToolOptions{Style: style}
		if cfg.knownHashes != "" {
			if opts.KnownHashes, err = loadKnownHashes(cfg.knownHashes); err != nil {
				return nil, fmt.Errorf("-known-hashes: %w", err)
			}
		}
		tools, err := explain.NewTools(strings.Split(cfg.tools, ","), opts)
		if err != nil {
			return nil, fmt.Errorf("-tools: %w", err)
		}
		return explain.NewAgent(ac, tools)
	default:
		return explain.NewOffline(), nil
	}
}

func loadKnownHashes(name string) (k explain.KnownHashes, err error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			k, err = nil, cerr
		}
	}()
	return explain.LoadKnownHashes(f)
}

// report asks for the diagnosis and writes it to stdout. It returns only
// write errors: a model error is counted and, if enabled, replaced by the
// offline report.
// indentBody prefixes every line of a report body with "| ".
func indentBody(s string) string {
	s = strings.TrimRight(s, "\n")
	return "| " + strings.ReplaceAll(s, "\n", "\n| ")
}

func report(ctx context.Context, cfg config, exp, offline explain.Explainer, ch explain.Chain, cnt *counters) error {
	if ctx.Err() != nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	source := exp.Name()
	var text string
	var err error
	if ag, ok := exp.(*explain.Agent); ok {
		var trace explain.AgentTrace
		text, trace, err = ag.Investigate(rctx, ch)
		slog.Info("agent investigation", "chain", ch.ID, "steps", trace.Steps, "requests", trace.Requests, "tool_calls", trace.ToolCalls)
	} else {
		text, err = exp.Explain(rctx, ch)
	}
	if err != nil {
		cnt.modelErrors.Add(1)
		slog.Warn("model diagnosis failed", "chain", ch.ID, "backend", exp.Name(), "err", err)
		if !cfg.fallback {
			return nil
		}
		if text, err = offline.Explain(ctx, ch); err != nil {
			slog.Warn("offline report failed", "chain", ch.ID, "err", err)
			return nil
		}
		source = offline.Name() + " (fallback)"
	} else if exp.Name() != offline.Name() {
		text = explain.ModelOutputWarning + "\n" + text
	}
	cnt.explained.Add(1)
	// The report may quote observed data, and a model can echo the escape
	// sequences it read: escape everything except line breaks and tabs before
	// it reaches the terminal. The body is also indented, so that no line of
	// it can pass for a "=== Chain" header or another program's line.
	_, werr := fmt.Fprintf(os.Stdout, "=== Chain pid %d · severity %s · score %.1f · %d alerts · %s ===\n%s\n\n",
		ch.ID, explain.Severity(ch.MaxScore), ch.MaxScore, len(ch.Alerts), source, indentBody(textsafe.Text(text)))
	if werr != nil {
		return fmt.Errorf("writing stdout: %w", werr)
	}
	return nil
}
