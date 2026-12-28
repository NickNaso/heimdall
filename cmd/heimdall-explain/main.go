// SPDX-License-Identifier: Apache-2.0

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
	request   time.Duration
	fallback  bool
	queue     int
	collector explain.CollectorConfig
	version   bool

	// agent backend
	agent     explain.AgentConfig
	apiKeyEnv string
	tools     string
}

func parseFlags() (config, error) {
	cfg := config{collector: explain.DefaultCollectorConfig(), agent: explain.DefaultAgentConfig()}
	flag.StringVar(&cfg.in, "in", "-", "file of JSON-line alerts (- = stdin)")
	flag.StringVar(&cfg.backend, "backend", "offline", "offline (rules) or agent (LLM with read-only tools)")
	flag.StringVar(&cfg.ollamaURL, "ollama-url", "http://127.0.0.1:11434", "deprecated: use -base-url <address>/v1")
	flag.StringVar(&cfg.model, "model", "qwen2.5:7b", "model (agent backend)")
	flag.StringVar(&cfg.agent.BaseURL, "base-url", cfg.agent.BaseURL, "OpenAI-compatible endpoint (agent backend)")
	flag.StringVar(&cfg.apiKeyEnv, "api-key-env", "", "name of the environment variable holding the API key (agent backend); the key never goes on the command line")
	flag.StringVar(&cfg.tools, "tools", strings.Join(explain.ToolNames, ","), "tools the agent may call, comma-separated (empty = none)")
	flag.IntVar(&cfg.agent.MaxSteps, "max-steps", cfg.agent.MaxSteps, "maximum model requests per chain (agent backend)")
	flag.DurationVar(&cfg.agent.ToolTimeout, "tool-timeout", cfg.agent.ToolTimeout, "time limit for a single tool execution")
	flag.DurationVar(&cfg.timeout, "timeout", 5*time.Minute, "time limit for one diagnosis")
	flag.DurationVar(&cfg.request, "request-timeout", 0, "time limit for one model request (0 = same as -timeout)")
	flag.BoolVar(&cfg.fallback, "fallback", true, "if the model fails, print the offline report instead")
	flag.IntVar(&cfg.queue, "queue", 1024, "alerts waiting to be grouped (beyond it: dropped and counted)")
	flag.DurationVar(&cfg.collector.Settle, "settle", cfg.collector.Settle, "quiet time after a chain's last alert before it is closed")
	flag.Float64Var(&cfg.collector.MinScore, "min-score", cfg.collector.MinScore, "minimum highest score for a chain to be explained")
	flag.BoolVar(&cfg.version, "version", false, "print the version and exit")
	flag.Parse()
	if cfg.version {
		return cfg, nil
	}

	// The ollama backend was the agent without tools: kept as an alias.
	if cfg.backend == "ollama" {
		slog.Warn("-backend ollama is deprecated: use -backend agent -tools \"\"")
		cfg.backend, cfg.tools = "agent", ""
		cfg.agent.BaseURL = strings.TrimRight(cfg.ollamaURL, "/") + "/v1"
	}
	if cfg.request == 0 {
		cfg.request = cfg.timeout
	}
	cfg.collector.Remember = max(cfg.collector.Remember, cfg.collector.Settle)

	switch {
	case cfg.backend != "offline" && cfg.backend != "agent":
		return cfg, fmt.Errorf("-backend %q not supported (offline, agent)", cfg.backend)
	case cfg.queue <= 0:
		return cfg, fmt.Errorf("-queue must be > 0")
	case cfg.timeout <= 0 || cfg.request <= 0:
		return cfg, fmt.Errorf("-timeout and -request-timeout must be > 0")
	case cfg.collector.Settle < 0:
		return cfg, fmt.Errorf("-settle cannot be negative")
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

// maxPending bounds the closed chains waiting for a diagnosis.
const maxPending = 1024

// jobQueue holds the closed chains waiting for the worker, so that a burst of
// them is not lost while a diagnosis runs. sensor_degraded reports go first and
// have room of their own: each is raised only once, so a queue full of chains
// must not cost one.
type jobQueue struct {
	degraded, chains []explain.Chain
	lossless         bool // the input waits while the queue is full: nothing is dropped
}

// push queues the closed chains and returns how many found no room.
func (q *jobQueue) push(closed []explain.Chain) (dropped int) {
	for _, ch := range closed {
		dst := &q.chains
		if ch.ID == 0 {
			dst = &q.degraded
		}
		if len(*dst) >= maxPending && !q.lossless {
			dropped++
			continue
		}
		*dst = append(*dst, ch)
	}
	return dropped
}

func (q *jobQueue) full() bool { return len(q.degraded)+len(q.chains) >= maxPending }

// next returns the queue to serve first, nil when there is nothing to do.
func (q *jobQueue) next() *[]explain.Chain {
	switch {
	case len(q.degraded) > 0:
		return &q.degraded
	case len(q.chains) > 0:
		return &q.chains
	}
	return nil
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
	// A saved file has no sensor to hold back: it is read without dropping.
	fromFile := false
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil {
			fromFile = fi.Mode().IsRegular()
		}
	}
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
			// sensor_degraded is raised only once, so it waits too: only for the
			// grouping loop, which never waits for a diagnosis.
			if fromFile || a.Kind == alert.SensorDegraded {
				select {
				case alerts <- a:
				case <-ctx.Done():
				}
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
	// multiplying requests; beyond maxPending, chains are dropped and counted.
	jobs := make(chan explain.Chain)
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

	col := explain.NewCollector(cfg.collector)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	pending := jobQueue{lossless: fromFile}
	enqueue := func(closed []explain.Chain) {
		cnt.droppedChains.Add(uint64(pending.push(closed)))
	}

	var inputErr error
loop:
	for {
		var send chan<- explain.Chain // nil, never ready, with nothing pending
		var next explain.Chain
		queue := pending.next()
		if queue != nil {
			send, next = jobs, (*queue)[0]
		}
		recv := alerts
		if fromFile && pending.full() {
			recv = nil // a file can wait for the diagnoses
		}
		select {
		case <-ctx.Done():
			break loop
		case send <- next:
			*queue = (*queue)[1:]
		case a, ok := <-recv:
			if !ok {
				inputErr = <-readErr
				break loop
			}
			if fromFile {
				enqueue(col.MakeRoom(a))
			}
			col.Add(a, time.Now())
		case now := <-tick.C:
			// How fast a file is read says nothing about when its chains went
			// quiet: they close at the end, or to make room.
			if !fromFile {
				enqueue(col.Ready(now))
			}
		}
	}
	// End of input: chains still open are explained anyway. On an explicit
	// stop (signal) we exit without new diagnoses.
	if ctx.Err() == nil {
		enqueue(col.Drain())
	drain:
		for queue := pending.next(); queue != nil; queue = pending.next() {
			select {
			case jobs <- (*queue)[0]:
				*queue = (*queue)[1:]
			case <-ctx.Done():
				break drain
			}
		}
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
	case "agent":
		ac := cfg.agent
		ac.Model, ac.HTTPTimeout = cfg.model, cfg.request
		if cfg.apiKeyEnv != "" {
			key, ok := os.LookupEnv(cfg.apiKeyEnv)
			if !ok || key == "" {
				return nil, fmt.Errorf("-api-key-env: variable %s is not set", cfg.apiKeyEnv)
			}
			ac.APIKey = key
		}
		tools, err := explain.ToolsByName(strings.Split(cfg.tools, ","))
		if err != nil {
			return nil, fmt.Errorf("-tools: %w", err)
		}
		return explain.NewAgent(ac, tools)
	default:
		return explain.NewOffline(), nil
	}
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
	if ag, ok := exp.(*explain.Agent); ok && ch.ID != 0 {
		var trace explain.AgentTrace
		text, trace, err = ag.Investigate(rctx, ch)
		slog.Info("agent investigation", "chain", ch.ID, "steps", trace.Steps, "tool_calls", trace.ToolCalls)
	} else if ch.ID != 0 {
		text, err = exp.Explain(rctx, ch)
	} else {
		// The sensor's own state is not something to ask a model about.
		exp = offline
		source = offline.Name()
		text, err = offline.Explain(ctx, ch)
	}
	if err != nil {
		cnt.modelErrors.Add(1)
		var te interface{ Timeout() bool }
		if errors.Is(rctx.Err(), context.DeadlineExceeded) || (errors.As(err, &te) && te.Timeout()) {
			slog.Warn("model diagnosis timed out: raise -timeout or -request-timeout", "chain", ch.ID, "timeout", cfg.timeout, "request_timeout", cfg.request)
		}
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
	title := fmt.Sprintf("Chain pid %d", ch.ID)
	switch {
	case ch.ID == 0:
		title = "Sensor degraded"
	case ch.FollowUp:
		title += " (follow-up)"
	}
	_, werr := fmt.Fprintf(os.Stdout, "=== %s · severity %s · score %.1f · %d alerts · %s ===\n%s\n\n",
		title, explain.Severity(ch.MaxScore), ch.MaxScore, len(ch.Alerts), source, indentBody(textsafe.Text(text)))
	if werr != nil {
		return fmt.Errorf("writing stdout: %w", werr)
	}
	return nil
}
