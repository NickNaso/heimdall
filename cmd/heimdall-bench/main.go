// Command heimdall-bench measures the cold path's diagnoses on recorded
// chains: every case freezes what the tools observe, and every answer is
// scored automatically (severity, running state, hash cited, no hallucinated
// identifiers), with its latency.
//
//	heimdall-bench -style raw -label raw -out raw.jsonl
//	heimdall-bench -style digest -reflect -label digest+reflect -out digest.jsonl
//	heimdall-bench -summarize raw.jsonl digest.jsonl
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
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
	"github.com/NickNaso/heimdall/internal/ai/explain/bench"
)

func main() {
	if err := run(); err != nil {
		slog.Error("heimdall-bench", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := bench.Config{Agent: explain.DefaultAgentConfig()}
	var (
		casesDir  string
		style     string
		tools     string
		filter    string
		out       string
		apiKeyEnv string
		runs      int
		summarize bool
	)
	flag.StringVar(&casesDir, "cases", "internal/ai/explain/bench/testdata", "directory of *.json cases")
	flag.StringVar(&cfg.Backend, "backend", "agent", "agent or offline")
	flag.StringVar(&cfg.Label, "label", "", "name of this configuration in the reports (default: style, plus +reflect)")
	flag.StringVar(&cfg.Agent.BaseURL, "base-url", cfg.Agent.BaseURL, "OpenAI-compatible endpoint")
	flag.StringVar(&cfg.Agent.Model, "model", cfg.Agent.Model, "model")
	flag.StringVar(&apiKeyEnv, "api-key-env", "", "name of the environment variable holding the API key")
	flag.StringVar(&style, "style", string(explain.StyleDigest), "tool output style: raw or digest")
	flag.BoolVar(&cfg.Agent.Reflect, "reflect", false, "force a one-line takeaway per tool result after every round")
	flag.StringVar(&tools, "tools", strings.Join(explain.ToolNames, ","), "tools the agent may call")
	flag.IntVar(&cfg.Agent.MaxSteps, "max-steps", cfg.Agent.MaxSteps, "maximum tool-capable model requests per case")
	flag.DurationVar(&cfg.Timeout, "timeout", 15*time.Minute, "time limit for one diagnosis")
	flag.IntVar(&runs, "runs", 1, "runs per case")
	flag.StringVar(&filter, "case", "", "only cases whose name matches this regular expression")
	flag.StringVar(&out, "out", "", "append every result to this JSON-lines file")
	flag.BoolVar(&summarize, "summarize", false, "do not run: print the summary of the JSON-lines files given as arguments")
	flag.Parse()

	if summarize {
		return summarizeFiles(flag.Args())
	}

	var err error
	if cfg.Style, err = explain.ParseToolStyle(style); err != nil {
		return err
	}
	cfg.Tools = strings.Split(tools, ",")
	cfg.Agent.HTTPTimeout = cfg.Timeout
	if cfg.Label == "" {
		cfg.Label = string(cfg.Style)
		if cfg.Agent.Reflect {
			cfg.Label += "+reflect"
		}
		if cfg.Backend == "offline" {
			cfg.Label = "offline"
		}
	}
	if apiKeyEnv != "" {
		key, ok := os.LookupEnv(apiKeyEnv)
		if !ok || key == "" {
			return fmt.Errorf("-api-key-env: variable %s is not set", apiKeyEnv)
		}
		cfg.Agent.APIKey = key
	}
	if runs < 1 {
		return errors.New("-runs must be >= 1")
	}
	if err := bench.ValidateConfig(cfg); err != nil {
		return err
	}
	cases, err := bench.LoadCases(casesDir)
	if err != nil {
		return err
	}
	if filter != "" {
		re, err := regexp.Compile(filter)
		if err != nil {
			return fmt.Errorf("-case: %w", err)
		}
		kept := cases[:0]
		for _, c := range cases {
			if re.MatchString(c.Name) {
				kept = append(kept, c)
			}
		}
		cases = kept
	}

	var sink *json.Encoder
	if out != "" {
		f, err := os.OpenFile(out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return fmt.Errorf("-out: %w", err)
		}
		defer func() {
			if err := f.Close(); err != nil {
				slog.Warn("closing results", "file", out, "err", err)
			}
		}()
		sink = json.NewEncoder(f)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	slog.Info("benchmark started", "config", cfg.Label, "model", cfg.Agent.Model, "cases", len(cases), "runs", runs)
	var results []bench.Result
	for run := 1; run <= runs; run++ {
		for _, c := range cases {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r := bench.RunCase(ctx, cfg, c, run)
			slog.Info("case done", "case", c.Name, "run", run, "score", fmt.Sprintf("%.2f", r.Score.Value),
				"latency", time.Duration(r.LatencyMS)*time.Millisecond, "requests", r.Requests, "tools", len(r.ToolCalls), "err", r.Error)
			results = append(results, r)
			if sink != nil {
				if err := sink.Encode(r); err != nil {
					return fmt.Errorf("writing results: %w", err)
				}
			}
		}
	}
	fmt.Print(bench.Summarize(results))
	return nil
}

func summarizeFiles(files []string) error {
	if len(files) == 0 {
		return errors.New("-summarize needs one or more JSON-lines files")
	}
	var results []bench.Result
	for _, name := range files {
		rs, err := readResults(name)
		if err != nil {
			return err
		}
		results = append(results, rs...)
	}
	fmt.Print(bench.Summarize(results))
	return nil
}

func readResults(name string) (rs []bench.Result, err error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for n := 1; sc.Scan(); n++ {
		var r bench.Result
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, n, err)
		}
		rs = append(rs, r)
	}
	return rs, sc.Err()
}
