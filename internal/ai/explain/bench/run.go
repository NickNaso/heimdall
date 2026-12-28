package bench

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
)

// Config describes one benchmark configuration.
type Config struct {
	Label   string              // free name shown in reports, e.g. "raw" or "digest+reflect"
	Backend string              // agent or offline
	Agent   explain.AgentConfig // agent backend; Reflect is part of it
	Style   explain.ToolStyle   // tool output style
	Tools   []string            // tool allowlist
	Timeout time.Duration       // per diagnosis
}

// Result is one diagnosis of one case.
type Result struct {
	Config    string   `json:"config"`
	Model     string   `json:"model"`
	Case      string   `json:"case"`
	Label     string   `json:"label"`
	Run       int      `json:"run"`
	LatencyMS int64    `json:"latency_ms"`
	Requests  int      `json:"requests"`
	Steps     int      `json:"steps"`
	ToolCalls []string `json:"tool_calls"`
	Notes     []string `json:"notes,omitempty"`
	Answer    string   `json:"answer"`
	Error     string   `json:"error,omitempty"`
	Score     Score    `json:"score"`
}

// RunCase diagnoses one case with cfg and scores the answer. A model error
// is a failed result (score 0), not an error of the benchmark.
func RunCase(ctx context.Context, cfg Config, c Case, run int) Result {
	res := Result{Config: cfg.Label, Model: cfg.Agent.Model, Case: c.Name, Label: c.Label, Run: run, ToolCalls: []string{}}
	ch := c.Chain()
	prompt, err := explain.BuildPrompt(ch)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	rctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	var answer string
	var trace explain.AgentTrace
	start := time.Now()
	switch cfg.Backend {
	case "offline":
		res.Model = "offline"
		answer, err = explain.NewOffline().Explain(rctx, ch)
	default:
		var tools []explain.Tool
		tools, err = explain.NewTools(cfg.Tools, explain.ToolOptions{Host: c.Host, Style: cfg.Style, KnownHashes: c.Host.Known()})
		if err != nil {
			res.Error = err.Error()
			return res
		}
		var ag *explain.Agent
		if ag, err = explain.NewAgent(cfg.Agent, tools); err == nil {
			answer, trace, err = ag.Investigate(rctx, ch)
		}
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	res.Requests, res.Steps, res.Notes = trace.Requests, trace.Steps, trace.Notes
	res.ToolCalls = append(res.ToolCalls, trace.ToolCalls...)
	if err != nil {
		res.Error = err.Error()
		res.Score = Score{}
		return res
	}
	res.Answer = answer
	observed := prompt + "\n" + strings.Join(trace.ToolResults, "\n")
	res.Score = ScoreAnswer(c, answer, observed)
	return res
}

// ValidateConfig reports configuration mistakes before a long run starts.
func ValidateConfig(cfg Config) error {
	switch cfg.Backend {
	case "offline":
		return nil
	case "agent":
	default:
		return fmt.Errorf("backend %q not supported (agent, offline)", cfg.Backend)
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("timeout must be > 0")
	}
	if _, err := explain.ParseToolStyle(string(cfg.Style)); err != nil {
		return err
	}
	tools, err := explain.NewTools(cfg.Tools, explain.ToolOptions{Style: cfg.Style})
	if err != nil {
		return err
	}
	_, err = explain.NewAgent(cfg.Agent, tools)
	return err
}
