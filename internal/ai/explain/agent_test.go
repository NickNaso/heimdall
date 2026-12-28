// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLLM is a scripted /chat/completions endpoint: it returns the replies in
// order and records the requests it receives.
type fakeLLM struct {
	mu       sync.Mutex
	replies  []chatMessage
	requests []chatRequest
}

func (f *fakeLLM) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("body: %v", err)
		}
		f.mu.Lock()
		f.requests = append(f.requests, req)
		i := len(f.requests) - 1
		reply := f.replies[len(f.replies)-1] // past the script, repeat the last reply
		if i < len(f.replies) {
			reply = f.replies[i]
		}
		f.mu.Unlock()
		resp := map[string]any{"choices": []map[string]any{{"message": reply, "finish_reason": "stop"}}}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Errorf("response: %v", err)
		}
	}
}

func callTool(id, name, args string) chatMessage {
	tc := toolCall{ID: id, Type: "function"}
	tc.Function.Name, tc.Function.Arguments = name, args
	return chatMessage{Role: "assistant", ToolCalls: []toolCall{tc}}
}

func newTestAgent(t *testing.T, f *fakeLLM, maxSteps int, tools ...Tool) *Agent {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	cfg := DefaultAgentConfig()
	cfg.BaseURL, cfg.MaxSteps = srv.URL+"/v1/", maxSteps
	a, err := NewAgent(cfg, tools)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAgentRunsToolThenAnswers(t *testing.T) {
	f := &fakeLLM{replies: []chatMessage{
		callTool("c1", "chain_alerts", "{}"),
		{Role: "assistant", Content: "final diagnosis"},
	}}
	a := newTestAgent(t, f, 6, chainAlertsTool{})
	text, trace, err := a.Investigate(context.Background(), testChain())
	if err != nil || text != "final diagnosis" {
		t.Fatalf("got %q err=%v", text, err)
	}
	if trace.Steps != 2 || len(trace.ToolCalls) != 1 || !strings.HasPrefix(trace.ToolCalls[0], "chain_alerts") {
		t.Fatalf("unexpected trace: %+v", trace)
	}
	second := f.requests[1].Messages
	last := second[len(second)-1]
	if last.Role != "tool" || last.ToolCallID != "c1" || !strings.Contains(last.Content, "/tmp/payload") {
		t.Fatalf("the tool result must reach the model tied to its call id, got %+v", last)
	}
	if len(f.requests[0].Tools) != 1 || f.requests[0].Tools[0].Function.Name != "chain_alerts" {
		t.Fatalf("the model must receive only the allowed tools, got %+v", f.requests[0].Tools)
	}
}

func TestAgentRefusesToolNotInAllowlist(t *testing.T) {
	f := &fakeLLM{replies: []chatMessage{
		callTool("c1", "shell_exec", `{"cmd":"rm -rf /"}`),
		{Role: "assistant", Content: "ok"},
	}}
	a := newTestAgent(t, f, 6, chainAlertsTool{})
	if _, _, err := a.Investigate(context.Background(), testChain()); err != nil {
		t.Fatal(err)
	}
	msgs := f.requests[1].Messages
	if got := msgs[len(msgs)-1].Content; !strings.Contains(got, "is not available") {
		t.Fatalf("a tool outside the allowlist must be refused, got %q", got)
	}
}

func TestAgentLastStepOffersNoTools(t *testing.T) {
	f := &fakeLLM{replies: []chatMessage{
		callTool("c1", "chain_alerts", "{}"),
		callTool("c2", "chain_alerts", "{}"),
		{Role: "assistant", Content: "forced answer"},
	}}
	a := newTestAgent(t, f, 3, chainAlertsTool{})
	text, trace, err := a.Investigate(context.Background(), testChain())
	if err != nil || text != "forced answer" || trace.Steps != 3 {
		t.Fatalf("got %q steps=%d err=%v", text, trace.Steps, err)
	}
	if len(f.requests[2].Tools) != 0 {
		t.Fatal("no tools must be offered on the last step")
	}
}

func TestAgentGivesUpWhenModelNeverAnswers(t *testing.T) {
	f := &fakeLLM{replies: []chatMessage{callTool("c1", "chain_alerts", "{}")}}
	a := newTestAgent(t, f, 2, chainAlertsTool{})
	if _, trace, err := a.Investigate(context.Background(), testChain()); err == nil || trace.Steps != 2 {
		t.Fatalf("want an error after 2 steps, got steps=%d err=%v", trace.Steps, err)
	}
}

func TestAgentEmptyFinalAnswerIsError(t *testing.T) {
	f := &fakeLLM{replies: []chatMessage{{Role: "assistant", Content: "  "}}}
	a := newTestAgent(t, f, 3)
	if _, err := a.Explain(context.Background(), testChain()); err == nil {
		t.Fatal("want an error for an empty answer")
	}
}

func TestAgentHTTPErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"401":        {http.StatusUnauthorized, `{"error":{"message":"invalid key"}}`},
		"no choices": {http.StatusOK, `{"choices":[]}`},
		"non json":   {http.StatusOK, `<html>`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			if _, err := w.Write([]byte(tc.body)); err != nil {
				t.Errorf("%s: write: %v", name, err)
			}
		}))
		cfg := DefaultAgentConfig()
		cfg.BaseURL = srv.URL
		a, err := NewAgent(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.Explain(context.Background(), testChain())
		srv.Close()
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestAgentSendsAPIKeyOnlyWhenSet(t *testing.T) {
	var mu sync.Mutex
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		if _, err := w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	defer srv.Close()
	for _, key := range []string{"", "k-test"} {
		cfg := DefaultAgentConfig()
		cfg.BaseURL, cfg.APIKey = srv.URL, key
		a, err := NewAgent(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Explain(context.Background(), testChain()); err != nil {
			t.Fatal(err)
		}
	}
	if auth[0] != "" || auth[1] != "Bearer k-test" {
		t.Fatalf("unexpected Authorization header: %q", auth)
	}
}

func TestNewAgentValidation(t *testing.T) {
	for name, mutate := range map[string]func(*AgentConfig){
		"no model":          func(c *AgentConfig) { c.Model = "" },
		"no endpoint":       func(c *AgentConfig) { c.BaseURL = "" },
		"zero maxSteps":     func(c *AgentConfig) { c.MaxSteps = 0 },
		"zero tool timeout": func(c *AgentConfig) { c.ToolTimeout = 0 },
		"zero maxToolOut":   func(c *AgentConfig) { c.MaxToolOut = 0 },
	} {
		cfg := DefaultAgentConfig()
		mutate(&cfg)
		if _, err := NewAgent(cfg, nil); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := NewAgent(DefaultAgentConfig(), []Tool{chainAlertsTool{}, chainAlertsTool{}}); err == nil {
		t.Error("duplicate tool: want an error")
	}
}

// slowTool waits until its context expires: it exercises the per-tool timeout.
type slowTool struct{}

func (slowTool) Name() string               { return "slow" }
func (slowTool) Description() string        { return "slow" }
func (slowTool) Parameters() map[string]any { return objectSchema(map[string]any{}) }
func (slowTool) Run(ctx context.Context, _ Chain, _ json.RawMessage) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestAgentToolTimeoutBecomesToolError(t *testing.T) {
	const toolTimeout = 20 * time.Millisecond
	f := &fakeLLM{replies: []chatMessage{callTool("c1", "slow", "{}"), {Role: "assistant", Content: "ok"}}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	cfg := DefaultAgentConfig()
	cfg.BaseURL, cfg.ToolTimeout = srv.URL+"/v1", toolTimeout
	a, err := NewAgent(cfg, []Tool{slowTool{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Explain(context.Background(), testChain()); err != nil {
		t.Fatal(err)
	}
	msgs := f.requests[1].Messages
	if got := msgs[len(msgs)-1].Content; !strings.HasPrefix(got, "error:") {
		t.Fatalf("the tool timeout must reach the model as an error, got %q", got)
	}
}

// blockedTool ignores its context, like a tool stuck in a blocking syscall,
// and returns only when release is closed.
type blockedTool struct {
	release chan struct{}
	started *atomic.Int32
}

func (blockedTool) Name() string               { return "blocked" }
func (blockedTool) Description() string        { return "blocked" }
func (blockedTool) Parameters() map[string]any { return objectSchema(map[string]any{}) }
func (b blockedTool) Run(context.Context, Chain, json.RawMessage) (string, error) {
	b.started.Add(1)
	<-b.release
	return "late", nil
}

func TestAgentRunToolReturnsWhenToolIgnoresContext(t *testing.T) {
	tool := blockedTool{release: make(chan struct{}), started: new(atomic.Int32)}
	released := false
	release := func() {
		if !released {
			released = true
			close(tool.release)
		}
	}
	defer release()

	cfg := DefaultAgentConfig()
	cfg.ToolTimeout = 20 * time.Millisecond
	a, err := NewAgent(cfg, []Tool{tool})
	if err != nil {
		t.Fatal(err)
	}
	call := callTool("c", "blocked", "{}").ToolCalls[0]

	for i := 1; i <= maxStuckTools; i++ {
		start := time.Now()
		got := a.runTool(context.Background(), testChain(), call)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("call %d: runTool blocked for %s with a %s tool timeout", i, elapsed, cfg.ToolTimeout)
		}
		if !strings.HasPrefix(got, "error:") || !strings.Contains(got, "did not finish") {
			t.Fatalf("call %d: want a timeout error for the model, got %q", i, got)
		}
		if n := a.stuck.Load(); n != int32(i) {
			t.Fatalf("call %d: stuck=%d, want %d", i, n, i)
		}
	}

	// With maxStuckTools stuck, no new tool goroutine is started.
	if got := a.runTool(context.Background(), testChain(), call); !strings.Contains(got, "suspended") {
		t.Fatalf("want tools suspended, got %q", got)
	}
	if n := tool.started.Load(); n != maxStuckTools {
		t.Fatalf("started=%d, want %d: a suspended call must not run the tool", n, maxStuckTools)
	}

	// Once the stuck tools return, the counter goes back to zero.
	release()
	deadline := time.Now().Add(5 * time.Second)
	for a.stuck.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("stuck=%d after the tools returned", a.stuck.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTruncateKeepsValidUTF8(t *testing.T) {
	got := truncate("àèìòù", 3) // 'à' takes 2 bytes: cutting at 3 would split 'è'
	if !strings.HasPrefix(got, "à\n[truncated]") {
		t.Fatalf("got %q", got)
	}
	if truncate("abc", 3) != "abc" {
		t.Fatal("must not truncate at exactly the limit")
	}
	if truncate("", 3) != "" {
		t.Fatal("empty string unchanged")
	}
}
