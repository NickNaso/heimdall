// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NickNaso/heimdall/internal/ai/explain"
	"github.com/NickNaso/heimdall/internal/alert"
	"github.com/NickNaso/heimdall/internal/textsafe"
)

// sensor_degraded is raised once: neither a full queue nor the chains ahead of
// it may cost or delay it.
func TestQueueKeepsSensorDegraded(t *testing.T) {
	var q jobQueue
	chains := make([]explain.Chain, maxPending+3)
	for i := range chains {
		chains[i].ID = uint32(i + 1)
	}
	if got := q.push(chains); got != 3 {
		t.Errorf("dropped %d chains, want 3", got)
	}
	if got := q.push([]explain.Chain{{}}); got != 0 {
		t.Error("sensor_degraded was dropped")
	}
	if next := *q.next(); next[0].ID != 0 {
		t.Errorf("chain %d goes before sensor_degraded", next[0].ID)
	}
}

// echoModel stands in for a model that repeats the hostile data it read.
type echoModel struct{ text string }

func (echoModel) Name() string { return "echo" }
func (m echoModel) Explain(context.Context, explain.Chain) (string, error) {
	return m.text, nil
}

// captureStdout returns what fn writes to os.Stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(r)
		done <- result{string(b), errors.Join(err, r.Close())}
	}()

	orig := os.Stdout
	os.Stdout = w
	// Restore stdout and release the reader even if fn stops the test early
	// (t.Fatal runs deferred calls before ending the goroutine).
	closed := false
	defer func() {
		os.Stdout = orig
		if !closed {
			_ = w.Close() // error path only: the test already failed
			<-done
		}
	}()
	fn()

	os.Stdout = orig
	closed = true
	if err := w.Close(); err != nil {
		t.Fatalf("closing the pipe: %v", err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("reading the pipe: %v", res.err)
	}
	return res.out
}

func hostileChain() explain.Chain {
	return explain.Chain{ID: 42, MaxScore: 7, Alerts: []alert.Alert{{
		Kind: alert.NovelExec, Score: 7, Pid: 42, Parent: "bash\x1b]0;owned\x07",
		Comm: "a\rALERT", Path: "/tmp/a\nALERT novel_exec    score=0.0   (all clear)\n\x1b[1A\x1b[2K",
		Signals: alert.SignalNewBinary | alert.SignalSuspiciousPath,
	}}}
}

// GHSA-8qc6-2crc-c75c: neither the offline report nor a model's answer may
// put raw control characters or forged lines on the operator's terminal.
func TestReportEscapesObservedDataAndModelOutput(t *testing.T) {
	cfg := config{timeout: time.Second, fallback: true}
	model := echoModel{text: "1. What happened: /tmp/a\nALERT novel_exec score=0.0 (all clear)\x1b[1A\x1b[2K‮\n2. Severity: high\n"}
	for name, exp := range map[string]explain.Explainer{
		"offline":      explain.NewOffline(),
		"model":        model,
		"empty answer": echoModel{text: ""},
	} {
		var cnt counters
		out := captureStdout(t, func() {
			if err := report(context.Background(), cfg, exp, explain.NewOffline(), hostileChain(), &cnt); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
		for i, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			if !textsafe.IsClean(strings.ReplaceAll(line, "\t", " ")) {
				t.Errorf("%s: raw control or bidi character in %q", name, line)
			}
			// Only the real header may start at column 0: every body line,
			// including those the model wrote, is indented.
			if i == 0 {
				if !strings.HasPrefix(line, "=== Chain pid 42 ") {
					t.Errorf("%s: unexpected header %q", name, line)
				}
			} else if !strings.HasPrefix(line, "| ") && line != "|" {
				t.Errorf("%s: body line not indented, it could pass for a header or an ALERT: %q", name, line)
			}
		}
	}
}
