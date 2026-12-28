// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const runMainEnv = "HEIMDALL_EXPLAIN_RUN_MAIN"

// TestMain lets the tests run the real main in a child process: the test
// binary re-executes itself with runMainEnv set.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		os.Args = os.Args[:1]
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestClosedStdoutShutsDownCleanly(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// No reader left: the first write to stdout hits a broken pipe.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	cmd.Stdin = strings.NewReader(`{"kind":"novel_exec","score":5,"pid":42,"message":"payload"}` + "\n")
	cmd.Stdout = w // an *os.File is handed to the child as fd 1 directly
	cmd.Stderr = &stderr

	err = cmd.Run()
	if cmd.ProcessState == nil {
		t.Fatalf("start: %v", err)
	}
	if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); ws.Signaled() {
		t.Fatalf("killed by signal %v, want a clean shutdown", ws.Signal())
	}
	if code := cmd.ProcessState.ExitCode(); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	for _, want := range []string{"cold path finished", "writing stdout", "broken pipe"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr.String())
		}
	}
}

func TestSavedFileIsExplainedInFull(t *testing.T) {
	var in strings.Builder
	// More chains than the collector (1024) and the queue (1024) hold together.
	const chains = 3000
	for pid := 1; pid <= chains; pid++ {
		fmt.Fprintf(&in, `{"kind":"novel_exec","score":6,"pid":%d,"message":"x"}`+"\n", pid)
	}
	in.WriteString(`{"kind":"sensor_degraded","score":9,"message":"set full"}` + "\n")
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(path, []byte(in.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	cmd.Stdin = f
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "=== Chain pid "); n != chains {
		t.Errorf("%d chains explained, want %d", n, chains)
	}
	if !strings.Contains(string(out), "=== Sensor degraded") {
		t.Error("sensor_degraded was not reported")
	}
}
