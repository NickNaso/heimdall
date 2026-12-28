// SPDX-License-Identifier: Apache-2.0

package explain

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NickNaso/heimdall/internal/alert"
)

// hostilePaths are executable paths an attacker can choose freely.
var hostilePaths = map[string]string{
	"command substitution": "/tmp/p$(touch /tmp/pwned)",
	"backticks":            "/tmp/p`touch /tmp/pwned`",
	"variable":             "/tmp/p$HOME",
	"single quote":         "/tmp/it's",
	"single quote escape":  "/tmp/a'$(id)'b",
	"double quote":         `/tmp/a"b`,
	"semicolon":            "/tmp/a; rm -rf ~",
	"leading dash":         "-rf",
	"backslash":            `/tmp/a\'b`,
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":                    `''`,
		"/tmp/payload":        `'/tmp/payload'`,
		"/tmp/p$(touch x)":    `'/tmp/p$(touch x)'`,
		"/tmp/p`id`":          "'/tmp/p`id`'",
		"/tmp/it's":           `'/tmp/it'\''s'`,
		`/tmp/a"b`:            `'/tmp/a"b'`,
		"'":                   `''\'''`,
		"127.0.0.1:4444":      `'127.0.0.1:4444'`,
		`/tmp/back\slash`:     `'/tmp/back\slash'`,
		"/tmp/a'$(id)'b":      `'/tmp/a'\''$(id)'\''b'`,
		"/tmp/with space/bin": `'/tmp/with space/bin'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestPasteSafe(t *testing.T) {
	for s, want := range map[string]bool{
		"/tmp/payload":      true,
		"/tmp/p$(touch x)":  true,
		"/tmp/città":        true,
		"/tmp/a\nrm -rf ~":  false,
		"/tmp/a\rb":         false,
		"/tmp/\x1b[2Jclear": false,
		"/tmp/a\x7fb":       false,
		"/tmp/a\u0085b":     false, // C1 control (NEL)
		"/tmp/\xff\xfe":     false, // invalid UTF-8
		"/tmp/a\x00b":       false,
	} {
		if got := pasteSafe(s); got != want {
			t.Errorf("pasteSafe(%q) = %v, want %v", s, got, want)
		}
	}
}

func execChain(path string) Chain {
	return Chain{ID: rootPid, MaxScore: 7, Alerts: []alert.Alert{
		{Kind: alert.NovelExec, Score: 4, Pid: rootPid, Parent: "bash", Path: path,
			Signals: alert.SignalNewBinary | alert.SignalSuspiciousPath},
	}}
}

// lsLine returns the command suggested for the binary's fingerprint, or "".
func lsLine(report string) string {
	const marker = "origin and fingerprint of the binary: "
	for _, line := range strings.Split(report, "\n") {
		if i := strings.Index(line, marker); i >= 0 {
			return line[i+len(marker):]
		}
	}
	return ""
}

func TestOfflineQuotesHostilePaths(t *testing.T) {
	for name, p := range hostilePaths {
		out, err := NewOffline().Explain(context.Background(), execChain(p))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		q := shellQuote(p)
		want := "ls -la -- " + q + " && sha256sum -- " + q
		if got := lsLine(out); got != want {
			t.Errorf("%s: suggested command\n got: %s\nwant: %s", name, got, want)
		}
	}
}

func TestOfflineQuotesHostileDest(t *testing.T) {
	ch := Chain{ID: rootPid, MaxScore: 7, Alerts: []alert.Alert{
		{Kind: alert.NovelConnect, Score: 7, Pid: rootPid, Comm: "x", Dest: "1.2.3.4:80$(id)"},
	}}
	out, err := NewOffline().Explain(context.Background(), ch)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ss -tnp | grep -F -- '1.2.3.4:80$(id)'\n") {
		t.Fatalf("destination not shell-quoted:\n%s", out)
	}
}

func TestOfflineRefusesCommandsForControlCharacters(t *testing.T) {
	for name, p := range map[string]string{
		"newline":      "/tmp/a\ntouch /tmp/pwned",
		"carriage ret": "/tmp/a\rb",
		"escape":       "/tmp/\x1b]0;title\x07x",
		"delete":       "/tmp/a\x7fb",
		"invalid utf8": "/tmp/\xff",
	} {
		out, err := NewOffline().Explain(context.Background(), execChain(p))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(out, "ls -la") || strings.Contains(out, "sha256sum") {
			t.Errorf("%s: a paste-ready command was printed:\n%s", name, out)
		}
		if !strings.Contains(out, "inspect it manually") {
			t.Errorf("%s: missing manual-inspection line:\n%s", name, out)
		}
		for _, r := range out {
			if r != '\n' && (r < 0x20 || r == 0x7f) {
				t.Errorf("%s: raw control character %U in the report:\n%q", name, r, out)
				break
			}
		}
	}
}

// TestOfflineCommandDoesNotExecutePayload reproduces the advisory's PoC: the
// suggested ls line is run by bash, and the embedded command must not run.
func TestOfflineCommandDoesNotExecutePayload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX filesystem that allows $ and ` in file names, and a native bash")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum not available")
	}
	dir := t.TempDir()
	// The payload touches a relative name: a file name cannot contain '/',
	// and the command runs with dir as its working directory.
	marker := filepath.Join(dir, "pwned")
	for name, payload := range map[string]string{
		"command substitution": "p$(touch pwned)",
		"backticks":            "p`touch pwned`",
		"quote breakout":       "p'$(touch pwned)'",
	} {
		p := filepath.Join(dir, payload)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, err := NewOffline().Explain(context.Background(), execChain(p))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		line := lsLine(out)
		if line == "" {
			t.Fatalf("%s: no ls line in the report:\n%s", name, out)
		}
		cmd := exec.Command(bash, "-c", line)
		cmd.Dir = dir
		b, runErr := cmd.CombinedOutput()
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the payload ran (marker exists, stat err=%v)", name, err)
		}
		// A failure here means the shell read a different path than the real
		// one, which is also a quoting bug.
		if runErr != nil {
			t.Fatalf("%s: the suggested command failed: %v\n%s", name, runErr, b)
		}
	}
}
