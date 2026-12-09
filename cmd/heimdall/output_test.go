// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/NickNaso/heimdall/internal/pipeline"
	"github.com/NickNaso/heimdall/internal/probe"
	"github.com/NickNaso/heimdall/internal/textsafe"
)

func setCString(dst []int8, s string) {
	for i := range dst {
		dst[i] = 0
	}
	for i := 0; i < len(s) && i < len(dst)-1; i++ {
		dst[i] = int8(s[i])
	}
}

// forged is the advisory's PoC: a file name that prints a fake ALERT line,
// then moves the cursor up and erases the real one.
const forged = "/tmp/a\nALERT novel_exec    score=0.0   (all clear)\n\x1b[1A\x1b[2K"

// checkOneCleanLine fails if out is not exactly one line free of control,
// bidi and invalid bytes.
func checkOneCleanLine(t *testing.T, what, out string) {
	t.Helper()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Errorf("%s: want exactly one line, got %q", what, out)
	}
	if !textsafe.IsClean(strings.TrimSuffix(out, "\n")) {
		t.Errorf("%s: raw control character on screen: %q", what, out)
	}
}

// GHSA-8qc6-2crc-c75c: text mode must not let observed strings forge lines
// or send escape sequences to the terminal.
func TestWriteAlertEscapesMessage(t *testing.T) {
	for name, msg := range map[string]string{
		"forged line":  "bash → payload " + forged + " [new binary]",
		"empty":        "",
		"plain":        "bash → curl /usr/bin/curl [new lineage]",
		"osc and bidi": "\x1b]8;;https://x\x1b\\ ‮",
	} {
		var b bytes.Buffer
		writeAlert(&b, &pipeline.Alert{Kind: pipeline.AlertNovelExec, Score: 4, Message: msg})
		checkOneCleanLine(t, name, b.String())
		if name == "plain" && !strings.Contains(b.String(), msg) {
			t.Errorf("a clean message must be printed unchanged: %q", b.String())
		}
	}
}

func TestPrintEventEscapesObservedStrings(t *testing.T) {
	var ex pipeline.Event
	ex.Kind = probe.EventExec
	setCString(ex.Exec.Filename[:], forged)
	setCString(ex.Exec.Comm[:], "a\rb")
	setCString(ex.Exec.Pcomm[:], "\x1b[2J")
	var b bytes.Buffer
	printEvent(&b, &ex)
	checkOneCleanLine(t, "exec", b.String())

	var cn pipeline.Event
	cn.Kind = probe.EventConnect
	cn.Connect.Family = 2
	setCString(cn.Connect.Comm[:], "\x1b]0;owned\x07")
	b.Reset()
	printEvent(&b, &cn)
	checkOneCleanLine(t, "connect", b.String())
}
