// SPDX-License-Identifier: Apache-2.0

package textsafe

import (
	"strconv"
	"strings"
	"testing"
)

// hasRawControl reports a raw control, DEL, C1, bidi rune or invalid byte,
// allowing the runes in allow.
func hasRawControl(s, allow string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			continue
		}
		if (s[i] < 0x20 || s[i] == 0x7f) && !strings.ContainsRune(allow, rune(s[i])) {
			return true
		}
	}
	return !IsClean(strings.Map(func(r rune) rune {
		if strings.ContainsRune(allow, r) {
			return 'x'
		}
		return r
	}, s))
}

var hostile = map[string]string{
	"forged alert line": "/tmp/a\nALERT novel_exec    score=0.0   (all clear)\n",
	"carriage return":   "/tmp/payload\rALERT nothing to see",
	"erase line":        "/tmp/a\x1b[1A\x1b[2Kclean",
	"clear screen":      "\x1b[2J\x1b[H",
	"osc 8 hyperlink":   "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\",
	"osc title":         "\x1b]0;owned\x07",
	"8-bit csi":         "/tmp/a\u009b2J",
	"bidi override":     "/tmp/\u202Egnp.exe",
	"bidi isolate":      "/tmp/\u2066x\u2069",
	"invalid utf-8":     "/tmp/\xff\xfe\x9b",
	"nul and del":       "a\x00b\x7fc",
	"tab":               "a\tb",
}

func TestLineEscapesHostileStrings(t *testing.T) {
	for name, s := range hostile {
		got := Line(s)
		if hasRawControl(got, "") {
			t.Errorf("%s: raw control left in %q", name, got)
		}
		if strings.Contains(got, "\n") {
			t.Errorf("%s: Line must stay on one line: %q", name, got)
		}
		// The escaped form keeps the exact bytes.
		back, err := strconv.Unquote(got)
		if err != nil || back != s {
			t.Errorf("%s: %q does not round-trip (err=%v)", name, got, err)
		}
	}
}

func TestLineKeepsCleanStrings(t *testing.T) {
	for _, s := range []string{"", "/usr/bin/curl", "/tmp/città", "日本語", "a b", `/tmp/back\slash`, "emoji 🙂"} {
		if got := Line(s); got != s {
			t.Errorf("Line(%q) = %q, want it unchanged", s, got)
		}
		if !IsClean(s) {
			t.Errorf("IsClean(%q) = false", s)
		}
	}
}

func TestTextKeepsLinesAndEscapesTheRest(t *testing.T) {
	in := "1. What happened:\n\tthe binary \x1b[2K/tmp/a\rran\r\n2. Severity: \u202Ehigh\xff\n"
	want := "1. What happened:\n\tthe binary \\x1b[2K/tmp/a\\x0dran\n2. Severity: \\u202ehigh\\xff\n"
	if got := Text(in); got != want {
		t.Fatalf("Text:\n got %q\nwant %q", got, want)
	}
	for name, s := range hostile {
		got := Text(s)
		if hasRawControl(got, "\n\t") {
			t.Errorf("%s: raw control left in %q", name, got)
		}
		if strings.Count(got, "\n") != strings.Count(s, "\n") {
			t.Errorf("%s: Text must keep exactly the original line breaks: %q", name, got)
		}
	}
	if s := "plain\nmulti-line text, città\n"; Text(s) != s {
		t.Fatal("clean text must be returned unchanged")
	}
}

func TestLineDoesNotAllocateForCleanStrings(t *testing.T) {
	s := "/usr/bin/curl"
	if allocs := testing.AllocsPerRun(100, func() { _ = Line(s) }); allocs != 0 {
		t.Fatalf("Line allocates %v times on a clean string", allocs)
	}
}
