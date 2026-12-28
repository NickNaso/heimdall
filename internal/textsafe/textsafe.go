// SPDX-License-Identifier: Apache-2.0

// Package textsafe makes observed strings safe to print on a terminal.
//
// Heimdall prints data chosen by the processes it watches: file names (any
// byte except '/' and NUL), comm (set freely with prctl(PR_SET_NAME)), and the
// text of models that read them. Printed raw, a newline forges an extra line
// (a fake ALERT), CR or ESC sequences overwrite what is on screen, OSC
// sequences talk to the terminal emulator, and bidi overrides reorder what is
// shown. Every observed string goes through this package before it reaches a
// terminal or a line-oriented log. JSON output does not need it:
// encoding/json already escapes control characters.
package textsafe

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// unsafeRune reports runes that must never reach a terminal as they are: C0
// and C1 controls (including NUL, \t, \n, \r, ESC and the 8-bit CSI U+009B),
// DEL, and the invisible bidi controls that reorder the text around them.
func unsafeRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch r {
	case '؜', '‎', '‏', // ALM, LRM, RLM
		'‪', '‫', '‬', '‭', '‮', // embeddings and overrides
		'⁦', '⁧', '⁨', '⁩': // isolates
		return true
	}
	return false
}

// IsClean reports whether s can be printed verbatim: valid UTF-8 without
// control or bidi characters.
func IsClean(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || unsafeRune(r) {
			return false
		}
		i += size
	}
	return true
}

// Line returns s ready for a single line of output: unchanged when it is
// clean (the common case, no allocation), otherwise as a double-quoted ASCII
// Go literal, so the reader can tell an escaped string from a plain one and
// recover the exact bytes.
func Line(s string) string {
	if IsClean(s) {
		return s
	}
	return strconv.QuoteToASCII(s)
}

// Text escapes multi-line text, such as a model's answer: newlines and tabs
// are kept, every other unsafe rune and every invalid byte becomes a visible
// escape (\x1b, ‮, \xff). Clean text is returned unchanged.
func Text(s string) string {
	clean := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || (unsafeRune(r) && r != '\n' && r != '\t') {
			clean = false
			break
		}
		i += size
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r' && i+1 < len(s) && s[i+1] == '\n':
			// CRLF line ending: keep the line break, drop the CR.
		case unsafeRune(r) && r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
