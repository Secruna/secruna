// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import "strings"

// Hook registrations on Windows, tier 2 (guard-runtime §16, NFR-3.7). The compilers are pure:
// these functions only shape strings for the OS named in the options.

// windowsExe reports whether binary can be the command of a Claude Code exec-form registration
// on Windows: the exec form starts the file itself, so it must be a real .exe ([R-10]).
func windowsExe(goos, binary string) bool {
	return goos != "windows" || strings.HasSuffix(strings.ToLower(binary), ".exe")
}

// codexCommandWindows is the commandWindows of a Codex registration: the absolute paths in
// double quotes (codex notes §3.1). ok is false for a path that holds a double quote,
// which cannot be carried; "" for another OS.
func codexCommandWindows(goos, binary, home, event string) (cmd string, ok bool) {
	if goos != "windows" {
		return "", true
	}
	if strings.Contains(binary, `"`) || strings.Contains(home, `"`) {
		return "", false
	}
	return `"` + binary + `" guard hook --client codex --event ` + event + ` --home "` + home + `"`, true
}

// cursorWindowsCommand is the Cursor command on Windows, where Cursor runs hook commands through
// PowerShell (cursor notes §2.1): the call operator and single-quoted paths. cursorQuote has
// refused an ASCII quote and control characters.
func cursorWindowsCommand(binary, home, event string) string {
	return `& ` + psQuote(binary) + ` guard hook --client ` + cursorClient + ` --event ` + event + ` --home ` + psQuote(home)
}

// psQuote single-quotes s for PowerShell. PowerShell ends a single-quoted string at U+0027 and at
// the typographic quotes U+2018 to U+201B, and reads a doubled one as the character itself, so
// every one of them is doubled.
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		if r == '\'' || r >= '\u2018' && r <= '\u201b' {
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}
