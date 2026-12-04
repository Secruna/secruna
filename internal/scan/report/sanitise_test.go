// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
)

// TestSanitiseTerminal: the terminal rule of scan-engine §6.7 on single
// values (SEC-14).
func TestSanitiseTerminal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
	}{
		{"plain", ".claude/settings.json", ".claude/settings.json"},
		{"unicode text kept", "Zürich · → …", "Zürich · → …"},
		{"CSI colour", "a\x1b[31mred\x1b[0m", "a[31mred[0m"},
		{"OSC title with BEL", "\x1b]0;title\x07x", "]0;titlex"},
		{"8-bit CSI and NEL", "a\u009b31m\u0085b", "a31mb"},
		{"DEL and tab", "a\x7fb\tc", "abc"},
		{"NUL", "a\x00b", "ab"},
		{"newline shown", "one\ntwo", `one\ntwo`},
		{"carriage return removed", "one\r\ntwo", `one\ntwo`},
		{"right-to-left override", "src/\u202egnp.exe", `src/\u{202E}gnp.exe`},
		{"bidi marks and isolates", "\u200e\u200f\u061c\u2066\u2069\u202a", `\u{200E}\u{200F}\u{61C}\u{2066}\u{2069}\u{202A}`},
		{"zero width", "a\u200bb\u200c\u200d\u2060\ufeff", `a\u{200B}b\u{200C}\u{200D}\u{2060}\u{FEFF}`},
		{"tag character", "x\U000E0041", `x\u{E0041}`},
		{"invalid UTF-8 with an 8-bit CSI byte", "a\x9b31mb\xff", "a" + string(utf8.RuneError) + "31mb" + string(utf8.RuneError)},
		{"backticks and pipes are kept for the terminal", "`rm` | x", "`rm` | x"},
		{"512 characters are kept", strings.Repeat("a", 512), strings.Repeat("a", 512)},
		{"cut at 512", strings.Repeat("a", 10000), strings.Repeat("a", 512) + "…[+9488]"},
		{"cut counts characters, not bytes", strings.Repeat("é", 600), strings.Repeat("é", 512) + "…[+88]"},
		{"cut never splits an escape", strings.Repeat("a", 510) + "\u202e" + "bc", strings.Repeat("a", 510) + "…[+10]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, SanitiseTerminal(tc.in)); diff != "" {
				t.Errorf("SanitiseTerminal(%q) (-want +got):\n%s", tc.in, diff)
			}
		})
	}
}

// forbiddenRune reports whether r must never reach the terminal from
// scanned content: C0 other than the line feed the renderer writes, DEL, C1,
// bidirectional controls, zero-width and tag characters.
func forbiddenRune(r rune) bool {
	switch {
	case r == '\n':
		return false
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		return true
	case r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0xfeff, r >= 0xe0000 && r <= 0xe007f:
		return true
	}

	return false
}

// TestHostileNamesTable: criterion 3. The hostile-names fixture renders
// with no control, bidirectional or zero-width character, the visible
// \u{…} forms instead, and the 10,000-character name cut. With colour the
// only escape sequences are the renderer's own.
func TestHostileNamesTable(t *testing.T) {
	t.Parallel()

	res := loadResult(t, hostileResult)

	for _, w := range []int{80, 100} {
		plain := renderTable(t, res, TableOptions{Width: w, ShowInfo: true})
		coloured := renderTable(t, res, TableOptions{Width: w, ShowInfo: true, Color: true})

		for _, sgr := range []string{sgrCritical, sgrHigh, sgrMedium, sgrLow, sgrInfo, sgrReset} {
			coloured = strings.ReplaceAll(coloured, sgr, "")
		}

		for name, out := range map[string]string{"plain": plain, "colour": coloured} {
			if !utf8.ValidString(out) {
				t.Errorf("width %d %s: output is not valid UTF-8", w, name)
			}

			for i, r := range out {
				if forbiddenRune(r) {
					t.Errorf("width %d %s: rune %U at byte %d reaches the terminal", w, name, r, i)
				}
			}
		}
	}

	// A width no line reaches, so that no value is wrapped.
	flat := renderTable(t, res, TableOptions{Width: 1 << 20, ShowInfo: true})
	for _, want := range []string{
		`src/\u{202E}gnp.exe:4`,
		`server "docs\u{200B}"`,
		`\u{2066}isolate\u{2069} \u{FEFF}bom \u{E0041}tag`,
		".claude/[31mred[0m.json:3",
		`line one\nline two\n`,
		"github.com/acme/app\\u{2066}",
		"…[+9488]",
		"CUSTOM-[1m1",
		// A hostile key on a finding without a message is the
		// detail line, so the key's OSC, BEL and zero-width characters
		// reach the renderer: ESC and BEL removed, the others as \u{…}.
		`.mcp.json:2   /mcpServers/]8;;https://example.com/x\u{200D}link]8;;\u{202E}`,
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}
