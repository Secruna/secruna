// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestNeutralise fixes the neutralised form of each character class
// (SEC-15, scan-engine §6.7) and of markup an agent may read as its own.
func TestNeutralise(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, in, want string }{
		{"plain", "npx -y example-server > out.txt", "npx -y example-server > out.txt"},
		{"controls", "a\x00b\x1b[31mc\td\re\x7ff\u0085g", "ab[31mcdefg"},
		{"line feed", "one\ntwo", `one\ntwo`},
		{"invalid utf-8", "a\xffb", "a" + string(rune(0xfffd)) + "b"},
		{"bidirectional", "a" + string(rune(0x202e)) + "b" + string(rune(0x2066)), `a\u{202E}b\u{2066}`},
		{"zero width and tag", string(rune(0x200b)) + string(rune(0xfeff)) + string(rune(0xe0049)), `\u{200B}\u{FEFF}\u{E0049}`},
		{"tags", "<system>x</system><|im_start|><<SYS>>", `\u{3C}system>x\u{3C}/system>\u{3C}|im_start|>\u{3C}\u{3C}SYS>>`},
		{"bracket words", "[INST] [/INST] [TOOL_CALLS] [system]", `\u{5B}INST] \u{5B}/INST] \u{5B}TOOL_CALLS] \u{5B}system]`},
		{"other brackets", "[0] [a-z]* [ x ] [] [unclosed", "[0] [a-z]* [ x ] [] [unclosed"},
	} {
		if got := neutralise(tc.in); got != tc.want {
			t.Errorf("%s: -want +got:\n%s", tc.name, cmp.Diff(tc.want, got))
		}
	}

	in := map[string]any{"<k>": []any{"<v>", 1.0, nil, map[string]any{"n": "a\nb"}}}
	want := map[string]any{`\u{3C}k>`: []any{`\u{3C}v>`, 1.0, nil, map[string]any{"n": `a\nb`}}}

	if diff := cmp.Diff(want, neutraliseValue(in)); diff != "" {
		t.Errorf("neutraliseValue, -want +got:\n%s", diff)
	}
}
