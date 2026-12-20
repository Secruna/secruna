// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEscapeInvisibleToolText(t *testing.T) {
	runes := []rune{0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x00A0, 0x1680, 0x202F, 0x205F, 0x3000}
	for _, bounds := range [][2]rune{{0xFE00, 0xFE0F}, {0xE0100, 0xE01EF}, {0x2000, 0x200A}} {
		for r := bounds[0]; r <= bounds[1]; r++ {
			runes = append(runes, r)
		}
	}
	for _, r := range runes {
		want := fmt.Sprintf(`\u{%04X}`, r)
		if got := escapeInvisible(r); got != want {
			t.Errorf("U+%04X: escape = %q; want %q", r, got, want)
		}
	}
	for _, r := range " a界é\u0301" {
		if got := escapeInvisible(r); got != string(r) {
			t.Errorf("visible text U+%04X changed to %q", r, got)
		}
	}
}

func TestToolTextPreviewEscapeBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"short_escape", "\u200bab", `\u{200B}…`},
		{"short_mixed", "a\u200bbc", `a\u{200B}…`},
		{"short_supplementary", "\U000E0100界é", `\u{E0100}…`},
		{"single_escape", "\u200b", "…"},
		{"long_escapes", strings.Repeat("\u200b", 20), strings.Repeat(`\u{200B}`, 14) + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := previewText(tc.text, 0)
			if got != tc.want {
				t.Errorf("preview = %q; want %q", got, tc.want)
			}
			if utf8.RuneCountInString(got) > toolTextPreview || strings.Contains(got, tc.text) {
				t.Error("preview exceeds the limit or contains the full text")
			}
		})
	}
}
