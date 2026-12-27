// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxValueChars is the number of characters a single value keeps
// (scan-engine §6.7, SEC-14); the rest is replaced by "…[+N]".
const maxValueChars = 512

// SanitiseTerminal neutralises one string that originates in scanned content
// for the terminal (scan-engine §6.7, SEC-14). Invalid UTF-8 becomes
// U+FFFD, so that no lone byte 0x80 to 0x9F reaches an 8-bit terminal. A line
// feed becomes the text \n; every other C0 and C1 control character
// (U+0000 to U+001F, U+007F to U+009F, which includes ESC, BEL, tab and
// carriage return) is removed. Bidirectional controls, zero-width, tag and
// other invisible format characters and the line and paragraph separators are
// shown as \u{…} text. The neutralised value is cut at 512
// characters with a visible …[+N], N being the characters removed; the cut
// never splits a \u{…} or \n form.
func SanitiseTerminal(s string) string {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))

	var b strings.Builder

	kept, total := 0, 0

	for _, r := range s {
		tok := terminalToken(r)
		n := utf8.RuneCountInString(tok)
		total += n

		if total <= maxValueChars && kept == total-n {
			b.WriteString(tok)

			kept = total
		}
	}

	if total > kept {
		fmt.Fprintf(&b, "…[+%d]", total-kept)
	}

	return b.String()
}

// terminalToken is the terminal form of one rune: itself, the escaped text,
// or nothing.
func terminalToken(r rune) string {
	switch {
	case r == '\n':
		return `\n`
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return ""
	case shownAsCode(r):
		return fmt.Sprintf(`\u{%X}`, r)
	default:
		return string(r)
	}
}

// shownAsCode reports the bidirectional controls, zero-width and tag
// characters of scan-engine §6.7, and with them every other format character
// (Unicode category Cf, for example the soft hyphen U+00AD and U+180E) and
// the separators U+2028 and U+2029, which some terminals and viewers hide or
// show as a line break.
func shownAsCode(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) ||
		r >= 0xe0000 && r <= 0xe007f // the tag block also has unassigned code points
}
