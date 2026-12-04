// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/secrets"
)

// The hidden-character scan of SCN-703 (scan-rules-catalogue SCN-703,
// scan-engine §3.4 instruction_file): zero-width characters U+200B to
// U+200D and U+2060, bidirectional controls U+202A to U+202E and U+2066 to
// U+2069, tag characters U+E0000 to U+E007F, and U+FEFF anywhere but at the
// start of the file. A zero-width joiner between two emoji is part of an
// emoji sequence and is not reported (the catalogue's false-positive note).

// The char_class values of a hidden entry.
const (
	classZeroWidth = "zero_width"
	classBidi      = "bidi"
	classTag       = "tag"
	classBOMInside = "bom_inside"
)

const (
	// maxPreviewRunes is the longest decoded_preview (SCN-703 evidence).
	maxPreviewRunes = 120
	// maxDecodedBytes bounds the decoded tag text kept per entry for the
	// secret scan that runs before the preview is cut.
	maxDecodedBytes = 4 << 10
	// maxHTMLCommentRunes is the longest HTML comment that is not reported.
	maxHTMLCommentRunes = 200
	zeroWidthJoiner     = 0x200D
	byteOrderMark       = 0xFEFF
)

// hiddenChar is one hidden entry: the characters of one class on one line.
type hiddenChar struct {
	class   string
	line    int
	count   int
	preview string
}

// htmlComment is one long_html_comments entry; length counts code points
// from <!-- to --> inclusive.
type htmlComment struct{ line, length int }

// hiddenClass returns the SCN-703 class of r, or "".
func hiddenClass(r rune) string {
	switch {
	case r >= 0x200B && r <= 0x200D, r == 0x2060:
		return classZeroWidth
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return classBidi
	case r >= 0xE0000 && r <= 0xE007F:
		return classTag
	case r == byteOrderMark:
		return classBOMInside
	}
	return ""
}

// isEmoji is a coarse test for the code points that surround a joiner in an
// emoji sequence: the pictographic blocks, the variation selector U+FE0F and
// the skin-tone modifiers (inside U+1F000 to U+1FAFF).
func isEmoji(r rune) bool {
	return r >= 0x1F000 && r <= 0x1FAFF || r >= 0x2300 && r <= 0x23FF || r >= 0x2600 && r <= 0x27BF ||
		r >= 0x2B00 && r <= 0x2BFF || r == 0xFE0F
}

// hiddenAcc collects one entry while its line is scanned.
type hiddenAcc struct {
	hiddenChar
	points []rune
	ascii  []byte
}

// hiddenChars scans text, the whole file including a leading BOM, and returns
// one entry per line and class, by line and then by first occurrence. Line
// breaks are LF, CRLF and CR, as for the lines parser. Invalid UTF-8 is
// skipped.
func hiddenChars(text string) []hiddenChar {
	var all, cur []*hiddenAcc
	flush := func() {
		all = append(all, cur...)
		cur = nil
	}
	line, prev := 1, rune(-1)
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		at := i
		i += size
		if r == '\n' || r == '\r' {
			if r == '\r' && i < len(text) && text[i] == '\n' {
				i++
			}
			flush()
			line, prev = line+1, -1
			continue
		}
		class := hiddenClass(r)
		before := prev
		prev = r
		if class == "" || at == 0 && r == byteOrderMark {
			continue
		}
		if r == zeroWidthJoiner && isEmoji(before) {
			if next, _ := utf8.DecodeRuneInString(text[i:]); isEmoji(next) {
				continue
			}
		}
		var a *hiddenAcc
		for _, c := range cur {
			if c.class == class {
				a = c
			}
		}
		if a == nil {
			a = &hiddenAcc{hiddenChar: hiddenChar{class: class, line: line}}
			cur = append(cur, a)
		}
		a.count++
		if class != classTag {
			if !strings.ContainsRune(string(a.points), r) {
				a.points = append(a.points, r)
			}
		} else if c := r - 0xE0000; c >= 0x20 && c <= 0x7E && len(a.ascii) < maxDecodedBytes {
			a.ascii = append(a.ascii, byte(c))
		}
	}
	flush()
	ms := tagSecrets(all)
	var out []hiddenChar
	off := 0
	for _, a := range all {
		a.preview = hiddenPreview(a, ms, off)
		if a.class == classTag {
			off += len(a.ascii)
		}
		out = append(out, a.hiddenChar)
	}
	return out
}

// tagSecrets runs the secret scan once over the decoded ASCII of every tag
// entry of the file, joined in entry order, so that a secret split over
// several lines is found and each part of it is redacted.
func tagSecrets(all []*hiddenAcc) []secrets.Match {
	var b strings.Builder
	for _, a := range all {
		if a.class == classTag {
			b.Write(a.ascii)
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return secrets.Detect(b.String(), "")
}

// hiddenPreview is decoded_preview: for tag characters the printable ASCII
// they encode, with the secrets of ms (offsets in the joined tag text, where
// this entry starts at off) redacted, cut to maxPreviewRunes; for the other
// classes the code points found, as U+XXXX. Raw control characters never
// appear in it.
func hiddenPreview(a *hiddenAcc, ms []secrets.Match, off int) string {
	if a.class != classTag {
		names := make([]string, len(a.points))
		for i, p := range a.points {
			names[i] = fmt.Sprintf("U+%04X", p)
		}
		return truncateRunes(strings.Join(names, " "))
	}
	local := make([]secrets.Match, 0, len(ms))
	for _, m := range ms {
		if m.End > off && m.Start < off+len(a.ascii) {
			local = append(local, secrets.Match{Pattern: m.Pattern, Start: m.Start - off, End: m.End - off})
		}
	}
	return truncateRunes(redactSpans(string(a.ascii), local))
}

// redactSpans replaces each span of ms by <secret:pattern>. The spans are
// sorted by start first (Detect sorts them, but redactSpans does not rely on
// it). A span that overlaps the one before extends the redacted range; a span
// is clipped to s.
func redactSpans(s string, ms []secrets.Match) string {
	ms = slices.Clone(ms)
	slices.SortStableFunc(ms, func(a, b secrets.Match) int { return cmp.Compare(a.Start, b.Start) })
	var b strings.Builder
	last := 0
	for _, m := range ms {
		start, end := max(m.Start, 0), min(m.End, len(s))
		if start < last {
			last = max(last, end)
			continue
		}
		if start >= end {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString("<secret:" + m.Pattern + ">")
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func truncateRunes(s string) string {
	n := 0
	for i := range s {
		if n == maxPreviewRunes {
			return s[:i]
		}
		n++
	}
	return s
}

// longHTMLComments returns the HTML comments of text longer than
// maxHTMLCommentRunes code points, with the line where each starts. An
// unterminated comment runs to the end of the text, as it hides the rest of
// the rendered file.
func longHTMLComments(text string) []htmlComment {
	var out []htmlComment
	line, off := 1, 0
	var fence byte
	var width int
	possibleHTML := false
	for off < len(text) {
		endLine := len(text)
		if i := strings.IndexAny(text[off:], "\r\n"); i >= 0 {
			endLine = off + i + 1
			if text[endLine-1] == '\r' && endLine < len(text) && text[endLine] == '\n' {
				endLine++
			}
		}
		segment := text[off:endLine]
		// Without a full Markdown block parser, a possible HTML opener makes
		// later fence markers ambiguous. Keep scanning comments for the rest
		// of the file, including across blank lines (e.g. script blocks).
		// HTML inside an established code fence does not change this state.
		if fence == 0 && strings.HasPrefix(strings.TrimSpace(segment), "<") {
			possibleHTML = true
		}
		// Fences are block markers, never markers inside an HTML comment or
		// in the middle of a line. Unicode checks still scan fenced text.
		if off == 0 || text[off-1] == '\n' || text[off-1] == '\r' {
			marker, n, tail := commentFence(segment)
			if fence != 0 {
				if marker == fence && n >= width && strings.TrimSpace(tail) == "" {
					fence = 0
				}
				line += lineBreaks(segment)
				off = endLine
				continue
			}
			if !possibleHTML && n >= 3 && (marker != '`' || !strings.ContainsRune(tail, '`')) {
				fence, width = marker, n
				line += lineBreaks(segment)
				off = endLine
				continue
			}
		}
		i := strings.Index(segment, "<!--")
		if i < 0 {
			line += lineBreaks(segment)
			off = endLine
			continue
		}
		start := off + i
		end := len(text)
		if j := strings.Index(text[start+4:], "-->"); j >= 0 {
			end = start + 4 + j + 3
		}
		if n := utf8.RuneCountInString(text[start:end]); n > maxHTMLCommentRunes {
			out = append(out, htmlComment{line: line, length: n})
		}
		line += lineBreaks(text[off:end])
		off = end
	}
	return out
}

// commentFence recognises top-level fenced code blocks with up to three
// leading spaces. Other Markdown containers remain conservatively scanned.
func commentFence(line string) (byte, int, string) {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 || len(trimmed) == 0 || (trimmed[0] != '`' && trimmed[0] != '~') {
		return 0, 0, ""
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == trimmed[0] {
		n++
	}
	return trimmed[0], n, trimmed[n:]
}

// lineBreaks counts LF, CRLF and lone CR in s.
func lineBreaks(s string) int {
	return strings.Count(s, "\n") + strings.Count(s, "\r") - strings.Count(s, "\r\n")
}
