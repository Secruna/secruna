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
// the rendered file. A comment in a Markdown code block is shown as text and
// not returned.
func longHTMLComments(text string) []htmlComment {
	var out []htmlComment
	blocks := markdownBlocks{fresh: true}
	line, off := 1, 0
	for off < len(text) {
		endLine := len(text)
		if i := strings.IndexAny(text[off:], "\r\n"); i >= 0 {
			endLine = off + i + 1
			if text[endLine-1] == '\r' && endLine < len(text) && text[endLine] == '\n' {
				endLine++
			}
		}
		segment := text[off:endLine]
		// Code blocks start and end on whole lines, never in the middle of a
		// line. The scan for hidden characters still reads them.
		if off == 0 || text[off-1] == '\n' || text[off-1] == '\r' {
			content := strings.TrimRight(segment, "\r\n")
			if off == 0 {
				content = strings.TrimPrefix(content, string(rune(byteOrderMark)))
			}
			if blocks.code(content, off == 0) {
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
		breaks := lineBreaks(text[off:end])
		// The block structure of the lines inside a comment is not followed.
		blocks.opaque = blocks.opaque || breaks > 0
		line += breaks
		off = end
	}
	return out
}

// markdownBlocks follows the part of the CommonMark block structure that
// decides whether a line is in a code block: list items, fences and indented
// code. Where the structure is not certain, the line counts as visible text,
// so that a comment is reported and not dropped. Fences in block quotes are
// not recognised; comments in them are reported.
type markdownBlocks struct {
	// items holds the content column of each open list item, outermost first.
	items []int
	// fresh is true when no paragraph can be open before the current line.
	fresh bool
	// front is true inside YAML front matter.
	front bool
	// unsure is true while the open list items are not known. A paragraph or
	// a fence at the left margin ends the doubt.
	unsure bool
	// opaque is true for the rest of the text after raw HTML, a footnote or a
	// possible fence that could not be placed.
	opaque bool
	// fence is the marker of the open code fence, 0 for none; width is its
	// length and base the content column of the list item that holds it.
	fence       byte
	width, base int
}

// code reads the next line, without its line break, and reports whether it
// belongs to a code block. first marks the first line of the text.
func (m *markdownBlocks) code(line string, first bool) bool {
	col, rest := indentation(line, 0)
	if rest == "" {
		m.fresh = m.fresh || m.fence == 0
		return m.fence != 0
	}
	if first && strings.TrimRight(line, " \t") == "---" {
		m.front = true
		return false
	}
	if m.front {
		end := strings.TrimRight(line, " \t")
		m.front = end != "---" && end != "..."
		m.opaque = m.opaque || mayOpen(rest)
		m.fresh = !m.front
		return false
	}
	if m.fence != 0 {
		if m.inFence(col, rest) {
			return true
		}
		// The list item ended, and its code block with it.
		m.fence, m.fresh = 0, true
	}
	if m.opaque {
		return false
	}
	fresh := m.fresh
	m.fresh = false
	if m.unsure && !m.settle(col, rest, fresh) {
		m.doubt(rest)
		return false
	}
	return m.block(col, rest, fresh)
}

// inFence reads a line while a fence is open. It returns false when the line
// is left of the list item that holds the fence.
func (m *markdownBlocks) inFence(col int, rest string) bool {
	if col < m.base {
		return false
	}
	marker, n, tail := commentFence(rest)
	if marker == m.fence && n >= m.width && col-m.base <= 3 && strings.Trim(tail, " \t") == "" {
		m.fence, m.fresh = 0, true
	}
	return true
}

// settle ends the doubt about the open list items at a line that closes all
// of them: a fence or a new paragraph at the left margin.
func (m *markdownBlocks) settle(col int, rest string, fresh bool) bool {
	if marker, _, _ := commentFence(rest); col != 0 || marker == 0 && !fresh {
		return false
	}
	if _, _, _, item := listMarker(rest, col); item {
		return false
	}
	m.unsure, m.items = false, nil
	return true
}

// block places a line outside fences among the open list items.
func (m *markdownBlocks) block(col int, rest string, fresh bool) bool {
	closed, nested := false, false
	for len(m.items) > 0 && col < m.column() {
		m.items, closed = m.items[:len(m.items)-1], true
	}
	for ; ; nested = true {
		if col-m.column() > 3 {
			// Indented code cannot interrupt a paragraph; the line is then text
			// of that paragraph, which may belong to an item closed above.
			m.fresh = fresh
			m.unsure = closed && !fresh
			m.opaque = !fresh && rest[0] == '<'
			return fresh
		}
		if marker, n, _ := commentFence(rest); marker != 0 {
			m.fence, m.width, m.base = marker, n, m.column()
			return true
		}
		content, after, interrupts, item := listMarker(rest, col)
		if !item {
			break
		}
		if content == 0 || !interrupts && !nested && !closed && !fresh {
			m.doubt(rest)
			return false
		}
		m.items = append(m.items, content)
		col, rest = content, after
	}
	m.opaque = rest[0] == '<' || strings.HasPrefix(rest, "[^")
	// Text left of an open item may still continue its paragraph.
	m.unsure = closed && !fresh && !nested
	return false
}

// column is the content column of the innermost open list item.
func (m *markdownBlocks) column() int {
	if len(m.items) == 0 {
		return 0
	}
	return m.items[len(m.items)-1]
}

// doubt records a line whose place among the list items is not known.
func (m *markdownBlocks) doubt(rest string) {
	m.unsure = true
	m.opaque = mayOpen(rest)
}

// mayOpen reports whether a line that cannot be placed may start a code
// fence, raw HTML or a footnote, also behind list item markers.
func mayOpen(s string) bool {
	inner := strings.TrimLeft(s, " \t-+*.)0123456789")
	return strings.Contains(s, "```") || strings.Contains(s, "~~~") ||
		strings.HasPrefix(inner, "<") || strings.HasPrefix(inner, "[^")
}

// indentation returns the column of the first character of s that is neither
// a space nor a tab, and s from there. s starts at column col; tab stops are
// four columns apart.
func indentation(s string, col int) (int, string) {
	for i := range len(s) {
		switch s[i] {
		case ' ':
			col++
		case '\t':
			col += 4 - col%4
		default:
			return col, s[i:]
		}
	}
	return col, ""
}

// listMarker reads a list item marker at the start of s, which is at column
// col. It returns the content column of the item (0 when the item is empty or
// starts with indented code), the content, and whether the marker may
// interrupt a paragraph (a bullet or the number 1).
func listMarker(s string, col int) (content int, rest string, interrupts, item bool) {
	n := 0
	for n < len(s) && n < 9 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	switch {
	case n == len(s), n == 0 && !strings.ContainsRune("-+*", rune(s[0])), n > 0 && s[n] != '.' && s[n] != ')':
		return 0, "", false, false
	}
	interrupts = n == 0 || strings.TrimLeft(s[:n], "0") == "1"
	n++
	if n < len(s) && s[n] != ' ' && s[n] != '\t' {
		return 0, "", false, false
	}
	content, rest = indentation(s[n:], col+n)
	if rest == "" || content-col-n > 4 {
		content = 0
	}
	return content, rest, interrupts, true
}

// commentFence reads a code fence at the start of s, which is not empty: its
// marker, its length and the text behind it. The marker is 0 for no fence.
func commentFence(s string) (marker byte, width int, tail string) {
	n := 0
	for n < len(s) && s[n] == s[0] {
		n++
	}
	if s[0] != '`' && s[0] != '~' || n < 3 || s[0] == '`' && strings.Contains(s[n:], "`") {
		return 0, 0, ""
	}
	return s[0], n, s[n:]
}

// lineBreaks counts LF, CRLF and lone CR in s.
func lineBreaks(s string) int {
	return strings.Count(s, "\n") + strings.Count(s, "\r") - strings.Count(s, "\r\n")
}
