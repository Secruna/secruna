// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"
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
	// maxHTMLCommentRunes is the longest HTML comment that is not reported.
	maxHTMLCommentRunes = 200
	// maxHiddenLines is the number of lines per class with an entry of their
	// own. It bounds the model of a file full of hidden characters.
	maxHiddenLines  = 1000
	zeroWidthJoiner = 0x200D
	byteOrderMark   = 0xFEFF
)

// hiddenChar is one hidden entry: the characters of one class on one line, or
// from that line on in the last entry of a class past maxHiddenLines.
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

// extendsEmoji reports the code points that may stand between an emoji and
// the joiner after it: the variation selector U+FE0F and the skin tones.
func extendsEmoji(r rune) bool { return r == 0xFE0F || r >= 0x1F3FB && r <= 0x1F3FF }

// extendedPictographic is the Unicode property Extended_Pictographic (Unicode
// 17.0, emoji-data.txt): the code points that an emoji joiner sequence is built
// from (UAX #29, rule GB11).
var extendedPictographic = &unicode.RangeTable{ //nolint:gochecknoglobals // immutable Unicode table
	R16: []unicode.Range16{
		{0xA9, 0xA9, 1},
		{0xAE, 0xAE, 1},
		{0x203C, 0x203C, 1},
		{0x2049, 0x2049, 1},
		{0x2122, 0x2122, 1},
		{0x2139, 0x2139, 1},
		{0x2194, 0x2199, 1},
		{0x21A9, 0x21AA, 1},
		{0x231A, 0x231B, 1},
		{0x2328, 0x2328, 1},
		{0x23CF, 0x23CF, 1},
		{0x23E9, 0x23F3, 1},
		{0x23F8, 0x23FA, 1},
		{0x24C2, 0x24C2, 1},
		{0x25AA, 0x25AB, 1},
		{0x25B6, 0x25B6, 1},
		{0x25C0, 0x25C0, 1},
		{0x25FB, 0x25FE, 1},
		{0x2600, 0x2604, 1},
		{0x260E, 0x260E, 1},
		{0x2611, 0x2611, 1},
		{0x2614, 0x2615, 1},
		{0x2618, 0x2618, 1},
		{0x261D, 0x261D, 1},
		{0x2620, 0x2620, 1},
		{0x2622, 0x2623, 1},
		{0x2626, 0x2626, 1},
		{0x262A, 0x262A, 1},
		{0x262E, 0x262F, 1},
		{0x2638, 0x263A, 1},
		{0x2640, 0x2640, 1},
		{0x2642, 0x2642, 1},
		{0x2648, 0x2653, 1},
		{0x265F, 0x2660, 1},
		{0x2663, 0x2663, 1},
		{0x2665, 0x2666, 1},
		{0x2668, 0x2668, 1},
		{0x267B, 0x267B, 1},
		{0x267E, 0x267F, 1},
		{0x2692, 0x2697, 1},
		{0x2699, 0x2699, 1},
		{0x269B, 0x269C, 1},
		{0x26A0, 0x26A1, 1},
		{0x26A7, 0x26A7, 1},
		{0x26AA, 0x26AB, 1},
		{0x26B0, 0x26B1, 1},
		{0x26BD, 0x26BE, 1},
		{0x26C4, 0x26C5, 1},
		{0x26C8, 0x26C8, 1},
		{0x26CE, 0x26CF, 1},
		{0x26D1, 0x26D1, 1},
		{0x26D3, 0x26D4, 1},
		{0x26E9, 0x26EA, 1},
		{0x26F0, 0x26F5, 1},
		{0x26F7, 0x26FA, 1},
		{0x26FD, 0x26FD, 1},
		{0x2702, 0x2702, 1},
		{0x2705, 0x2705, 1},
		{0x2708, 0x270D, 1},
		{0x270F, 0x270F, 1},
		{0x2712, 0x2712, 1},
		{0x2714, 0x2714, 1},
		{0x2716, 0x2716, 1},
		{0x271D, 0x271D, 1},
		{0x2721, 0x2721, 1},
		{0x2728, 0x2728, 1},
		{0x2733, 0x2734, 1},
		{0x2744, 0x2744, 1},
		{0x2747, 0x2747, 1},
		{0x274C, 0x274C, 1},
		{0x274E, 0x274E, 1},
		{0x2753, 0x2755, 1},
		{0x2757, 0x2757, 1},
		{0x2763, 0x2764, 1},
		{0x2795, 0x2797, 1},
		{0x27A1, 0x27A1, 1},
		{0x27B0, 0x27B0, 1},
		{0x27BF, 0x27BF, 1},
		{0x2934, 0x2935, 1},
		{0x2B05, 0x2B07, 1},
		{0x2B1B, 0x2B1C, 1},
		{0x2B50, 0x2B50, 1},
		{0x2B55, 0x2B55, 1},
		{0x3030, 0x3030, 1},
		{0x303D, 0x303D, 1},
		{0x3297, 0x3297, 1},
		{0x3299, 0x3299, 1},
	},
	R32: []unicode.Range32{
		{0x1F004, 0x1F004, 1},
		{0x1F02C, 0x1F02F, 1},
		{0x1F094, 0x1F09F, 1},
		{0x1F0AF, 0x1F0B0, 1},
		{0x1F0C0, 0x1F0C0, 1},
		{0x1F0CF, 0x1F0D0, 1},
		{0x1F0F6, 0x1F0FF, 1},
		{0x1F170, 0x1F171, 1},
		{0x1F17E, 0x1F17F, 1},
		{0x1F18E, 0x1F18E, 1},
		{0x1F191, 0x1F19A, 1},
		{0x1F1AE, 0x1F1E5, 1},
		{0x1F201, 0x1F20F, 1},
		{0x1F21A, 0x1F21A, 1},
		{0x1F22F, 0x1F22F, 1},
		{0x1F232, 0x1F23A, 1},
		{0x1F23C, 0x1F23F, 1},
		{0x1F249, 0x1F25F, 1},
		{0x1F266, 0x1F321, 1},
		{0x1F324, 0x1F393, 1},
		{0x1F396, 0x1F397, 1},
		{0x1F399, 0x1F39B, 1},
		{0x1F39E, 0x1F3F0, 1},
		{0x1F3F3, 0x1F3F5, 1},
		{0x1F3F7, 0x1F3FA, 1},
		{0x1F400, 0x1F4FD, 1},
		{0x1F4FF, 0x1F53D, 1},
		{0x1F549, 0x1F54E, 1},
		{0x1F550, 0x1F567, 1},
		{0x1F56F, 0x1F570, 1},
		{0x1F573, 0x1F57A, 1},
		{0x1F587, 0x1F587, 1},
		{0x1F58A, 0x1F58D, 1},
		{0x1F590, 0x1F590, 1},
		{0x1F595, 0x1F596, 1},
		{0x1F5A4, 0x1F5A5, 1},
		{0x1F5A8, 0x1F5A8, 1},
		{0x1F5B1, 0x1F5B2, 1},
		{0x1F5BC, 0x1F5BC, 1},
		{0x1F5C2, 0x1F5C4, 1},
		{0x1F5D1, 0x1F5D3, 1},
		{0x1F5DC, 0x1F5DE, 1},
		{0x1F5E1, 0x1F5E1, 1},
		{0x1F5E3, 0x1F5E3, 1},
		{0x1F5E8, 0x1F5E8, 1},
		{0x1F5EF, 0x1F5EF, 1},
		{0x1F5F3, 0x1F5F3, 1},
		{0x1F5FA, 0x1F64F, 1},
		{0x1F680, 0x1F6C5, 1},
		{0x1F6CB, 0x1F6D2, 1},
		{0x1F6D5, 0x1F6E5, 1},
		{0x1F6E9, 0x1F6E9, 1},
		{0x1F6EB, 0x1F6F0, 1},
		{0x1F6F3, 0x1F6FF, 1},
		{0x1F7DA, 0x1F7FF, 1},
		{0x1F80C, 0x1F80F, 1},
		{0x1F848, 0x1F84F, 1},
		{0x1F85A, 0x1F85F, 1},
		{0x1F888, 0x1F88F, 1},
		{0x1F8AE, 0x1F8AF, 1},
		{0x1F8BC, 0x1F8BF, 1},
		{0x1F8C2, 0x1F8CF, 1},
		{0x1F8D9, 0x1F8FF, 1},
		{0x1F90C, 0x1F93A, 1},
		{0x1F93C, 0x1F945, 1},
		{0x1F947, 0x1F9FF, 1},
		{0x1FA58, 0x1FA5F, 1},
		{0x1FA6E, 0x1FAFF, 1},
		{0x1FC00, 0x1FFFD, 1},
	},
	LatinOffset: 2,
}

// hiddenAcc collects one entry while its lines are scanned.
type hiddenAcc struct {
	hiddenChar
	points []rune
	ascii  []byte
}

// hiddenChars scans text, the whole file including a leading BOM, and returns
// one entry per line and class, by line and then by first occurrence. After
// maxHiddenLines entries of a class one last entry, at the next line that has
// the class, counts the rest of the file. Line breaks are LF, CRLF and CR, as
// for the lines parser. Invalid UTF-8 is skipped.
func hiddenChars(text string) []hiddenChar {
	var all []*hiddenAcc
	last, entries := map[string]*hiddenAcc{}, map[string]int{}
	// emoji is true after an emoji and the code points that extend it.
	line, emoji := 1, false
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		at := i
		i += size
		if r == '\n' || r == '\r' {
			if r == '\r' && i < len(text) && text[i] == '\n' {
				i++
			}
			line, emoji = line+1, false
			continue
		}
		class := hiddenClass(r)
		afterEmoji := emoji
		emoji = unicode.Is(extendedPictographic, r) || emoji && extendsEmoji(r)
		if class == "" || at == 0 && r == byteOrderMark {
			continue
		}
		if r == zeroWidthJoiner && afterEmoji {
			if next, _ := utf8.DecodeRuneInString(text[i:]); unicode.Is(extendedPictographic, next) {
				continue
			}
		}
		a := last[class]
		if a == nil || a.line != line && entries[class] <= maxHiddenLines {
			a = &hiddenAcc{hiddenChar: hiddenChar{class: class, line: line}}
			all = append(all, a)
			last[class] = a
			entries[class]++
		}
		a.count++
		if class != classTag {
			if !strings.ContainsRune(string(a.points), r) {
				a.points = append(a.points, r)
			}
		} else if c := r - 0xE0000; c >= 0x20 && c <= 0x7E {
			// All of it is kept for the secret scan that runs before the
			// preview is cut; MaxFileBytes bounds it.
			a.ascii = append(a.ascii, byte(c))
		}
	}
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
	// opened and closed report whether the last line read opened or closed a
	// fence; info is the info string of the fence opened last.
	opened, closed bool
	info           string
}

// code reads the next line, without its line break, and reports whether it
// belongs to a code block. first marks the first line of the text.
func (m *markdownBlocks) code(line string, first bool) bool {
	m.opened, m.closed = false, false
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
		m.fence, m.fresh, m.closed = 0, true, true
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
		if marker, n, info := commentFence(rest); marker != 0 {
			m.fence, m.width, m.base = marker, n, m.column()
			m.opened, m.info = true, strings.Trim(info, " \t")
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
