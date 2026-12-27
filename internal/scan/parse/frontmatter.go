// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"strings"
)

// The frontmatter parser of scan-engine §3.1: agent,
// skill, command, rule and instruction files (*.md, *.mdc). Front matter is
// recognised only when the first line is exactly ---; it ends at the next
// line that is exactly --- or ..., within MaxFrontMatterBytes (rule 4). It is
// parsed by the yaml parser with the positions of the file and addressed by
// JSON pointer (/allowed-tools); the body is split by the lines splitter and
// addressed as line:<n>, counted from the top of the file.

// FrontMatterDoc is the result of the frontmatter parser.
type FrontMatterDoc struct {
	// Front is the front matter as parsed by the yaml parser, with the line
	// numbers of the file. It is nil when the file has no front matter, when
	// the front matter is unterminated and when the yaml parser rejected it;
	// the diagnostics tell the last two apart.
	Front *YAMLDoc
	// Body holds the lines after the closing delimiter, or every line of the
	// file when there is no front matter, numbered from the top of the file.
	Body []Line
}

// FrontMatter splits one Markdown file into front matter and body. It returns
// the result and its diagnostics (frontmatter_unterminated, those of the yaml
// parser for the front matter, line_too_long for the body), or no result and
// exactly one diagnostic (file_too_large, parse_timeout). Like Lines it runs
// under its own ParseWallTime budget, which also bounds the yaml parse.
func FrontMatter(ctx context.Context, in Input) (*FrontMatterDoc, []Diagnostic) {
	return frontMatterWithin(ctx, in, context.WithTimeout)
}

// frontMatterWithin is FrontMatter with the budget context constructor as a
// parameter.
func frontMatterWithin(ctx context.Context, in Input, withTimeout withTimeoutFunc) (*FrontMatterDoc, []Diagnostic) {
	ctx, cancel := parseBudget(ctx, withTimeout)
	defer cancel()
	at := Location{Unit: in.Unit, Path: in.Path}
	text, d, ok := lineInput(ctx, in)
	if !ok {
		return nil, []Diagnostic{d}
	}
	doc := &FrontMatterDoc{}
	var diags []Diagnostic
	bodyOff, bodyLine := 0, 1
	front, off, line, opened, closed := splitFrontMatter(text)
	switch {
	case closed:
		y := in
		y.Data, y.Syntax = []byte(front), SyntaxYAML
		doc.Front, diags = YAML(ctx, y)
		if strings.ContainsAny(front, yamlOnlyBreaks) {
			// The pre-scan counts the lines of the file; only positions of
			// the yaml library need the correction.
			if _, scanned := Prescan(ctx, y); scanned {
				newYAMLLines(front).correct(doc.Front, diags)
			}
		}
		bodyOff, bodyLine = off, line
	case opened:
		where := at
		where.Line = 1
		diags = append(diags, NewDiagnostic(CodeFrontmatterUnterminated, where,
			"front matter has no closing delimiter within the size limit"))
	}
	body, bodyDiags, ok := splitLines(ctx, at, text[bodyOff:], bodyLine, false)
	if !ok {
		return nil, []Diagnostic{lineTimeout(at)}
	}
	doc.Body = body
	return doc, append(diags, bodyDiags...)
}

// splitFrontMatter finds the front matter of s. When it is closed, front is
// its text with the opening line replaced by an empty line, so that the yaml
// parser reports the line numbers of the file, and the body starts at offset
// bodyOff, line bodyLine. opened reports whether the first line is ---.
func splitFrontMatter(s string) (front string, bodyOff, bodyLine int, opened, closed bool) {
	end, next := lineEnd(s, 0)
	if s[:end] != "---" {
		return "", 0, 1, false, false
	}
	start := next
	for off, line := next, 2; off < len(s) && off-start <= MaxFrontMatterBytes; line++ {
		end, next = lineEnd(s, off)
		if t := s[off:end]; t == "---" || t == "..." {
			return "\n" + s[start:off], next, line + 1, true, true
		}
		off = next
	}
	return "", 0, 1, true, false
}

// yamlOnlyBreaks are NEL, LS and PS: the yaml library ends a line at them, the
// line numbers of a file do not count them.
const yamlOnlyBreaks = "\u0085\u2028\u2029"

// yamlLines maps the lines of the yaml library to the file: element i is the
// file line that holds the start of yaml line i+1, and the number of code
// points before that start on the file line.
type yamlLines []YAMLPos

// newYAMLLines builds the map for the text given to the yaml parser.
func newYAMLLines(front string) yamlLines {
	at := YAMLPos{Line: 1}
	starts := yamlLines{at}
	for i, r := range front {
		at.Column++
		switch {
		case r == '\r' && strings.HasPrefix(front[i+1:], "\n"):
			continue // the LF of the pair ends the line
		case r == '\r' || r == '\n':
			at = YAMLPos{Line: at.Line + 1}
		case !strings.ContainsRune(yamlOnlyBreaks, r):
			continue
		}
		starts = append(starts, at)
	}
	return starts
}

// file converts one position; a zero line or column means unknown and stays.
func (l yamlLines) file(p YAMLPos) YAMLPos {
	if p.Line < 1 || p.Line > len(l) {
		return p
	}
	start := l[p.Line-1]
	if p.Column > 0 {
		p.Column += start.Column
	}
	p.Line = start.Line
	return p
}

// correct converts the positions of a tree and its diagnostics in place.
func (l yamlLines) correct(doc *YAMLDoc, diags []Diagnostic) {
	for i := range diags {
		p := l.file(YAMLPos{Line: diags[i].Line, Column: diags[i].Column})
		diags[i].Line, diags[i].Column = p.Line, p.Column
	}
	if doc != nil && doc.Root != nil {
		l.correctValue(doc.Root)
	}
}

// correctValue visits every value once: the yaml parser copies the values
// that an alias or a merge key repeats.
func (l yamlLines) correctValue(v *YAMLValue) {
	v.Pos = l.file(v.Pos)
	for i := range v.Members {
		v.Members[i].KeyPos = l.file(v.Members[i].KeyPos)
		l.correctValue(v.Members[i].Value)
	}
	for _, e := range v.Elems {
		l.correctValue(e)
	}
}
