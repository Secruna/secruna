// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"time"
	"unicode/utf8"
)

// Syntax selects the bracket, string and comment rules of the pre-scan.
type Syntax uint8

// The syntaxes the pre-scan knows. SyntaxUnknown is never passed.
const (
	SyntaxUnknown Syntax = iota
	SyntaxJSON           // JSON and JSONC
	SyntaxTOML
	SyntaxYAML
)

// String returns the name of the syntax.
func (s Syntax) String() string {
	switch s {
	case SyntaxJSON:
		return "json"
	case SyntaxTOML:
		return "toml"
	case SyntaxYAML:
		return "yaml"
	case SyntaxUnknown:
		return "unknown"
	default:
		return "unknown"
	}
}

// Input is one file handed to the pre-scan.
type Input struct {
	Unit   string
	Path   string // relative to the unit, or a logical user path
	Data   []byte
	Syntax Syntax
	// MaxFileBytes is the configured walk.max_file_bytes. Zero means the
	// default; a value above MaxFileBytes is ignored.
	MaxFileBytes int64
}

// budgetCheckBytes is how often, in bytes, the pre-scan checks the context.
const budgetCheckBytes = 64 << 10

// WithParseBudget returns a context that expires after ParseWallTime. The
// caller passes it to Prescan and to the library parser of the same file.
func WithParseBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	return parseBudget(ctx, context.WithTimeout)
}

// parseBudget applies ParseWallTime through withTimeout, so that a test can
// observe the duration without reading the clock (TestSingleClockAccess).
func parseBudget(ctx context.Context, withTimeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)) (context.Context, context.CancelFunc) {
	return withTimeout(ctx, ParseWallTime)
}

// Prescan checks the wall-time budget, the file size and the nesting depth of
// a file before a library parser runs (scan-engine §3.2). It returns
// ok=true when the parser may run, otherwise the diagnostic that replaces the
// parse. An unknown syntax is refused.
func Prescan(ctx context.Context, in Input) (Diagnostic, bool) {
	at := Location{Unit: in.Unit, Path: in.Path}
	if ctx.Err() != nil {
		return NewDiagnostic(CodeParseTimeout, at, "parse wall-time budget exceeded"), false
	}
	limit := int64(MaxFileBytes)
	if in.MaxFileBytes > 0 && in.MaxFileBytes < limit {
		limit = in.MaxFileBytes
	}
	if int64(len(in.Data)) > limit {
		return NewDiagnostic(CodeFileTooLarge, at, "file exceeds the size limit"), false
	}
	s := scanner{ctx: ctx, data: in.Data, at: at}
	switch in.Syntax {
	case SyntaxJSON, SyntaxTOML:
		return s.flow(in.Syntax)
	case SyntaxYAML:
		return s.yaml()
	case SyntaxUnknown:
		return NewDiagnostic(CodeParseError, at, "no pre-scan for this file type"), false
	default:
		return NewDiagnostic(CodeParseError, at, "no pre-scan for this file type"), false
	}
}

type scanner struct {
	ctx  context.Context
	data []byte
	at   Location

	nextCheck int
}

// expired reads the context once every budgetCheckBytes bytes and reports
// whether the parse budget has run out.
func (s *scanner) expired(i int) bool {
	if i < s.nextCheck {
		return false
	}
	s.nextCheck = i + budgetCheckBytes
	return s.ctx.Err() != nil
}

func (s *scanner) timeout() Diagnostic {
	return NewDiagnostic(CodeParseTimeout, s.at, "parse wall-time budget exceeded")
}

// tooDeep builds the depth diagnostic for byte offset i.
func (s *scanner) tooDeep(i int) Diagnostic {
	d := s.diagnosticAt(CodeParseLimitExceeded, i, "limit: "+string(LimitDepth))
	d.Limit = LimitDepth
	return d
}

// diagnosticAt computes a position only on failure; scan loops do not track lines.
func (s *scanner) diagnosticAt(code Code, i int, message string) Diagnostic {
	at := s.at
	at.Line = bytes.Count(s.data[:i], []byte{'\n'}) + 1
	lineStart := bytes.LastIndexByte(s.data[:i], '\n') + 1
	at.Column = utf8.RuneCount(s.data[lineStart:i]) + 1
	return NewDiagnostic(code, at, message)
}

// stringEnd returns the offset just past the string whose delimiter q opens at
// offset i, or len(data) when the string is not closed.
func stringEnd(data []byte, i int, q byte, escapes, triple bool) int {
	end, _ := quotedEnd(data, i, q, escapes, triple)
	return end
}

// quotedEnd also reports whether a closing delimiter was found, distinguishing
// a string closed at EOF from an unterminated one.
func quotedEnd(data []byte, i int, q byte, escapes, triple bool) (int, bool) {
	width := 1
	if triple {
		width = 3
	}
	for j := i + width; j < len(data); {
		k := bytes.IndexByte(data[j:], q)
		if k < 0 {
			return len(data), false
		}
		k += j
		j = k + 1
		if escapes {
			n := 0
			for b := k - 1; b >= i+width && data[b] == '\\'; b-- {
				n++
			}
			if n%2 == 1 {
				continue
			}
		}
		if !triple || bytes.HasPrefix(data[k:], []byte{q, q, q}) {
			end := k + width
			if triple {
				// TOML permits one or two quotes immediately before the
				// closing delimiter. Consume the whole 3–5 quote ending.
				for end < len(data) && end < k+5 && data[end] == q {
					end++
				}
			}
			return end, true
		}
	}
	return len(data), false
}

// flow counts brackets of JSON, JSONC and TOML, skipping strings and comments.
// It refuses unterminated JSON strings and block comments. TOML dotted keys,
// headers and unterminated strings are checked by the parser (see MaxDepth).
func (s *scanner) flow(syn Syntax) (Diagnostic, bool) {
	data := s.data
	depth := 0
	for i := 0; i < len(data); i++ {
		if i >= s.nextCheck && s.expired(i) {
			return s.timeout(), false
		}
		switch c := data[i]; {
		case c == '"' || (c == '\'' && syn == SyntaxTOML):
			triple := syn == SyntaxTOML && bytes.HasPrefix(data[i:], []byte{c, c, c})
			end, closed := quotedEnd(data, i, c, c == '"', triple)
			if !closed && syn == SyntaxJSON {
				return s.diagnosticAt(CodeParseError, end, "unterminated string"), false
			}
			i = end - 1
		case c == '#' && syn == SyntaxTOML, c == '/' && syn == SyntaxJSON && i+1 < len(data) && data[i+1] == '/':
			if nl := bytes.IndexByte(data[i:], '\n'); nl >= 0 {
				i += nl
			} else {
				i = len(data)
			}
		case c == '/' && syn == SyntaxJSON && i+1 < len(data) && data[i+1] == '*':
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return s.diagnosticAt(CodeParseError, i, "unterminated block comment"), false
			}
			i += 2 + end + 1
		case c == '[' || c == '{':
			depth++
			if depth > MaxDepth {
				return s.tooDeep(i), false
			}
		case (c == ']' || c == '}') && depth > 0:
			depth--
		}
	}
	return Diagnostic{}, true
}

// yamlState carries the pre-scan state of a YAML document across lines.
type yamlState struct {
	indents     []int // columns of the open block levels
	base        int   // block depth of the line where the flow collection began
	flow        int   // open flow brackets
	quote       byte  // open quoted scalar, 0 if none
	blockScalar int   // column of the node that holds the open block scalar, -1 if none
	lineIndent  int   // indentation of the last line read in block context
	quoteIndent int   // lineIndent when the open quoted scalar began
	// node is true where a node may start (after indentation, dashes, ": ",
	// "[", "{" or ","): only there do quotes and block-context brackets open
	// a scalar or a collection; elsewhere they belong to a plain scalar.
	node bool
	// closed is true right after a quoted scalar or a flow collection, where
	// a flow mapping's ":" needs no following space ({"k":"v"}).
	closed bool
}

// blankAt reports whether line has no character at i or a blank one.
func blankAt(line []byte, i int) bool {
	return i >= len(line) || line[i] == ' ' || line[i] == '\t' || line[i] == '\r'
}

// open adds a block level that begins at column col, unless one is open there.
func (st *yamlState) open(col int) {
	if n := len(st.indents); n == 0 || st.indents[n-1] < col {
		st.indents = append(st.indents, col)
	}
	st.base = len(st.indents)
}

// yaml counts block levels by indentation and flow levels by brackets.
func (s *scanner) yaml() (Diagnostic, bool) {
	st := yamlState{blockScalar: -1}
	data := s.data
	for start := 0; start < len(data); {
		if start >= s.nextCheck && s.expired(start) {
			return s.timeout(), false
		}
		end := bytes.IndexByte(data[start:], '\n')
		if end < 0 {
			end = len(data)
		} else {
			end += start
		}
		if d, ok := s.yamlLine(&st, start, end); !ok {
			return d, ok
		}
		start = end + 1
	}
	return Diagnostic{}, true
}

func (s *scanner) yamlLine(st *yamlState, start, end int) (Diagnostic, bool) {
	line := s.data[start:end]
	i, indent := 0, 0
	key := -1 // column where a block mapping key may begin, -1 if none
	if st.flow == 0 {
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if st.quote != 0 && indent <= st.quoteIndent && !blankAt(line, indent) {
			// A quoted scalar in block context cannot continue at or left of
			// the line it began on; the quote was text of a plain scalar.
			st.quote = 0
		}
	}
	if st.flow == 0 && st.quote == 0 {
		first := indent
		for first < len(line) && blankAt(line, first) {
			first++
		}
		if first == len(line) || line[first] == '#' {
			return Diagnostic{}, true
		}
		st.lineIndent, st.node, st.closed = indent, true, false
		if st.blockScalar >= 0 && indent > st.blockScalar {
			return Diagnostic{}, true
		}
		st.blockScalar = -1
		for len(st.indents) > 0 && st.indents[len(st.indents)-1] > indent {
			st.indents = st.indents[:len(st.indents)-1]
		}
		st.open(indent)
		i = indent
		holder := indent
		for i < len(line) && (line[i] == '-' || line[i] == '?' || line[i] == ':') && (i+1 == len(line) || line[i+1] == ' ') {
			// A sequence or a complex key begins at its indicator, also when
			// the indicator follows another one on the same line.
			holder = i
			st.open(i)
			if st.base > MaxDepth {
				return s.tooDeep(start + i), false
			}
			i++
			for i < len(line) && line[i] == ' ' {
				i++
			}
		}
		if st.base > MaxDepth {
			return s.tooDeep(start + indent), false
		}
		key = i
		if rest := line[i:]; isBlockScalarHeader(rest) {
			if bytes.Contains(rest, []byte(": ")) {
				// The scalar is the value of a key: it ends at the next key of
				// that mapping, not at the sequence item around it.
				holder = i
				st.open(i)
				if st.base > MaxDepth {
					return s.tooDeep(start + i), false
				}
			}
			st.blockScalar = holder
			return Diagnostic{}, true
		}
	}
	for ; i < len(line); i++ {
		c := line[i]
		if st.quote != 0 {
			switch {
			case c == '\\' && st.quote == '"':
				i++
			case c == '\'' && st.quote == '\'' && i+1 < len(line) && line[i+1] == '\'':
				i++
			case c == st.quote:
				st.quote, st.closed = 0, true
			}
			continue
		}
		if blankAt(line, i) {
			continue
		}
		closed := st.closed
		st.closed = false
		switch {
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return Diagnostic{}, true
		case (c == '"' || c == '\'') && st.node:
			st.quote, st.quoteIndent, st.node = c, st.lineIndent, false
		case (c == '&' || c == '!') && st.node:
			// An anchor or a tag comes before the node it names: skip it.
			for !blankAt(line, i+1) && (st.flow == 0 || !isFlowIndicator(line[i+1])) {
				i++
			}
		case (c == '[' || c == '{') && (st.node || st.flow > 0):
			st.flow++
			st.node = true
			if st.base+st.flow > MaxDepth {
				return s.tooDeep(start + i), false
			}
		case (c == ']' || c == '}') && st.flow > 0:
			st.flow--
			st.node, st.closed = false, true
		case c == ',' && st.flow > 0:
			st.node = true
		case c == ':' && (blankAt(line, i+1) || (st.flow > 0 && closed)):
			st.node = true
			if st.flow == 0 && key >= 0 {
				st.open(key)
				if st.base > MaxDepth {
					return s.tooDeep(start + key), false
				}
				key = -1
			}
		case c == '?' && st.node && blankAt(line, i+1):
			// A complex key indicator; the key node follows.
		default:
			st.node = false
		}
	}
	return Diagnostic{}, true
}

func isFlowIndicator(c byte) bool {
	return c == ',' || c == '[' || c == ']' || c == '{' || c == '}'
}

// isBlockScalarHeader reports whether the rest of a line after the indentation
// and sequence dashes ends in a block scalar indicator (key: |, - >-).
func isBlockScalarHeader(rest []byte) bool {
	if bytes.IndexByte(rest, '|') < 0 && bytes.IndexByte(rest, '>') < 0 {
		return false
	}
	if c := bytes.IndexByte(rest, '#'); c >= 0 && (c == 0 || rest[c-1] == ' ') {
		rest = rest[:c]
	}
	j := len(rest)
	for j > 0 && (rest[j-1] == ' ' || rest[j-1] == '\t' || rest[j-1] == '\r') {
		j--
	}
	rest = rest[:j]
	for j > 0 && (rest[j-1] == '+' || rest[j-1] == '-' || (rest[j-1] >= '0' && rest[j-1] <= '9')) {
		j--
	}
	if j == 0 || (rest[j-1] != '|' && rest[j-1] != '>') {
		return false
	}
	return j == 1 || rest[j-2] == ' '
}
