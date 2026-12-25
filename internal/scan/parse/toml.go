// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2/unstable"
)

// The toml parser of scan-engine §3.1: config.toml,
// *.config.toml, requirements.toml and managed_config.toml become a tree whose
// key-value pairs carry their span, their TOML dotted key (location.key) and a
// JSON pointer. Duplicate keys and other TOML errors are parse_error (rule 2).

// TOMLKind is the type of a value in a TOML tree.
type TOMLKind uint8

// The kinds of TOML values.
const (
	TOMLTable TOMLKind = iota + 1
	TOMLArray
	TOMLString
	TOMLInteger
	TOMLFloat
	TOMLBool
	TOMLDateTime // offset and local date-times, local dates and local times
)

// TOMLPos is a 1-based line and column; columns count Unicode code points
// after the BOM is removed. It is the position type of the JSON tree.
type TOMLPos = Position

// TOMLSpan is a source range: Start is the first character, End the position
// just past the last character.
type TOMLSpan struct{ Start, End TOMLPos }

// TOMLValue is one value of the tree.
type TOMLValue struct {
	Kind TOMLKind
	// Text is the decoded string of a TOMLString and the literal as written
	// for the other scalars.
	Text string
	// Span is the key-value pair that sets the value. A table opened by a
	// header has the span of the header's key; an array element has its own
	// span if it is a scalar and the span of the enclosing pair otherwise.
	Span    TOMLSpan
	Members []TOMLMember // TOMLTable, in source order
	Elems   []*TOMLValue // TOMLArray

	index map[string]int
	state tomlState
	depth int
}

// TOMLMember is one key of a table.
type TOMLMember struct {
	Name  string
	Value *TOMLValue
}

// TOMLEntry is one key-value pair: its dotted key, its JSON pointer, the
// span of the pair and the value.
type TOMLEntry struct {
	Key     string
	Pointer string
	Span    TOMLSpan
	Value   *TOMLValue
}

// TOMLDoc is a parsed TOML file.
type TOMLDoc struct {
	Root *TOMLValue
	// Entries holds every key-value pair in source order; the pairs inside an
	// inline table follow the pair that holds it.
	Entries []TOMLEntry
}

// tomlState records how a table or array came to exist, which decides what
// may extend it later (TOML 1.0, "Table" and "Array of Tables").
type tomlState uint8

const (
	tomlImplicit      tomlState = iota // parent of a header, may be opened once by a header
	tomlHeader                         // opened by [header]
	tomlDotted                         // created by a dotted key
	tomlClosed                         // inline table or array value
	tomlArrayOfTables                  // created by [[header]]
)

// TOML parses one TOML file after the pre-scan of §3.2. It returns the
// tree, or no tree and exactly one diagnostic of class error.
func TOML(ctx context.Context, in Input) (*TOMLDoc, []Diagnostic) {
	data := bytes.TrimPrefix(in.Data, []byte("\xEF\xBB\xBF"))
	data = data[:len(data):len(data)] // so that error highlights map to offsets
	pre := in
	pre.Data, pre.Syntax = data, SyntaxTOML
	if d, ok := Prescan(ctx, pre); !ok {
		return nil, []Diagnostic{d}
	}
	b := &tomlBuilder{ctx: ctx, pos: tomlCursor{data: data, line: 1, col: 1}, root: newTOMLTable(tomlHeader, TOMLSpan{}, 0)}
	b.cur = b.root
	at := Location{Unit: in.Unit, Path: in.Path}
	var p unstable.Parser
	p.Reset(data)
	for p.NextExpression() {
		if ctx.Err() != nil {
			return nil, []Diagnostic{(&tomlError{timeout: true}).diagnostic(at)}
		}
		if err := b.expression(p.Expression()); err != nil {
			return nil, []Diagnostic{err.diagnostic(at)}
		}
	}
	if err := p.Error(); err != nil {
		off := len(data)
		var perr *unstable.ParserError
		if errors.As(err, &perr) && perr.Highlight != nil {
			off = cap(data) - cap(perr.Highlight)
		}
		e := &tomlError{at: b.pos.at(off), msg: tomlLibraryMessage(err.Error())}
		return nil, []Diagnostic{e.diagnostic(at)}
	}
	return &TOMLDoc{Root: b.root, Entries: b.entries}, nil
}

// Lookup resolves an RFC 6901 pointer against the tree.
func (d *TOMLDoc) Lookup(pointer string) (*TOMLValue, bool) {
	if d == nil || d.Root == nil || (pointer != "" && pointer[0] != '/') {
		return nil, false
	}
	v := d.Root
	if pointer == "" {
		return v, true
	}
	for _, tok := range strings.Split(pointer[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch v.Kind {
		case TOMLTable:
			i, ok := v.index[tok]
			if !ok {
				return nil, false
			}
			v = v.Members[i].Value
		case TOMLArray:
			n, err := strconv.Atoi(tok)
			if err != nil || n < 0 || n >= len(v.Elems) || strconv.Itoa(n) != tok {
				return nil, false
			}
			v = v.Elems[n]
		case TOMLString, TOMLInteger, TOMLFloat, TOMLBool, TOMLDateTime:
			return nil, false
		default:
			return nil, false
		}
	}
	return v, true
}

// tomlLibraryMessage drops the code points the go-toml parser quotes from the
// input ("got U+0062 'b'"); NewDiagnostic then removes the quoted character,
// so the message names the error and no character of the file.
func tomlLibraryMessage(s string) string {
	words := strings.Fields(s)
	kept := words[:0]
	for _, w := range words {
		if !strings.HasPrefix(w, "U+") {
			kept = append(kept, w)
		}
	}
	if len(kept) == 0 {
		return "invalid TOML"
	}
	return strings.Join(kept, " ")
}

// tomlError is a parse failure at a position: an exceeded limit if limit is
// set, a spent wall-time budget if timeout is set, a TOML error otherwise.
type tomlError struct {
	at      TOMLPos
	msg     string
	key     string
	limit   Limit
	timeout bool
}

func (e *tomlError) diagnostic(at Location) Diagnostic {
	at.Line, at.Column, at.Key = e.at.Line, e.at.Column, e.key
	if e.limit != "" {
		d := NewDiagnostic(CodeParseLimitExceeded, at, "limit: "+string(e.limit))
		d.Limit = e.limit
		return d
	}
	if e.timeout {
		return NewDiagnostic(CodeParseTimeout, at, "parse wall-time budget exceeded")
	}
	return NewDiagnostic(CodeParseError, at, e.msg)
}

// tomlCursor converts byte offsets to positions. Offsets are asked for in
// increasing order, so that a file is walked once; a smaller offset restarts.
type tomlCursor struct {
	data           []byte
	off, line, col int
}

func (c *tomlCursor) at(off int) TOMLPos {
	off = min(max(off, 0), len(c.data))
	if off < c.off {
		c.off, c.line, c.col = 0, 1, 1
	}
	for c.off < off {
		switch r := c.data[c.off]; {
		case r == '\n':
			c.off, c.line, c.col = c.off+1, c.line+1, 1
		case r < utf8.RuneSelf:
			c.off, c.col = c.off+1, c.col+1
		default:
			_, size := utf8.DecodeRune(c.data[c.off:])
			c.off, c.col = c.off+size, c.col+1
		}
	}
	return TOMLPos{Line: c.line, Column: c.col}
}

// tomlStep is one step of a path: a key, or an index when idx >= 0.
type tomlStep struct {
	name string
	idx  int
}

type tomlPath []tomlStep

// Bound retained entry keys and pointers to one file-size budget. Headers can
// otherwise be copied into arbitrarily many entries despite the §3.2 limits
// on input size and members per table. Keep this TOML-specific bound here.
const maxTOMLPathBytes = MaxFileBytes

func (p tomlPath) with(s tomlStep) tomlPath { return append(p[:len(p):len(p)], s) }

// encodedBytes counts both encodings without allocating them, including TOML
// quoting, RFC 6901 escaping, separators and array indices.
func (p tomlPath) encodedBytes() int {
	n := 0
	for i, s := range p {
		n++ // pointer slash
		if i > 0 {
			n++ // key dot
		}
		if s.idx >= 0 {
			n += 2 * len(strconv.Itoa(s.idx))
			continue
		}
		n += len(s.name) + strings.Count(s.name, "~") + strings.Count(s.name, "/") // pointer
		n += quotedTOMLKeyLen(s.name)
	}
	return n
}

// key renders the path as a TOML dotted key. An array index is a bare
// segment ("products.1.meta.tag"): the key stays TOML key syntax and splits
// into the same segments as the pointer.
func (p tomlPath) key() string {
	var b strings.Builder
	for i, s := range p {
		if i > 0 {
			b.WriteByte('.')
		}
		if s.idx >= 0 {
			b.WriteString(strconv.Itoa(s.idx))
		} else {
			b.WriteString(quoteTOMLKey(s.name))
		}
	}
	return b.String()
}

func (p tomlPath) pointer() string {
	var b strings.Builder
	for _, s := range p {
		b.WriteByte('/')
		if s.idx >= 0 {
			b.WriteString(strconv.Itoa(s.idx))
		} else {
			b.WriteString(strings.ReplaceAll(strings.ReplaceAll(s.name, "~", "~0"), "/", "~1"))
		}
	}
	return b.String()
}

// tomlDottedKey joins key segments into a TOML dotted key; a segment is quoted
// when it is empty or contains a character outside A-Za-z0-9_-, and invisible
// characters in a quoted segment are escaped (escapedInTOMLKey).
func tomlDottedKey(segs []string) string {
	p := make(tomlPath, len(segs))
	for i, s := range segs {
		p[i] = tomlStep{name: s, idx: -1}
	}
	return p.key()
}

func bareTOMLKey(s string) bool {
	bare := s != ""
	for i := 0; i < len(s) && bare; i++ {
		c := s[i]
		bare = c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	return bare
}

// escapedInTOMLKey reports whether r is written as an escape in a quoted key:
// C0 and C1 controls, DEL, line and paragraph separators, and format
// characters (bidi controls, zero-width characters, tag characters, BOM),
// which could otherwise hide or reorder text in a report or SARIF viewer.
func escapedInTOMLKey(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r)
}

func quoteTOMLKey(s string) string {
	if bareTOMLKey(s) {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case escapedInTOMLKey(r) && r > 0xffff:
			fmt.Fprintf(&b, `\U%08X`, r)
		case escapedInTOMLKey(r):
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// quotedTOMLKeyLen is len(quoteTOMLKey(s)) without building the string.
func quotedTOMLKeyLen(s string) int {
	if bareTOMLKey(s) {
		return len(s)
	}
	n := 2 // quotes
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			n += 2
		case escapedInTOMLKey(r) && r > 0xffff:
			n += 10
		case escapedInTOMLKey(r):
			n += 6
		default:
			n += utf8.RuneLen(r) // an invalid byte becomes U+FFFD
		}
	}
	return n
}

func newTOMLTable(state tomlState, span TOMLSpan, depth int) *TOMLValue {
	return &TOMLValue{Kind: TOMLTable, Span: span, state: state, depth: depth, index: map[string]int{}}
}

// tomlBuilder turns the expressions of the unstable parser into the tree and
// enforces the TOML rules the parser leaves to its caller: no key is defined
// twice and no table is reopened.
type tomlBuilder struct {
	ctx       context.Context
	pos       tomlCursor
	root      *TOMLValue
	cur       *TOMLValue
	curPath   tomlPath
	entries   []TOMLEntry
	pathBytes int
}

// keyOf returns the segments of the key of n and the span of the whole key.
func (b *tomlBuilder) keyOf(n *unstable.Node) ([]string, TOMLSpan) {
	var parts []string
	var first, end uint32
	for it := n.Key(); it.Next(); {
		k := it.Node()
		if len(parts) == 0 {
			first = k.Raw.Offset
		}
		parts = append(parts, string(k.Data))
		end = k.Raw.Offset + k.Raw.Length
	}
	return parts, TOMLSpan{Start: b.pos.at(int(first)), End: b.pos.at(int(end))}
}

func (b *tomlBuilder) expression(n *unstable.Node) *tomlError {
	switch n.Kind {
	case unstable.KeyValue:
		return b.keyValue(b.cur, b.curPath, n)
	case unstable.Table, unstable.ArrayTable:
		return b.header(n, n.Kind == unstable.ArrayTable)
	case unstable.Comment:
		return nil
	case unstable.Invalid, unstable.Key, unstable.Array, unstable.InlineTable, unstable.String,
		unstable.Bool, unstable.Float, unstable.Integer, unstable.LocalDate, unstable.LocalTime,
		unstable.LocalDateTime, unstable.DateTime:
		return &tomlError{at: b.pos.at(int(n.Raw.Offset)), msg: "unsupported TOML expression"}
	default:
		return &tomlError{at: b.pos.at(int(n.Raw.Offset)), msg: "unsupported TOML expression"}
	}
}

// add puts a new member into table t, checking the limits of §3.2.
func (t *TOMLValue) add(name string, v *TOMLValue, at TOMLPos, path tomlPath) *tomlError {
	if v.depth > MaxDepth {
		return &tomlError{at: at, key: path.key(), limit: LimitDepth}
	}
	if len(t.Members) >= MaxObjectMembers {
		return &tomlError{at: at, key: path.key(), limit: LimitMembers}
	}
	t.index[name] = len(t.Members)
	t.Members = append(t.Members, TOMLMember{Name: name, Value: v})
	return nil
}

// member returns the member name of table t, or nil.
func (t *TOMLValue) member(name string) *TOMLValue {
	if i, ok := t.index[name]; ok {
		return t.Members[i].Value
	}
	return nil
}

// header opens the table or the new array-of-tables element of a [header]
// or [[header]]. Errors are reported at the start of the header's key.
func (b *tomlBuilder) header(n *unstable.Node, array bool) *tomlError {
	parts, span := b.keyOf(n)
	at := span.Start
	t, path := b.root, tomlPath(nil)
	for i, name := range parts {
		path = path.with(tomlStep{name: name, idx: -1})
		child := t.member(name)
		last := i == len(parts)-1
		switch {
		case child == nil && last && array:
			child = &TOMLValue{Kind: TOMLArray, Span: span, state: tomlArrayOfTables, depth: t.depth + 1}
		case child == nil:
			child = newTOMLTable(tomlImplicit, span, t.depth+1)
			if last {
				child.state = tomlHeader
			}
		case last && array && child.state == tomlArrayOfTables:
		case last && !array && child.Kind == TOMLTable && child.state == tomlImplicit:
			child.state, child.Span = tomlHeader, span
		case last:
			return &tomlError{at: at, key: path.key(), msg: "table or key defined more than once"}
		case child.Kind == TOMLTable && child.state != tomlClosed:
		case child.state == tomlArrayOfTables:
		default:
			return &tomlError{at: at, key: path.key(), msg: "key is not a table"}
		}
		if t.member(name) == nil {
			if err := t.add(name, child, at, path); err != nil {
				return err
			}
		}
		t = child
		if child.state == tomlArrayOfTables {
			if last {
				if len(child.Elems) >= MaxArrayElements {
					return &tomlError{at: at, key: path.key(), limit: LimitElements}
				}
				child.Elems = append(child.Elems, newTOMLTable(tomlHeader, span, child.depth+1))
			}
			if len(child.Elems) == 0 {
				return &tomlError{at: at, key: path.key(), msg: "key is not a table"}
			}
			path = path.with(tomlStep{idx: len(child.Elems) - 1})
			t = child.Elems[len(child.Elems)-1]
		}
	}
	b.cur, b.curPath = t, path
	return nil
}

// keyValue adds the pair n to table t, whose path is path.
func (b *tomlBuilder) keyValue(t *TOMLValue, path tomlPath, n *unstable.Node) *tomlError {
	start := b.pos.at(int(n.Raw.Offset))
	parts, _ := b.keyOf(n)
	var created []*TOMLValue
	for i, name := range parts {
		path = path.with(tomlStep{name: name, idx: -1})
		child := t.member(name)
		if i == len(parts)-1 {
			if child != nil {
				return &tomlError{at: start, key: path.key(), msg: "key defined more than once"}
			}
			break
		}
		if child == nil {
			child = newTOMLTable(tomlDotted, TOMLSpan{}, t.depth+1)
			if err := t.add(name, child, start, path); err != nil {
				return err
			}
			created = append(created, child)
		} else if child.Kind != TOMLTable || child.state != tomlDotted {
			return &tomlError{at: start, key: path.key(), msg: "key defined more than once"}
		}
		t = child
	}
	size := path.encodedBytes()
	if size > maxTOMLPathBytes-b.pathBytes {
		// Do not copy the rejected path into the diagnostic either.
		return &tomlError{at: start, limit: "toml_path_bytes"}
	}
	b.pathBytes += size // reserve before recursively visiting inline values
	idx := len(b.entries)
	b.entries = append(b.entries, TOMLEntry{Key: path.key(), Pointer: path.pointer()})
	v, err := b.value(n.Value(), path, t.depth+1, start)
	if err != nil {
		return err
	}
	if err := t.add(parts[len(parts)-1], v, start, path); err != nil {
		return err
	}
	span := TOMLSpan{Start: start, End: b.pos.at(int(n.Raw.Offset + n.Raw.Length))}
	setTOMLSpan(v, span)
	for _, c := range created {
		c.Span = span
	}
	b.entries[idx].Span, b.entries[idx].Value = span, v
	return nil
}

// setTOMLSpan gives v, and the containers among its elements, the span of
// the enclosing key-value pair.
func setTOMLSpan(v *TOMLValue, span TOMLSpan) {
	v.Span = span
	for _, e := range v.Elems {
		if e.Kind == TOMLArray || e.Kind == TOMLTable {
			setTOMLSpan(e, span)
		}
	}
}

// value converts the value n of path. Its errors are reported at the position
// at. The budget is checked here, before every value, because one expression
// can hold a whole file of nested values.
func (b *tomlBuilder) value(n *unstable.Node, path tomlPath, depth int, at TOMLPos) (*TOMLValue, *tomlError) {
	if b.ctx.Err() != nil {
		return nil, &tomlError{at: at, timeout: true}
	}
	v := &TOMLValue{Text: string(n.Data), depth: depth, state: tomlClosed}
	switch n.Kind {
	case unstable.String:
		v.Kind = TOMLString
	case unstable.Integer:
		v.Kind = TOMLInteger
	case unstable.Float:
		v.Kind = TOMLFloat
	case unstable.Bool:
		v.Kind = TOMLBool
	case unstable.LocalDate, unstable.LocalTime, unstable.LocalDateTime, unstable.DateTime:
		v.Kind = TOMLDateTime
	case unstable.InlineTable:
		v = newTOMLTable(tomlClosed, TOMLSpan{}, depth)
		for it := n.Children(); it.Next(); {
			if kv := it.Node(); kv.Kind == unstable.KeyValue {
				if err := b.keyValue(v, path, kv); err != nil {
					return nil, err
				}
			}
		}
	case unstable.Array:
		v.Kind = TOMLArray
		for it := n.Children(); it.Next(); {
			c := it.Node()
			if c.Kind == unstable.Comment {
				continue
			}
			// Only scalars have a whole byte range; containers get the span of
			// the enclosing pair (setTOMLSpan). For errors, an inline table
			// has the offset of its brace and an array has none.
			scalar := c.Kind != unstable.Array && c.Kind != unstable.InlineTable
			start := at
			if c.Kind != unstable.Array {
				start = b.pos.at(int(c.Raw.Offset))
			}
			if len(v.Elems) >= MaxArrayElements {
				return nil, &tomlError{at: start, key: path.key(), limit: LimitElements}
			}
			e, err := b.value(c, path.with(tomlStep{idx: len(v.Elems)}), depth+1, start)
			if err != nil {
				return nil, err
			}
			if scalar {
				e.Span = TOMLSpan{Start: start, End: b.pos.at(int(c.Raw.Offset + c.Raw.Length))}
			}
			v.Elems = append(v.Elems, e)
		}
	case unstable.Invalid, unstable.Comment, unstable.Key, unstable.Table, unstable.ArrayTable, unstable.KeyValue:
		return nil, &tomlError{at: at, key: path.key(), msg: "unsupported TOML value"}
	default:
		return nil, &tomlError{at: at, key: path.key(), msg: "unsupported TOML value"}
	}
	return v, nil
}
