// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// bom is the UTF-8 byte order mark, removed before parsing and counting.
const bom = "\xef\xbb\xbf"

// LimitPointerBytes is the limit on the JSON pointers of one tree together.
const LimitPointerBytes Limit = "pointer_bytes"

// maxPointerBytes bounds the pointers of one tree. Every value repeats the
// names above it in its pointer, so without a bound a file within MaxFileBytes
// that has one long name could take gigabytes.
const maxPointerBytes = 64 << 20

// JSONC parses a JSON or JSONC file into a positioned tree
// (scan-engine §3.1, parser jsonc). It returns either a
// complete tree with its warning and info diagnostics, or no tree and one
// diagnostic that replaces the parse; never a partial tree. The caller passes a
// context from WithParseBudget; the parse checks it before every token. A
// check every token, not every N tokens, also keeps the fuzzer from chasing
// coverage that only a large input reaches, which it then cannot minimize.
//
// A file of 0 bytes is a parse error, except the user mcp.json of VS Code, which
// the client creates empty: that one is an empty object. Nil data was not read
// and is an error for every path.
//
// The backend is the standard library: a pre-pass turns comments and trailing
// commas into spaces, keeping every byte offset (the contract of
// hujson.Standardize), and encoding/json Decoder.Token reads the result.
func JSONC(ctx context.Context, in Input) (*Tree, []Diagnostic) {
	empty := in.Data != nil && len(in.Data) == 0
	data := bytes.TrimPrefix(in.Data, []byte(bom))
	in.Data, in.Syntax = data, SyntaxJSON
	if d, ok := Prescan(ctx, in); !ok {
		return nil, []Diagnostic{d}
	}
	if empty && isVSCodeUserMCPPath(in.Path) {
		start := Position{Line: 1, Column: 1}
		return &Tree{Root: &Node{Kind: KindObject, Start: start, End: start}}, nil
	}
	p := newJSONCParser(ctx, Location{Unit: in.Unit, Path: in.Path}, data)
	if !utf8.Valid(data) {
		return nil, []Diagnostic{NewDiagnostic(CodeInvalidUTF8, p.loc(invalidUTF8(data), ""), "file is not valid UTF-8")}
	}
	std, first, bad, why := standardize(data)
	if bad >= 0 {
		return nil, []Diagnostic{NewDiagnostic(CodeParseError, p.loc(bad, ""), why)}
	}
	var diags []Diagnostic
	if first >= 0 {
		diags = append(diags, NewDiagnostic(CodeNonstandardJSON, p.loc(first, ""), "comments or trailing commas in JSON"))
	}
	if off := unpairedSurrogate(std); off >= 0 {
		diags = append(diags, NewDiagnostic(CodeNonstandardJSON, p.loc(off, ""), "unpaired surrogate escape, read as U+FFFD"))
	}
	p.read(std)
	root, err := p.parse()
	if err != nil {
		var f *failure
		if errors.As(err, &f) {
			return nil, []Diagnostic{f.d}
		}
		return nil, []Diagnostic{NewDiagnostic(CodeParseError, p.loc(int(p.dec.InputOffset()), ""), err.Error())}
	}
	return &Tree{Root: root}, append(diags, p.diags...)
}

// isVSCodeUserMCPPath reports whether p is the mcp.json of the VS Code user
// directory or of one of its profiles, as discovery names them.
func isVSCodeUserMCPPath(p string) bool {
	for _, dir := range []string{"/Code/User/", "/Code - Insiders/User/"} {
		if _, rest, ok := strings.Cut(p, dir); ok {
			profile, err := path.Match("profiles/*/mcp.json", rest)
			return rest == "mcp.json" || (err == nil && profile)
		}
	}
	return false
}

// invalidUTF8 returns the offset of the first byte that is not valid UTF-8,
// or len(data).
func invalidUTF8(data []byte) int {
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return i
		}
		i += size
	}
	return len(data)
}

// standardize returns a copy of data with comments and trailing commas
// replaced by spaces (newlines are kept), the lowest offset changed or -1,
// and the offset of a comment error or -1 with its message. A trailing comma is
// blanked only when its closing bracket is reached, after later comments, so
// the lowest offset is kept rather than the first one blanked.
//
// A line comment with text after a lone CR is an error: some clients end the
// comment at the CR and read that text, which must not be dropped silently.
func standardize(data []byte) (out []byte, first, bad int, why string) {
	out = bytes.Clone(data)
	first, comma := -1, -1
	var last byte // last significant byte
	blank := func(i, j int) {
		for k := i; k < j; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
		if first < 0 || i < first {
			first = i
		}
	}
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case c == '"':
			i = stringEnd(out, i, '"', true, false) - 1
			comma, last = -1, '"'
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			j := bytes.IndexByte(out[i:], '\n')
			if j < 0 {
				j = len(out) - i
			}
			if cr := bytes.IndexByte(bytes.TrimRight(out[i:i+j], "\r"), '\r'); cr >= 0 {
				return nil, -1, i + cr, "lone carriage return in a line comment"
			}
			blank(i, i+j)
			i += j - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			j := bytes.Index(out[i+2:], []byte("*/"))
			if j < 0 {
				return nil, -1, i, "unterminated block comment"
			}
			blank(i, i+j+4)
			i += j + 3
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		case c == ',':
			comma = -1
			if last != 0 && strings.IndexByte("[{,:", last) < 0 {
				comma = i
			}
			last = c
		case (c == ']' || c == '}') && comma >= 0:
			blank(comma, comma+1)
			comma, last = -1, c
		default:
			comma, last = -1, c
		}
	}
	return out, first, -1, ""
}

// unpairedSurrogate returns the offset of the first \u escape of a surrogate
// that is not half of a pair, or -1. encoding/json reads it as U+FFFD without
// an error. In a standardized input that parses, a backslash is only in strings.
func unpairedSurrogate(std []byte) int {
	for i := 0; i < len(std); {
		k := bytes.IndexByte(std[i:], '\\')
		if k < 0 {
			return -1
		}
		i += k
		switch r := unicodeEscape(std[i:]); {
		case r < 0:
			i += 2
		case !utf16.IsSurrogate(r):
			i += 6
		case utf16.DecodeRune(r, unicodeEscape(std[i+6:])) == utf8.RuneError:
			return i
		default:
			i += 12
		}
	}
	return -1
}

// unicodeEscape returns the code unit of the \uXXXX escape that b starts with,
// or -1.
func unicodeEscape(b []byte) rune {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return -1
	}
	v, err := strconv.ParseUint(string(b[2:6]), 16, 16)
	if err != nil {
		return -1
	}
	return rune(v)
}

// positioner converts byte offsets to positions. Offsets are asked for in
// increasing order, so it walks forward from the last answer.
type positioner struct {
	data           []byte
	off, line, col int
	rewinds        int // walks back to the start; each costs up to the whole input
}

func (p *positioner) at(off int) Position {
	off = min(off, len(p.data))
	if off < p.off {
		p.off, p.line, p.col = 0, 1, 1
		p.rewinds++
	}
	for ; p.off < off; p.off++ {
		switch c := p.data[p.off]; {
		case c == '\n':
			p.line, p.col = p.line+1, 1
		case utf8.RuneStart(c):
			p.col++
		}
	}
	return Position{Line: p.line, Column: p.col}
}

// failure carries the diagnostic that replaces the parse.
type failure struct{ d Diagnostic }

func (f *failure) Error() string { return string(f.d.Code) }

type jsoncParser struct {
	ctx   context.Context
	dec   *json.Decoder
	data  []byte // the standardized input
	at    Location
	pos   positioner
	diags []Diagnostic
	ptrs  int // bytes of the pointers so far
}

// newJSONCParser returns a parser of data, which has no BOM. Positions are those
// of data, also after read replaces the bytes that are parsed.
func newJSONCParser(ctx context.Context, at Location, data []byte) *jsoncParser {
	p := &jsoncParser{ctx: ctx, at: at, pos: positioner{data: data, line: 1, col: 1}}
	p.read(data)
	return p
}

// read makes the parser read std, which has the byte offsets of the input.
func (p *jsoncParser) read(std []byte) {
	p.data = std
	p.dec = json.NewDecoder(bytes.NewReader(std))
	p.dec.UseNumber()
}

func (p *jsoncParser) loc(off int, key string) Location {
	return p.locAt(p.pos.at(off), key)
}

// locAt builds a location from a position already computed, so that the
// positioner is not walked back.
func (p *jsoncParser) locAt(pos Position, key string) Location {
	at := p.at
	at.Line, at.Column, at.Key = pos.Line, pos.Column, key
	return at
}

func (p *jsoncParser) fail(code Code, off int, key, msg string) error {
	return &failure{d: NewDiagnostic(code, p.loc(off, key), msg)}
}

func (p *jsoncParser) limit(l Limit, off int, key string) error {
	d := NewDiagnostic(CodeParseLimitExceeded, p.loc(off, key), "limit: "+string(l))
	d.Limit = l
	return &failure{d: d}
}

// expired reports a spent budget at the current offset. next already checks
// before every token; the streaming reader of allowlist_reader.go still calls
// this between top-level members.
func (p *jsoncParser) expired() error {
	if p.ctx.Err() != nil {
		return p.fail(CodeParseTimeout, int(p.dec.InputOffset()), "", "parse wall-time budget exceeded")
	}
	return nil
}

// skip returns the offset of the next token at or after off.
func (p *jsoncParser) skip(off int) int {
	for off < len(p.data) && strings.IndexByte(" \t\r\n,:", p.data[off]) >= 0 {
		off++
	}
	return off
}

// next checks the budget, then reads one token and returns it with its start
// and end offsets.
func (p *jsoncParser) next() (json.Token, int, int, error) {
	start := p.skip(int(p.dec.InputOffset()))
	if p.ctx.Err() != nil {
		return nil, start, start, p.fail(CodeParseTimeout, start, "", "parse wall-time budget exceeded")
	}
	tok, err := p.dec.Token()
	if err != nil {
		var se *json.SyntaxError
		switch {
		case errors.As(err, &se):
			// The offset is just past the offending byte; point at the
			// start of the character that holds it.
			off := max(int(se.Offset)-1, 0)
			for off > 0 && off < len(p.data) && !utf8.RuneStart(p.data[off]) {
				off--
			}
			return nil, start, start, p.fail(CodeParseError, off, "", se.Error())
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return nil, start, start, p.fail(CodeParseError, len(p.data), "", "unexpected end of input")
		default:
			return nil, start, start, p.fail(CodeParseError, start, "", err.Error())
		}
	}
	return tok, start, int(p.dec.InputOffset()), nil
}

func (p *jsoncParser) parse() (*Node, error) {
	tok, start, end, err := p.next()
	if err != nil {
		return nil, err
	}
	root, err := p.value(tok, start, end, "", 1)
	if err != nil {
		return nil, err
	}
	off := p.skip(int(p.dec.InputOffset()))
	if _, err := p.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, p.fail(CodeParseError, off, "", "data after the top-level value")
	}
	return root, nil
}

// value builds the node of a token; depth is the nesting level a container
// at this place would have.
func (p *jsoncParser) value(tok json.Token, start, end int, ptr string, depth int) (*Node, error) {
	if p.ptrs += len(ptr); p.ptrs > maxPointerBytes {
		return nil, p.limit(LimitPointerBytes, start, "") // no key: it may be megabytes
	}
	n := &Node{Pointer: ptr, StartOffset: start, EndOffset: end, Start: p.pos.at(start)}
	switch v := tok.(type) {
	case json.Delim:
		if depth > MaxDepth {
			return nil, p.limit(LimitDepth, start, ptr)
		}
		var err error
		switch v {
		case '{':
			err = p.object(n, depth)
		case '[':
			err = p.array(n, depth)
		default:
			err = p.fail(CodeParseError, start, ptr, "unexpected closing bracket")
		}
		if err != nil {
			return nil, err
		}
		n.EndOffset = int(p.dec.InputOffset())
	case string:
		n.Kind, n.String = KindString, v
		if len(v) > MaxStringBytes {
			cut := MaxStringBytes
			for cut > 0 && !utf8.RuneStart(v[cut]) {
				cut--
			}
			n.String, n.Truncated = strings.Clone(v[:cut]), true
			p.diags = append(p.diags, NewDiagnostic(CodeValueTruncated, p.locAt(n.Start, ptr), "string value cut to the size limit"))
		}
	case json.Number:
		n.Kind, n.Number = KindNumber, string(v)
	case bool:
		n.Kind, n.Bool = KindBool, v
	case nil:
		n.Kind = KindNull
	default:
		return nil, p.fail(CodeParseError, start, ptr, "unexpected token")
	}
	n.End = p.pos.at(n.EndOffset)
	return n, nil
}

func (p *jsoncParser) object(n *Node, depth int) error {
	n.Kind = KindObject
	seen := map[string]int{}
	for {
		tok, start, end, err := p.next()
		if err != nil {
			return err
		}
		if tok == json.Delim('}') {
			return nil
		}
		name, ok := tok.(string)
		if !ok {
			return p.fail(CodeParseError, start, n.Pointer, "member name is not a string")
		}
		ptr := n.Pointer + "/" + pointerToken(name)
		if len(n.Members) >= MaxObjectMembers {
			return p.limit(LimitMembers, start, n.Pointer)
		}
		m := Member{Name: name, NameStartOffset: start, NameEndOffset: end, NameStart: p.pos.at(start), NameEnd: p.pos.at(end)}
		if i, dup := seen[name]; dup {
			was := n.Members[i].NameStart
			msg := fmt.Sprintf("duplicate member name: first at line %d column %d, again at line %d column %d; the last is used",
				was.Line, was.Column, m.NameStart.Line, m.NameStart.Column)
			p.diags = append(p.diags, NewDiagnostic(CodeDuplicateKey, p.locAt(m.NameStart, ptr), msg))
		} else {
			seen[name] = len(n.Members)
		}
		tok, start, end, err = p.next()
		if err != nil {
			return err
		}
		if m.Value, err = p.value(tok, start, end, ptr, depth+1); err != nil {
			return err
		}
		n.Members = append(n.Members, m)
	}
}

func (p *jsoncParser) array(n *Node, depth int) error {
	n.Kind = KindArray
	for {
		tok, start, end, err := p.next()
		if err != nil {
			return err
		}
		if tok == json.Delim(']') {
			return nil
		}
		if len(n.Elements) >= MaxArrayElements {
			return p.limit(LimitElements, start, n.Pointer)
		}
		e, err := p.value(tok, start, end, n.Pointer+"/"+strconv.Itoa(len(n.Elements)), depth+1)
		if err != nil {
			return err
		}
		n.Elements = append(n.Elements, e)
	}
}
