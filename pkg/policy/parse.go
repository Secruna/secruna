// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/schema"
)

// Size limits of a policy document in bytes (A.2).
const (
	MaxFileSize    = 1 << 20   // a local file
	MaxControlSize = 256 << 10 // a document stored in Control
)

// Limits on what a document within its size limit may still expand to.
const (
	maxDepth     = 64      // nesting, counted through aliases
	maxExpanded  = 4 << 20 // bytes of the document as JSON, after alias expansion
	maxNumberLen = 64      // characters of one number
)

// ErrUnknownLayer is returned when the caller names no layer of A.2.
var ErrUnknownLayer = errors.New("policy: unknown layer")

// Scalar forms of the YAML 1.2 core schema, and the line of a library error.
var (
	coreInt    = regexp.MustCompile(`^([-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$`)
	coreFloat  = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	coreNonNum = regexp.MustCompile(`^([-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`)
	yamlLine   = regexp.MustCompile(`^yaml: line ([0-9]+): `)
)

// Options are what the caller knows about a document from its source.
type Options struct {
	File    string // the name used in messages
	Layer   Layer  // required
	MaxSize int    // optional lower limit; capped at MaxControlSize for org/team, MaxFileSize otherwise
}

// Parse reads one policy document, YAML 1.2 (core schema) or JSON, and
// validates it against secruna.policy/v1 (A.2, A.9). It returns the document,
// or no document and an *Error whose diagnostics carry POL-E001 (not
// parsable, duplicate key, a tag that is custom, non-specific or does not match
// its value, a limit), POL-E002 (schema violation) or POL-E003 (language
// version). A document over the size limit is refused before any parsing.
// Semantic checks are not part of Parse.
func Parse(data []byte, opt Options) (*Document, error) {
	return parse(data, opt, schema.Validate)
}

func parse(data []byte, opt Options, validateSchema func(string, []byte) error) (*Document, error) {
	if !opt.Layer.valid() {
		return nil, ErrUnknownLayer
	}

	limit := MaxFileSize
	if opt.Layer == LayerOrg || opt.Layer == LayerTeam {
		limit = MaxControlSize
	}
	if opt.MaxSize > 0 && opt.MaxSize < limit {
		limit = opt.MaxSize
	}

	fail := func(code string, line, column int, message string) (*Document, error) {
		d := Diagnostic{File: opt.File, Line: max(line, 1), Column: max(column, 1), Code: code, Message: message}
		return nil, &Error{Diagnostics: []Diagnostic{d}}
	}

	if len(data) > limit {
		return fail(CodeParse, 1, 1, fmt.Sprintf("cannot parse: document is larger than %d bytes", limit))
	}

	root, bad := decode(data)
	var c converter
	if bytes.IndexByte(data, '!') >= 0 {
		c.lines = sourceLines(data)
	}
	if bad == nil {
		bad = c.value(root, 0)
	}

	if bad != nil {
		return fail(CodeParse, bad.line, bad.column, "cannot parse: "+bad.detail)
	}

	// A document of another language version is not held against this schema.
	var probe map[string]json.RawMessage

	if json.Unmarshal(c.buf.Bytes(), &probe) == nil && coreInt.Match(probe["version"]) && string(probe["version"]) != "1" {
		line, column, _ := locate(root, "/version")
		return fail(CodeVersion, line, column, "policy language version "+string(probe["version"])+" is not supported (supported: 1)")
	}

	if diags := validate(root, validateSchema(schema.PolicyV1, c.buf.Bytes()), opt.File); len(diags) > 0 {
		return nil, &Error{Diagnostics: diags}
	}

	doc := &Document{}
	if err := strict(c.buf.Bytes(), doc); err != nil {
		pointer, _ := modelFailure(c.buf.Bytes(), reflect.TypeFor[Document]())
		line, column, _ := locate(root, pointer)
		label := "(root)"
		if pointer != "" {
			label = clean(pointer)
		}
		return fail(CodeSchema, line, column, label+": a value is outside what this binary supports")
	}

	doc.File, doc.Layer, doc.root = opt.File, opt.Layer, root

	return doc, nil
}

// modelFailure narrows a model decoding failure to a JSON pointer. It runs
// only after schema validation and a failed model decode, on the bounded JSON
// tree. Custom union types use their object representation when descending.
// Values and decoder error text never enter the diagnostic.
func modelFailure(data []byte, typ reflect.Type) (string, bool) {
	if strict(data, reflect.New(typ).Interface()) == nil {
		return "", false
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(data, &object) == nil {
		if typ == reflect.TypeFor[Then]() || typ == reflect.TypeFor[Expect]() && object["decision"] == nil {
			typ = reflect.TypeFor[thenForm]()
		}
		fields := make(map[string]reflect.Type)
		switch {
		case typ.Kind() == reflect.Struct:
			for i := range typ.NumField() {
				f := typ.Field(i)
				key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if key != "" && key != "-" {
					fields[key] = f.Type
				}
			}
		case typ.Kind() == reflect.Map:
			for key := range object {
				fields[key] = typ.Elem()
			}
		}
		for _, key := range slices.Sorted(maps.Keys(object)) {
			if field := fields[key]; field != nil {
				if pointer, bad := modelFailure(object[key], field); bad {
					key = strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
					return "/" + key + pointer, true
				}
			}
		}
	}
	if typ.Kind() == reflect.Slice {
		var items []json.RawMessage
		if json.Unmarshal(data, &items) == nil {
			for i, item := range items {
				if pointer, bad := modelFailure(item, typ.Elem()); bad {
					return "/" + strconv.Itoa(i) + pointer, true
				}
			}
		}
	}
	return "", true
}

// Position returns the line and column, both 1-based, of the key that the JSON
// pointer names: the key itself in a mapping, the item in a list, the first
// character of the document for the empty pointer. For a pointer that names
// nothing it returns the nearest enclosing position and false.
func (d *Document) Position(pointer string) (line, column int, ok bool) {
	return locate(d.root, pointer)
}

// problem is why a document cannot be parsed, and where.
type problem struct {
	line, column int
	detail       string
}

func at(n *yaml.Node, detail string) *problem {
	return &problem{line: n.Line, column: n.Column, detail: detail}
}

// decode parses data as exactly one YAML document and returns its root node.
func decode(data []byte) (*yaml.Node, *problem) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var first, next yaml.Node
	if err := dec.Decode(&first); err != nil && !errors.Is(err, io.EOF) {
		return nil, syntax(err)
	}

	if first.Kind != yaml.DocumentNode || len(first.Content) != 1 {
		return nil, &problem{detail: "the document is empty"}
	}

	if err := dec.Decode(&next); err == nil {
		return nil, at(&next, "more than one YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, syntax(err)
	}

	return first.Content[0], nil
}

// syntax turns an error of the YAML library into a problem. The library gives
// a line and no column, and quotes document text after the first apostrophe,
// which is cut off.
func syntax(err error) *problem {
	p, msg := &problem{}, err.Error()
	if m := yamlLine.FindStringSubmatch(msg); m != nil {
		p.line, _ = strconv.Atoi(m[1])
		msg = msg[len(m[0]):]
	}

	msg, _, _ = strings.Cut(strings.TrimPrefix(msg, "yaml: "), "'")
	p.detail = clean(strings.TrimSpace(msg))

	return p
}

// deref follows an alias to its anchored node.
func deref(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return n.Alias
	}

	return n
}

// converter writes a YAML tree as JSON for the schema validator and the model.
// Aliases are expanded, within maxDepth and maxExpanded.
type converter struct {
	buf   bytes.Buffer
	lines []string      // the source, for the tags the YAML library hides
	runes map[int][]int // byte offset of each rune, per non-ASCII line
}

// nonSpecificTag reports whether the untagged scalar n carries the
// non-specific tag '!', which the YAML library resolves away ('! 12' becomes
// an integer, where YAML 1.2 makes it a string). The node starts at its
// properties: an optional anchor, then the tag.
func (c *converter) nonSpecificTag(n *yaml.Node) bool {
	line, column := n.Line-1, n.Column-1
	if line < 0 || line >= len(c.lines) || column < 0 {
		return false
	}
	text := c.lines[line]
	if !isASCII(text) {
		if c.runes == nil {
			c.runes = make(map[int][]int)
		}
		offsets, ok := c.runes[line]
		if !ok {
			for i := range text {
				offsets = append(offsets, i)
			}
			c.runes[line] = offsets
		}
		if column >= len(offsets) {
			return false
		}
		column = offsets[column]
	}
	if column >= len(text) {
		return false
	}
	rest := text[column:]
	if rest[0] != '&' {
		return rest[0] == '!'
	}
	// Spaces, comments and line ends may stand between the anchor and the tag.
	if end := strings.IndexAny(rest, " \t"); end >= 0 {
		rest = strings.TrimLeft(rest[end:], " \t")
	} else {
		rest = ""
	}
	for (rest == "" || rest[0] == '#') && line+1 < len(c.lines) {
		line++
		rest = strings.TrimLeft(c.lines[line], " \t")
	}
	return strings.HasPrefix(rest, "!")
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// sourceLines splits a document into the lines that the YAML library counts:
// it also ends a line at a carriage return, U+0085, U+2028 and U+2029, reads
// UTF-16 behind a byte order mark, and does not count that mark as a column.
func sourceLines(data []byte) []string {
	text := string(data)
	var order binary.ByteOrder
	switch {
	case strings.HasPrefix(text, "\xff\xfe"):
		order = binary.LittleEndian
	case strings.HasPrefix(text, "\xfe\xff"):
		order = binary.BigEndian
	}
	if order != nil {
		units := make([]uint16, 0, len(data)/2)
		for ; len(data) > 1; data = data[2:] {
			units = append(units, order.Uint16(data))
		}
		text = string(utf16.Decode(units))
	}

	// The last three are U+0085, U+2028 and U+2029 in UTF-8.
	ends := strings.NewReplacer("\r\n", "\n", "\r", "\n", "\xc2\x85", "\n", "\xe2\x80\xa8", "\n", "\xe2\x80\xa9", "\n")

	return strings.Split(ends.Replace(strings.TrimPrefix(text, "\xef\xbb\xbf")), "\n")
}

func (c *converter) value(n *yaml.Node, depth int) *problem {
	switch {
	case depth > maxDepth:
		return at(n, fmt.Sprintf("nesting is deeper than %d levels", maxDepth))
	case c.buf.Len() > maxExpanded:
		return at(n, fmt.Sprintf("document expands beyond %d bytes", maxExpanded))
	case n.Style&yaml.TaggedStyle != 0 && n.Kind != yaml.ScalarNode && n.ShortTag() != "!!map" && n.ShortTag() != "!!seq":
		return at(n, "custom tag")
	case n.Kind == yaml.MappingNode && n.ShortTag() == "!!seq", n.Kind == yaml.SequenceNode && n.ShortTag() == "!!map":
		return at(n, "value does not match its tag")
	}

	switch n.Kind {
	case yaml.AliasNode:
		if n.Alias == nil {
			return at(n, "alias without an anchor")
		}
		return c.value(n.Alias, depth+1)
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		c.buf.WriteByte('{')
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := deref(n.Content[i])
			if key.Kind != yaml.ScalarNode {
				return at(n.Content[i], "mapping key is not a scalar")
			}
			if key.Style&yaml.TaggedStyle != 0 && key.ShortTag() != "!!str" {
				return at(n.Content[i], "custom tag")
			}
			if seen[key.Value] {
				return at(n.Content[i], "duplicate key "+clean(key.Value))
			}
			seen[key.Value] = true
			if i > 0 {
				c.buf.WriteByte(',')
			}
			c.buf.Write(quote(key.Value))
			c.buf.WriteByte(':')
			if bad := c.value(n.Content[i+1], depth+1); bad != nil {
				return bad
			}
		}
		c.buf.WriteByte('}')
	case yaml.SequenceNode:
		c.buf.WriteByte('[')
		for i, item := range n.Content {
			if i > 0 {
				c.buf.WriteByte(',')
			}
			if bad := c.value(item, depth+1); bad != nil {
				return bad
			}
		}
		c.buf.WriteByte(']')
	case yaml.ScalarNode:
		if n.Style&yaml.TaggedStyle == 0 && c.lines != nil && c.nonSpecificTag(n) {
			return at(n, "non-specific tag")
		}
		lit, detail := scalar(n)
		if detail != "" {
			return at(n, detail)
		}
		c.buf.Write(lit)
	case yaml.DocumentNode:
		fallthrough
	default:
		return at(n, "unsupported YAML node")
	}

	return nil
}

// quote encodes s as a JSON string.
func quote(s string) []byte {
	b, err := json.Marshal(s)
	if err != nil {
		return []byte(`""`)
	}

	return b
}

// scalar returns the JSON literal of a scalar node, resolved by the YAML 1.2
// core schema (on, yes and 2026-01-01 are strings), or why it has none.
func scalar(n *yaml.Node) (lit []byte, detail string) {
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	tag := ""
	if n.Style&yaml.TaggedStyle != 0 {
		tag = n.ShortTag()
	}

	if tag == "!!str" || (tag == "" && quoted) {
		return quote(n.Value), ""
	}

	resolved, lit, detail := core(n.Value)
	switch {
	case detail != "":
		return nil, detail
	case tag == "" || tag == resolved:
		return lit, ""
	case tag == "!!int" || tag == "!!float" || tag == "!!bool" || tag == "!!null":
		return nil, "value does not match its tag"
	}

	return nil, "custom tag"
}

// core resolves a plain scalar to its core schema tag and JSON literal.
func core(s string) (tag string, lit []byte, detail string) {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return "!!null", []byte("null"), ""
	case "true", "True", "TRUE":
		return "!!bool", []byte("true"), ""
	case "false", "False", "FALSE":
		return "!!bool", []byte("false"), ""
	}

	isInt, isFloat := coreInt.MatchString(s), coreFloat.MatchString(s)
	switch {
	case coreNonNum.MatchString(s):
		return "", nil, "number is not finite"
	case (isInt || isFloat) && len(s) > maxNumberLen:
		return "", nil, fmt.Sprintf("number is longer than %d characters", maxNumberLen)
	case isInt:
		digits, base := strings.TrimPrefix(s, "+"), 10
		if strings.HasPrefix(s, "0o") {
			digits, base = s[2:], 8
		} else if strings.HasPrefix(s, "0x") {
			digits, base = s[2:], 16
		}
		if i, ok := new(big.Int).SetString(digits, base); ok {
			return "!!int", []byte(i.String()), ""
		}
		return "", nil, "number is not an integer"
	case isFloat:
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return "", nil, "number is out of range"
		}
		return "!!float", strconv.AppendFloat(nil, f, 'g', -1, 64), ""
	}

	return "!!str", quote(s), ""
}

// locate implements Document.Position on a YAML tree.
func locate(root *yaml.Node, pointer string) (line, column int, ok bool) {
	if root == nil {
		return 1, 1, false
	}

	n, pos := root, root
	for tok := range strings.SplitSeq(strings.TrimPrefix(pointer, "/"), "/") {
		if pointer == "" {
			break
		}
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		n = deref(n)

		var child *yaml.Node
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content) && child == nil; i += 2 {
				if key := deref(n.Content[i]); key.Kind == yaml.ScalarNode && key.Value == tok {
					pos, child = n.Content[i], n.Content[i+1]
				}
			}
		case yaml.SequenceNode:
			if i, err := strconv.Atoi(tok); err == nil && i >= 0 && i < len(n.Content) {
				pos, child = n.Content[i], n.Content[i]
			}
		case yaml.DocumentNode, yaml.ScalarNode, yaml.AliasNode:
			// Nothing below a scalar; child stays nil.
		}
		if child == nil {
			return max(pos.Line, 1), max(pos.Column, 1), false
		}
		n = child
	}

	return max(pos.Line, 1), max(pos.Column, 1), true
}

// schemaMessage words the schema keywords that a policy author meets most; for
// the others it names the last element of the keyword path, as pkg/schema gives it.
func schemaMessage(keyword string) string {
	switch keyword {
	case "additionalProperties":
		return "unknown key"
	case "required":
		return "a required key is missing"
	case "type":
		return "wrong type"
	case "enum", "const":
		return "value is not one of the allowed values"
	case "pattern", "format":
		return "value does not have the required form"
	case "timeout", "hold", "two_person", "allow_self_approval", "on_unreachable", "context", "include_diff", "grant_validity":
		// dependentRequired of the ask options: the keyword path ends in the option.
		return keyword + " needs approvers"
	}

	return "does not match the schema (" + keyword + ")"
}

// ownForm drops the problems that come from a form the document does not use.
// A decision is a word, { ask: … } or { auto: … }, and the validator reports
// what every form refuses. When a mapping holds exactly one of ask and auto and
// another form calls that key unknown, the word form, the key another form
// requires and that unknown key are left out. In the same way a wrong type is
// left out beside the violation of a form that accepts the type.
func ownForm(root *yaml.Node, problems []schema.Problem) []schema.Problem {
	var own []schema.Problem
	for _, p := range problems {
		has := func(pointer, keyword string) bool {
			return slices.Contains(problems, schema.Problem{Pointer: pointer, Keyword: keyword})
		}
		// used reports whether the decision at pointer has the form key.
		used := func(pointer, key, other string) bool {
			_, _, both := locate(root, pointer+"/"+other)
			return !both && has(pointer, "enum") && has(pointer+"/"+key, "additionalProperties")
		}

		drop := false
		switch p.Keyword {
		case "enum", "required":
			drop = used(p.Pointer, "ask", "auto") || used(p.Pointer, "auto", "ask")
		case "additionalProperties":
			if at, ok := strings.CutSuffix(p.Pointer, "/ask"); ok {
				drop = used(at, "ask", "auto")
			} else if at, ok := strings.CutSuffix(p.Pointer, "/auto"); ok {
				drop = used(at, "auto", "ask")
			}
		case "type":
			drop = has(p.Pointer, "pattern") || has(p.Pointer, "minimum")
		}
		if !drop {
			own = append(own, p)
		}
	}

	return own
}

// validate translates a schema result into positioned diagnostics. Messages name
// pointers and schema keywords, never a value. Every non-nil error produces a
// diagnostic, even when the validator supplies no problems.
func validate(root *yaml.Node, err error, file string) []Diagnostic {
	if err == nil {
		return nil
	}

	var verr *schema.ValidationError
	if !errors.As(err, &verr) {
		return []Diagnostic{{File: file, Line: 1, Column: 1, Code: CodeParse, Message: "cannot parse: the document cannot be validated"}}
	}

	diags := make([]Diagnostic, 0, len(verr.Problems)+1)
	for _, p := range ownForm(root, verr.Problems) {
		line, column, _ := locate(root, p.Pointer)
		ptr := "(root)"
		if p.Pointer != "" {
			ptr = clean(p.Pointer)
		}
		diags = append(diags, Diagnostic{File: file, Line: line, Column: column, Code: CodeSchema, Message: ptr + ": " + schemaMessage(p.Keyword)})
	}

	slices.SortStableFunc(diags, func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), strings.Compare(a.Message, b.Message))
	})
	if verr.Omitted > 0 {
		diags = append(diags, Diagnostic{
			File: file, Line: 1, Column: 1, Code: CodeSchema,
			Message: fmt.Sprintf("(root): %d more schema violations are not listed", verr.Omitted),
		})
	}

	if len(diags) == 0 {
		diags = append(diags, Diagnostic{
			File: file, Line: 1, Column: 1, Code: CodeSchema,
			Message: "(root): document does not match the schema",
		})
	}

	return diags
}
