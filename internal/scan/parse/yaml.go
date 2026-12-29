// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// The yaml parser of scan-engine §3.1: workflow files,
// action.yml, compose files and Taskfiles become a tree whose keys and values
// carry the line and column of their yaml.Node. Anchors, aliases and merge
// keys are resolved under the limits of §3.2, counted while expanding; only
// the first document is used (rule 3). Values are addressed by JSON pointer
// (RFC 6901) over the decoded document.

// YAMLKind is the type of a value in a YAML tree.
type YAMLKind uint8

// The kinds of YAML values. The scalar kinds follow the YAML 1.2 core schema
// of the library, so that on, yes and off are strings.
const (
	YAMLMap YAMLKind = iota + 1
	YAMLSeq
	YAMLString
	YAMLInt
	YAMLFloat
	YAMLBool
	YAMLNull
	YAMLOther // timestamps, binary and explicitly tagged scalars; Tag says which
)

// String returns the name of the kind.
func (k YAMLKind) String() string {
	switch k {
	case YAMLMap:
		return "map"
	case YAMLSeq:
		return "seq"
	case YAMLString:
		return "string"
	case YAMLInt:
		return "int"
	case YAMLFloat:
		return "float"
	case YAMLBool:
		return "bool"
	case YAMLNull:
		return "null"
	case YAMLOther:
		return "other"
	default:
		return "unknown"
	}
}

// YAMLPos is a 1-based line and column; columns count Unicode code points
// after the BOM is removed. An anchor and a tag are part of their node: the
// position of a value that has one is that of the anchor or tag.
type YAMLPos struct{ Line, Column int }

// YAMLValue is one value of the tree. A value reached through an alias or a
// merge key is a copy that keeps the position of its anchored source.
type YAMLValue struct {
	Kind YAMLKind
	// Tag is the short tag of the node (!!str, !!int, !!map, or a local tag).
	Tag string
	// Text is the scalar text: decoded for quoted scalars, as written otherwise.
	Text    string
	Pos     YAMLPos
	Members []YAMLMember // YAMLMap: merged keys first, then the explicit keys in source order
	Elems   []*YAMLValue // YAMLSeq
	// blockScalar preserves literal/folded style for script source positions.
	blockScalar bool
}

// YAMLMember is one key of a mapping. A non-string key is named by its
// scalar text.
type YAMLMember struct {
	Name   string
	KeyPos YAMLPos
	Value  *YAMLValue
}

// YAMLDoc is the first document of a YAML file. Root is nil for a file
// without a document.
type YAMLDoc struct {
	Root *YAMLValue
}

var yamlErrorLine = regexp.MustCompile(`^yaml: line ([0-9]+): `)

// yamlReader hands the file to the library and stops it when the parse budget
// has ended. The library reads small pieces as it goes, so that a slow decode
// ends at the next check.
type yamlReader struct {
	scan    scanner
	off     int
	expired bool
}

func (r *yamlReader) Read(p []byte) (int, error) {
	if r.expired = r.expired || r.scan.expired(r.off); r.expired {
		return 0, context.DeadlineExceeded
	}
	if r.off == len(r.scan.data) {
		return 0, io.EOF
	}
	n := copy(p, r.scan.data[r.off:])
	r.off += n
	return n, nil
}

// YAML parses one YAML file after the pre-scan of §3.2. It returns the tree
// and warnings (yaml_multi_document, duplicate_key), or no tree and exactly
// one diagnostic that replaces the parse. A later document that does not parse
// is only a warning; text after the first document that no marker introduces is
// a parse_error of the file.
func YAML(ctx context.Context, in Input) (*YAMLDoc, []Diagnostic) {
	data := bytes.TrimPrefix(in.Data, []byte("\xEF\xBB\xBF"))
	pre := in
	pre.Data, pre.Syntax = data, SyntaxYAML
	if d, ok := Prescan(ctx, pre); !ok {
		return nil, []Diagnostic{d}
	}
	at := Location{Unit: in.Unit, Path: in.Path}
	r := &yamlReader{scan: scanner{ctx: ctx, data: data, at: at}}
	dec := yaml.NewDecoder(r)
	var first yaml.Node
	err := dec.Decode(&first)
	if r.expired {
		return nil, []Diagnostic{r.scan.timeout()}
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			return &YAMLDoc{}, nil
		}
		d := yamlSyntaxError(at, err)
		if d.Line == 0 && yamlFailsOnFirstLine(data) {
			d.Line = 1
		}
		return nil, []Diagnostic{d}
	}
	doc := &YAMLDoc{}
	b := &yamlBuilder{ctx: ctx, at: at}
	if len(first.Content) > 0 {
		root, d := b.build(first.Content[0], 1)
		if d != nil {
			return nil, []Diagnostic{*d}
		}
		doc.Root = root
	}
	var next yaml.Node
	err = dec.Decode(&next)
	if r.expired {
		return nil, []Diagnostic{r.scan.timeout()}
	}
	if errors.Is(err, io.EOF) {
		return doc, b.diags
	}
	multi, msg := at, "only the first document is used"
	multi.Line = next.Line
	if err != nil {
		off, line, found := yamlSecondDocument(data)
		if found {
			r = &yamlReader{scan: scanner{ctx: ctx, data: data[:off], at: at}}
			found = yamlSingleDocument(r)
			if r.expired {
				return nil, []Diagnostic{r.scan.timeout()}
			}
		}
		if !found {
			return nil, []Diagnostic{yamlTrailingError(at, err)}
		}
		multi.Line, msg = line, msg+"; the next one does not parse"
	}
	b.diags = append(b.diags, NewDiagnostic(CodeYAMLMultiDocument, multi, msg))
	return doc, b.diags
}

// yamlSecondDocument returns the offset and the line where the second document
// of data begins: the second --- marker, or the first content after a ...
// marker. A marker at the start of a line cannot occur inside a value, so no
// parse is needed. Lines end at LF, CRLF and CR, as in the library.
func yamlSecondDocument(data []byte) (off, line int, found bool) {
	started, ended := false, false
	for line = 1; off < len(data); line++ {
		end, next := len(data), len(data)
		if i := bytes.IndexAny(data[off:], "\r\n"); i >= 0 {
			end = off + i
			next = end + 1
			if bytes.HasPrefix(data[end:], []byte("\r\n")) {
				next++
			}
		}
		text := data[off:end]
		content := bytes.TrimLeft(text, " \t")
		switch {
		case yamlMarker(text, "..."):
			ended = started
		case len(content) == 0 || content[0] == '#':
		case ended, started && yamlMarker(text, "---"):
			return off, line, true
		case !started:
			// The directives of the first document stand before its marker.
			started = text[0] != '%'
		}
		off = next
	}
	return 0, 0, false
}

// yamlMarker reports whether line starts with the document marker m.
func yamlMarker(line []byte, m string) bool {
	rest, ok := bytes.CutPrefix(line, []byte(m))
	return ok && (len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t')
}

// yamlSingleDocument reports whether r holds one document and nothing after it.
func yamlSingleDocument(r *yamlReader) bool {
	dec := yaml.NewDecoder(r)
	var n yaml.Node
	return dec.Decode(&n) == nil && errors.Is(dec.Decode(&n), io.EOF)
}

// yamlTrailingError is the parse_error for text after the first document that
// is no document of its own. The library gives the line before the text when
// it misses a marker there, and no line for an error on the first line.
func yamlTrailingError(at Location, err error) Diagnostic {
	d := yamlSyntaxError(at, err)
	if d.Line == 0 || strings.HasSuffix(err.Error(), "did not find expected <document start>") {
		d.Line++
	}
	return d
}

// yamlSyntaxError converts a library error ("yaml: line 3: <reason>") into a
// parse_error at that line; the reason is cleaned by NewDiagnostic. The
// library keeps the column to itself, so the diagnostic has none.
func yamlSyntaxError(at Location, err error) Diagnostic {
	msg := err.Error()
	if m := yamlErrorLine.FindStringSubmatch(msg); m != nil {
		at.Line, _ = strconv.Atoi(m[1])
		msg = msg[len(m[0]):]
	}
	return NewDiagnostic(CodeParseError, at, strings.TrimPrefix(msg, "yaml: "))
}

// yamlFailsOnFirstLine tells the two kinds of library errors without a line
// apart: the library omits the line of an error on the first line, and it
// knows none for others, such as an unknown anchor. Behind an empty line the
// first kind gets a line number, the second still has none.
func yamlFailsOnFirstLine(data []byte) bool {
	var n yaml.Node
	err := yaml.NewDecoder(io.MultiReader(strings.NewReader("\n"), bytes.NewReader(data))).Decode(&n)
	return err != nil && yamlErrorLine.MatchString(err.Error())
}

// yamlBuilder converts yaml.Node trees into YAMLValue trees and counts nodes
// after alias expansion and alias references, so that an alias bomb stops
// at the first limit it reaches.
type yamlBuilder struct {
	ctx     context.Context
	at      Location
	nodes   int
	aliases int
	path    []string // pointer segments of the value being built
	// mergeValue is set while the value of a merge key is handed to build: a
	// sequence there adds no pointer segments, because its elements become
	// members of the mapping that merges them.
	mergeValue bool
	diags      []Diagnostic
	// dups holds the source keys already reported as duplicate_key, so that a
	// mapping expanded again through an alias does not repeat the warning.
	dups map[*yaml.Node]bool
}

// yamlCheckNodes is how often, in nodes, the builder checks the context.
const yamlCheckNodes = 4096

func (b *yamlBuilder) fail(n *yaml.Node, code Code, msg string) *Diagnostic {
	at := b.at
	at.Line, at.Column = n.Line, n.Column
	d := NewDiagnostic(code, at, msg)
	return &d
}

func (b *yamlBuilder) limit(n *yaml.Node, l Limit) *Diagnostic {
	d := b.fail(n, CodeParseLimitExceeded, "limit: "+string(l))
	d.Limit = l
	return d
}

// tooManyMembers is the limit diagnostic of the mapping being built.
func (b *yamlBuilder) tooManyMembers(n *yaml.Node) *Diagnostic {
	d := b.limit(n, LimitMembers)
	d.Key = b.pointer()
	return d
}

func (b *yamlBuilder) pointer() string {
	var s strings.Builder
	for _, seg := range b.path {
		s.WriteByte('/')
		s.WriteString(strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1"))
	}
	return s.String()
}

func yamlScalarKind(tag string) YAMLKind {
	switch tag {
	case "!!str":
		return YAMLString
	case "!!int":
		return YAMLInt
	case "!!float":
		return YAMLFloat
	case "!!bool":
		return YAMLBool
	case "!!null":
		return YAMLNull
	default:
		return YAMLOther
	}
}

// build converts the node at the given nesting depth; an alias is expanded
// into a copy of its anchored node.
func (b *yamlBuilder) build(n *yaml.Node, depth int) (*YAMLValue, *Diagnostic) {
	mergeValue := b.mergeValue
	b.mergeValue = false
	for n.Kind == yaml.AliasNode {
		b.aliases++
		if b.aliases > MaxYAMLAliases {
			return nil, b.limit(n, LimitYAMLAliases)
		}
		if n.Alias == nil {
			return nil, b.fail(n, CodeParseError, "unknown anchor")
		}
		n = n.Alias
	}
	if depth > MaxDepth {
		return nil, b.limit(n, LimitDepth)
	}
	b.nodes++
	if b.nodes > MaxYAMLNodes {
		return nil, b.limit(n, LimitYAMLNodes)
	}
	if b.nodes%yamlCheckNodes == 0 && b.ctx.Err() != nil {
		return nil, b.fail(n, CodeParseTimeout, "parse wall-time budget exceeded")
	}
	v := &YAMLValue{Tag: n.ShortTag(), Pos: YAMLPos{Line: n.Line, Column: n.Column}}
	switch n.Kind {
	case yaml.ScalarNode:
		v.Kind, v.Text = yamlScalarKind(v.Tag), n.Value
		v.blockScalar = n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
	case yaml.SequenceNode:
		v.Kind = YAMLSeq
		v.Elems = make([]*YAMLValue, 0, len(n.Content))
		outer := len(b.path)
		for i, c := range n.Content {
			if !mergeValue {
				b.path = append(b.path, strconv.Itoa(i))
			}
			e, d := b.build(c, depth+1)
			b.path = b.path[:outer]
			if d != nil {
				return nil, d
			}
			v.Elems = append(v.Elems, e)
		}
	case yaml.MappingNode:
		v.Kind = YAMLMap
		if d := b.mapping(v, n, depth); d != nil {
			return nil, d
		}
	case yaml.DocumentNode, yaml.AliasNode:
		return nil, b.fail(n, CodeParseError, "unexpected node")
	default:
		return nil, b.fail(n, CodeParseError, "unexpected node")
	}
	return v, nil
}

// isYAMLMerge reports whether a key node is the merge key <<. An alias stands
// for its anchored node, so an alias of a merge key is one too; build has
// refused an alias without a node before.
func isYAMLMerge(k *yaml.Node) bool {
	for k.Kind == yaml.AliasNode {
		k = k.Alias
	}
	return k.Kind == yaml.ScalarNode && k.Value == "<<" && k.ShortTag() == "!!merge"
}

// mapping fills the members of v. Explicit keys win over merged keys; among
// merged mappings the earlier one wins. A repeated explicit key keeps the
// last value and emits duplicate_key with the position of the first one. A
// repeated merge key emits it too, and all its mappings are merged.
// MaxObjectMembers holds for the keys as written and for the members of v.
// MaxArrayElements needs no check: MaxYAMLNodes stops such a sequence first.
func (b *yamlBuilder) mapping(v *YAMLValue, n *yaml.Node, depth int) *Diagnostic {
	var explicit, merged []YAMLMember
	index := map[string]int{}
	first := map[string]*yaml.Node{}
	mergedSeen := map[string]bool{}
	var firstMerge *yaml.Node
	outer := len(b.path)
	for i := 0; i+1 < len(n.Content); i += 2 {
		kn, vn := n.Content[i], n.Content[i+1]
		if i/2 >= MaxObjectMembers {
			return b.tooManyMembers(kn)
		}
		key, d := b.build(kn, depth+1)
		if d != nil {
			return d
		}
		if key.Kind == YAMLMap || key.Kind == YAMLSeq {
			return b.fail(kn, CodeParseError, "complex mapping key")
		}
		merge := isYAMLMerge(kn)
		if !merge {
			b.path = append(b.path, key.Text)
		} else if firstMerge == nil {
			firstMerge = kn
		} else {
			b.duplicate(firstMerge, kn, "all are merged and the earlier value of a key is used")
		}
		b.mergeValue = merge
		val, d := b.build(vn, depth+1)
		if d == nil && merge {
			d = b.merge(kn, val, &merged, mergedSeen)
		} else if d == nil {
			m := YAMLMember{Name: key.Text, KeyPos: key.Pos, Value: val}
			if j, dup := index[key.Text]; dup {
				b.duplicate(first[key.Text], kn, "the last is used")
				explicit[j] = m
			} else {
				index[key.Text], first[key.Text] = len(explicit), kn
				explicit = append(explicit, m)
			}
		}
		b.path = b.path[:outer]
		if d != nil {
			return d
		}
	}
	for _, m := range merged {
		if _, overridden := index[m.Name]; !overridden {
			v.Members = append(v.Members, m)
		}
	}
	v.Members = append(v.Members, explicit...)
	if len(v.Members) > MaxObjectMembers {
		return b.tooManyMembers(n)
	}
	return nil
}

// duplicate emits duplicate_key for a source key the first time it is met, with
// the effect of the repetition; anchors precede their aliases, so the pointer is
// the anchored mapping's.
func (b *yamlBuilder) duplicate(first, kn *yaml.Node, effect string) {
	if b.dups[kn] {
		return
	}
	if b.dups == nil {
		b.dups = map[*yaml.Node]bool{}
	}
	b.dups[kn] = true
	d := b.fail(kn, CodeDuplicateKey, fmt.Sprintf("duplicate mapping key: first at line %d column %d, again at line %d column %d; %s",
		first.Line, first.Column, kn.Line, kn.Column, effect))
	d.Key = b.pointer()
	b.diags = append(b.diags, *d)
}

// merge adds the members of a merge value (a mapping or a sequence of
// mappings) that no earlier merged mapping set.
func (b *yamlBuilder) merge(kn *yaml.Node, val *YAMLValue, merged *[]YAMLMember, seen map[string]bool) *Diagnostic {
	sources := []*YAMLValue{val}
	if val.Kind == YAMLSeq {
		sources = val.Elems
	}
	for _, s := range sources {
		if s.Kind != YAMLMap {
			return b.fail(kn, CodeParseError, "merge value is not a mapping")
		}
		for _, m := range s.Members {
			if !seen[m.Name] {
				seen[m.Name] = true
				*merged = append(*merged, m)
			}
		}
	}
	return nil
}

// Lookup resolves an RFC 6901 pointer against the tree.
func (d *YAMLDoc) Lookup(pointer string) (*YAMLValue, bool) {
	if d == nil || d.Root == nil || (pointer != "" && pointer[0] != '/') {
		return nil, false
	}
	v := d.Root
	if pointer == "" {
		return v, true
	}
	for _, raw := range strings.Split(pointer[1:], "/") {
		seg, ok := unescapePointer(raw)
		if !ok {
			return nil, false
		}
		if v = v.child(seg); v == nil {
			return nil, false
		}
	}
	return v, true
}

func (v *YAMLValue) child(seg string) *YAMLValue {
	switch v.Kind {
	case YAMLMap:
		for _, m := range v.Members {
			if m.Name == seg {
				return m.Value
			}
		}
	case YAMLSeq:
		if seg == "" || (len(seg) > 1 && seg[0] == '0') || strings.TrimLeft(seg, "0123456789") != "" {
			return nil
		}
		if i, err := strconv.Atoi(seg); err == nil && i < len(v.Elems) {
			return v.Elems[i]
		}
	case YAMLString, YAMLInt, YAMLFloat, YAMLBool, YAMLNull, YAMLOther:
		return nil
	}
	return nil
}

// unescapePointer decodes ~1 and ~0 of one pointer segment; any other use
// of ~ is invalid.
func unescapePointer(s string) (string, bool) {
	if !strings.Contains(s, "~") {
		return s, true
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '~' {
			out.WriteByte(s[i])
			continue
		}
		if i+1 == len(s) || (s[i+1] != '0' && s[i+1] != '1') {
			return "", false
		}
		if s[i+1] == '0' {
			out.WriteByte('~')
		} else {
			out.WriteByte('/')
		}
		i++
	}
	return out.String(), true
}
