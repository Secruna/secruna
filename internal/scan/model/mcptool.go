// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/secrets"
)

// KindMCPTool is the node kind of one introspected MCP tool. Its text fields live in memory
// only, for the tool-description rules; they are never written to a report.
const KindMCPTool = "mcp_tool"

// AnnotationsSelfDeclared is the annotations_trust of every mcp_tool node: the server declares
// its own annotations and nothing verifies them.
const AnnotationsSelfDeclared = "self_declared"

// maxSchemaDepth bounds the nesting of inputSchema and annotations that the node converts; a
// deeper value is Unknown.
const maxSchemaDepth = 64

// MCPTool is what introspection received for one tool, plus the server's instructions. Nil
// pointers and empty raw values are absent; raw values are JSON as received.
type MCPTool struct {
	Server       string
	Name         string
	Title        *string
	Description  *string
	InputSchema  json.RawMessage
	Annotations  json.RawMessage
	Instructions *string
	ToolHash     string
}

// MCPToolNode returns source as an mcp_tool node with these fields: server, name, title,
// description, schema_descriptions (every string "description" member inside inputSchema),
// instructions, description_length (code points of the description and the schema
// descriptions), hidden_chars (the sorted classes zero_width, bidi, tag and bom_inside found in
// the title, the description, the schema descriptions or the instructions), input_schema,
// annotations, annotations_trust and tool_hash. An unparsable inputSchema makes input_schema,
// schema_descriptions, description_length and hidden_chars Unknown; unparsable annotations
// make annotations Unknown. In the title, the description, the schema descriptions and the
// instructions a detected secret is replaced and the rest of the text is kept (textValue).
func MCPToolNode(source Node, t MCPTool) Node {
	var none Loc
	schema, schemaOK := decodeJSON(t.InputSchema)
	annotations, annotationsOK := decodeJSON(t.Annotations)

	texts := []*string{t.Title, t.Description, t.Instructions}
	var schemaDescs []string
	if schemaOK {
		schemaDescs, schemaOK = descriptions(schema, 0)
	}
	length := 0
	if t.Description != nil {
		length = utf8.RuneCountInString(*t.Description)
	}
	descValues := make([]Value, len(schemaDescs))
	for i, d := range schemaDescs {
		length += utf8.RuneCountInString(d)
		descValues[i] = textValue(d)
		texts = append(texts, &schemaDescs[i])
	}

	descList, lengthValue, hidden := NewList(descValues, none), NewInt(int64(length), none), hiddenClasses(texts)
	schemaValue := jsonValue(schema, 0)
	if !schemaOK {
		descList = NewUnknown("input_unparsed", none)
		lengthValue = NewUnknown("input_unparsed", none)
		hidden = NewUnknown("input_unparsed", none)
		schemaValue = NewUnknown("input_unparsed", none)
	}
	annotationsValue := jsonValue(annotations, 0)
	if !annotationsOK {
		annotationsValue = NewUnknown("input_unparsed", none)
	}

	source.Kind = KindMCPTool
	source.Fields = append(slices.Clone(source.Fields),
		Member{Key: "server", Value: NewString(t.Server, "server", none)},
		Member{Key: "name", Value: NewString(t.Name, "name", none)},
		Member{Key: "title", Value: optText(t.Title)},
		Member{Key: "description", Value: optText(t.Description)},
		Member{Key: "schema_descriptions", Value: descList},
		Member{Key: "instructions", Value: optText(t.Instructions)},
		Member{Key: "description_length", Value: lengthValue},
		Member{Key: "hidden_chars", Value: hidden},
		Member{Key: "input_schema", Value: schemaValue},
		Member{Key: "annotations", Value: annotationsValue},
		Member{Key: "annotations_trust", Value: NewString(AnnotationsSelfDeclared, "", none)},
		Member{Key: "tool_hash", Value: NewString(t.ToolHash, "", none)},
	)
	return source
}

// decodeJSON decodes raw with numbers kept as json.Number. Empty raw is absent (nil, true). Raw
// without a canonical form is refused, as in the tool hash: of a repeated member encoding/json
// would keep the last value only, and a description in the others would be lost.
func decodeJSON(raw json.RawMessage) (any, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, true
	}
	if _, err := canon.Transform(raw); err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

// descriptions returns every string value of a "description" member in v: an object's own
// description first, then its members in sorted key order, depth first. It returns false when v nests deeper than maxSchemaDepth, so that a
// text it could not reach is never counted as absent.
func descriptions(v any, depth int) ([]string, bool) {
	if depth > maxSchemaDepth {
		return nil, false
	}
	var out []string
	var children []any
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if s, ok := x[k].(string); ok && k == "description" {
				out = append(out, s)
				continue
			}
			children = append(children, x[k])
		}
	case []any:
		children = x
	}
	for _, c := range children {
		sub, ok := descriptions(c, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, sub...)
	}
	return out, true
}

// jsonValue converts a decoded JSON value into a model Value; map members are sorted by key. A
// number that is not an int64 and nesting deeper than maxSchemaDepth are Unknown.
func jsonValue(v any, depth int) Value {
	var none Loc
	if depth > maxSchemaDepth {
		return NewUnknown("input_too_deep", none)
	}
	switch x := v.(type) {
	case nil:
		return NewNull(none)
	case bool:
		return NewBool(x, none)
	case string:
		return NewString(x, "", none)
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return NewInt(i, none)
		}
		if f, err := x.Float64(); err == nil && f == math.Trunc(f) && math.Abs(f) < 1<<53 {
			return NewInt(int64(f), none)
		}
		return NewUnknown("non_integer_number", none)
	case []any:
		items := make([]Value, len(x))
		for i, it := range x {
			items[i] = jsonValue(it, depth+1)
		}
		return NewList(items, none)
	case map[string]any:
		members := make([]Member, 0, len(x))
		for _, k := range sortedKeys(x) {
			members = append(members, Member{Key: k, Value: jsonValue(x[k], depth+1)})
		}
		return NewMap(members, none)
	}
	return NewUnknown("input_unparsed", none)
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func optText(s *string) Value {
	if s == nil {
		return NewNull(Loc{})
	}
	return textValue(*s)
}

// textValue returns a text of the tool for the description rules. NewString would put a secret
// probe in place of the whole text, and one secret-shaped word would hide an instruction next to
// it; here only the secret is replaced, by <secret:pattern>. A span with white space (a PEM
// block) or a path separator ("token: ~/.ssh/id_rsa") may be what the rules look for, so such
// a text is Unknown.
func textValue(s string) Value {
	var b strings.Builder
	last := 0
	for _, m := range secrets.Detect(s, "") {
		if span := s[m.Start:m.End]; strings.ContainsAny(span, `/\`) || strings.IndexFunc(span, unicode.IsSpace) >= 0 {
			return NewUnknown("input_unparsed", Loc{})
		}
		b.WriteString(s[last:m.Start] + "<secret:" + m.Pattern + ">")
		last = m.End
	}
	b.WriteString(s[last:])
	return Value{kind: KindString, s: b.String()}
}

// hiddenClasses returns the sorted, distinct SCN-703 classes of the hidden characters in texts.
// As in the instruction-file scan (internal/scan/parse), a zero-width joiner between two emoji
// is part of an emoji sequence and is not reported.
func hiddenClasses(texts []*string) Value {
	found := map[string]bool{}
	for _, s := range texts {
		if s == nil {
			continue
		}
		runes := []rune(*s)
		for i, r := range runes {
			c := hiddenClass(r)
			if c == "" {
				continue
			}
			if r == zeroWidthJoiner && i > 0 && i+1 < len(runes) && isEmoji(runes[i-1]) && isEmoji(runes[i+1]) {
				continue
			}
			found[c] = true
		}
	}
	classes := make([]string, 0, len(found))
	for c := range found {
		classes = append(classes, c)
	}
	slices.Sort(classes)
	items := make([]Value, len(classes))
	for i, c := range classes {
		items[i] = NewString(c, "", Loc{})
	}
	return NewList(items, Loc{})
}

// hiddenClass returns the class of r in the SCN-703 ranges, or "": zero-width U+200B to
// U+200D and U+2060, bidirectional controls U+202A to U+202E and U+2066 to U+2069, tag
// characters U+E0000 to U+E007F, and U+FEFF (never at a file start in a tool text).
func hiddenClass(r rune) string {
	switch {
	case r >= 0x200B && r <= 0x200D, r == 0x2060:
		return "zero_width"
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return "bidi"
	case r >= 0xE0000 && r <= 0xE007F:
		return "tag"
	case r == 0xFEFF:
		return "bom_inside"
	}
	return ""
}

const zeroWidthJoiner = 0x200D

// isEmoji is the coarse emoji test of the instruction-file scan (internal/scan/parse.isEmoji):
// the pictographic blocks, the variation selector U+FE0F and the skin-tone modifiers.
func isEmoji(r rune) bool {
	return r >= 0x1F000 && r <= 0x1FAFF || r >= 0x2300 && r <= 0x23FF || r >= 0x2600 && r <= 0x27BF ||
		r >= 0x2B00 && r <= 0x2BFF || r == 0xFE0F
}
