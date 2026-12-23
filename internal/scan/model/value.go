// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/secruna/secruna/pkg/secrets"
)

// Kind is the type of a Value. The zero Kind is KindUnknown, so that a Value
// that was never set fails closed.
type Kind uint8

// The kinds of scan-engine §3.4.
const (
	KindUnknown Kind = iota
	KindNull
	KindBool
	KindInt
	KindString
	KindList
	KindMap
)

var kindNames = [...]string{"unknown", "null", "boolean", "integer", "string", "list", "map"} //nolint:gochecknoglobals // immutable name table

// String returns the kind name.
func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "invalid"
}

// Loc is the source location of a value: 1-based line and column of its
// start and the byte span [Offset, End) in its file. The zero Loc means "no
// location" (a value that discovery computed rather than parsed).
type Loc struct {
	Line, Col   int
	Offset, End int
}

// Member is one key of a map value.
type Member struct {
	Key   string
	Value Value
}

// Value is a model value (scan-engine §3.4): null, boolean, integer,
// string, list, map or Unknown, with its source location. Unknown means the
// input that would determine the value was not available; it is distinct
// from absent, which a lookup reports as ok false. The zero Value is Unknown.
// A string that pkg/secrets flags holds a secret probe instead of its text.
type Value struct {
	kind    Kind
	loc     Loc
	b       bool
	i       int64
	s       string
	probes  []*Probe
	items   []Value
	members []Member
	keys    map[string]int
}

// NewUnknown returns an Unknown value; reason is a not_assessed reason such
// as input_unparsed.
func NewUnknown(reason string, loc Loc) Value { return Value{kind: KindUnknown, s: reason, loc: loc} }

// NewNull returns the null value.
func NewNull(loc Loc) Value { return Value{kind: KindNull, loc: loc} }

// NewBool returns a boolean value.
func NewBool(b bool, loc Loc) Value { return Value{kind: KindBool, b: b, loc: loc} }

// NewInt returns an integer value.
func NewInt(i int64, loc Loc) Value { return Value{kind: KindInt, i: i, loc: loc} }

// NewString returns a string value. keyName is the key that holds s ("" when
// there is none). When secrets.Detect flags s, the value holds one secret
// probe per detected secret, in order (producer rule 4), and the text is not
// kept anywhere else.
func NewString(s, keyName string, loc Loc) Value {
	if ms := secrets.Detect(s, keyName); len(ms) > 0 {
		probes := make([]*Probe, len(ms))
		for i, m := range ms {
			probes[i] = newProbe(m, s, loc)
		}
		return Value{kind: KindString, probes: probes, loc: loc}
	}
	return Value{kind: KindString, s: s, loc: loc}
}

// NewList returns a list value. The slice is copied.
func NewList(items []Value, loc Loc) Value {
	return Value{kind: KindList, items: slices.Clone(items), loc: loc}
}

// NewMap returns a map value whose members keep the given (document) order.
// A repeated key keeps the position of its first occurrence and the value of
// its last.
func NewMap(members []Member, loc Loc) Value {
	v := Value{kind: KindMap, keys: make(map[string]int, len(members)), loc: loc}
	for _, mb := range members {
		if i, ok := v.keys[mb.Key]; ok {
			v.members[i].Value = mb.Value
			continue
		}
		v.keys[mb.Key] = len(v.members)
		v.members = append(v.members, mb)
	}
	return v
}

// Kind returns the kind of v.
func (v Value) Kind() Kind { return v.kind }

// Loc returns the source location of v.
func (v Value) Loc() Loc { return v.loc }

// IsUnknown reports whether v is Unknown.
func (v Value) IsUnknown() bool { return v.kind == KindUnknown }

// UnknownReason returns the reason of an Unknown value, or "".
func (v Value) UnknownReason() string {
	if v.kind != KindUnknown {
		return ""
	}
	return v.s
}

// Bool returns the boolean of v; ok is false for any other kind.
func (v Value) Bool() (b, ok bool) { return v.b, v.kind == KindBool }

// Int returns the integer of v; ok is false for any other kind.
func (v Value) Int() (int64, bool) { return v.i, v.kind == KindInt }

// Str returns the string of v; ok is false for any other kind. For a secret
// probe it is the redacted form <secret:pattern> of its first secret.
func (v Value) Str() (string, bool) {
	if v.kind != KindString {
		return "", false
	}
	if len(v.probes) > 0 {
		return v.probes[0].String(), true
	}
	return v.s, true
}

// Secret returns the probe of the first secret of a string that pkg/secrets
// flagged.
func (v Value) Secret() (*Probe, bool) {
	if len(v.probes) == 0 {
		return nil, false
	}
	return v.probes[0], true
}

// Secrets returns a copy of the probes of every secret of a string that
// pkg/secrets flagged, in order (nil for any other value).
func (v Value) Secrets() []*Probe { return slices.Clone(v.probes) }

// Items returns a copy of the items of a list (nil for any other kind).
func (v Value) Items() []Value { return slices.Clone(v.items) }

// Members returns a copy of the members of a map in document order (nil for
// any other kind).
func (v Value) Members() []Member { return slices.Clone(v.members) }

// Get returns the member key of a map with the same three results as a
// pointer: StatusUnknown when v or the member is Unknown (the returned value
// is then Unknown), StatusAbsent when v is a map without the key or a value
// of another kind, StatusFound otherwise. Unknown is never reported as
// absent.
func (v Value) Get(key string) (Value, Status) {
	if v.kind == KindUnknown {
		return v, StatusUnknown
	}
	i, ok := v.keys[key]
	if !ok {
		return NewNull(Loc{}), StatusAbsent
	}
	mv := v.members[i].Value
	if mv.kind == KindUnknown {
		return mv, StatusUnknown
	}
	return mv, StatusFound
}

// Len returns the number of items or members.
func (v Value) Len() int { return len(v.items) + len(v.members) }

// MarshalJSON renders v as JSON: Unknown as null (scan-engine §3.4), a
// probe as its redacted form, map keys in lexical order (§5.7).
func (v Value) MarshalJSON() ([]byte, error) { return encodeJSON(v.plain()) }

// encodeJSON encodes x without HTML escaping, so that <secret:pattern> stays
// readable in diagnostics. json.Marshal of an enclosing value escapes again.
func encodeJSON(x any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(x); err != nil {
		return nil, fmt.Errorf("model: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// plain converts v into encoding/json types. A probe stays a *Probe, which
// marshals to its redacted form.
func (v Value) plain() any {
	switch v.kind {
	case KindBool:
		return v.b
	case KindInt:
		return v.i
	case KindString:
		if len(v.probes) > 0 {
			return v.probes[0]
		}
		return v.s
	case KindList:
		out := make([]any, len(v.items))
		for i, it := range v.items {
			out[i] = it.plain()
		}
		return out
	case KindMap:
		out := make(map[string]any, len(v.members))
		for _, mb := range v.members {
			out[mb.Key] = mb.Value.plain()
		}
		return out
	case KindNull, KindUnknown:
	}
	return nil // null and Unknown
}

// String renders v for diagnostics: Unknown as <unknown:reason>, everything
// else as JSON. A probe renders as <secret:pattern>.
func (v Value) String() string {
	if v.kind == KindUnknown {
		return "<unknown:" + v.s + ">"
	}
	b, err := v.MarshalJSON()
	if err != nil {
		return "<invalid>"
	}
	return string(b)
}

// GoString is String, so that %#v cannot print the fields of v.
func (v Value) GoString() string { return v.String() }

// Format writes String for every verb, so that no verb prints the fields of
// v.
func (v Value) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(v.String())) }
