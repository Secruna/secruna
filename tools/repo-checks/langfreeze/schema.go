// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package langfreeze

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
)

// CompareSchema returns one finding "<JSON pointer>: <what changed>" for every difference
// between the frozen and the current schema that version 1 of the language does not allow.
// Allowed are a new optional key in an object that refuses unknown keys, a new definition,
// and a changed title or description. A keyword that this function does not know must not
// change at all. A text that is not one JSON object with unique names is an error.
func CompareSchema(frozen, current []byte) ([]string, error) {
	was, err := parseSchema(frozen)
	if err != nil {
		return nil, fmt.Errorf("frozen schema: %w", err)
	}

	is, err := parseSchema(current)
	if err != nil {
		return nil, fmt.Errorf("current schema: %w", err)
	}

	c := &comparison{}
	c.node("", was, is, true)

	return c.findings, nil
}

func parseSchema(data []byte) (map[string]any, error) {
	text, err := canon.Transform(data) // refuses a duplicate name and trailing data
	if err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}

	var out map[string]any
	if err := json.Unmarshal(text, &out); err != nil || len(out) == 0 {
		return nil, errors.New("not a JSON object with members")
	}

	return out, nil
}

type comparison struct{ findings []string }

func (c *comparison) add(pointer, format string, args ...any) {
	c.findings = append(c.findings, pointer+": "+fmt.Sprintf(format, args...))
}

// node compares two schemas at one place. additive is false below a keyword that turns an
// addition into a restriction (not, propertyNames).
func (c *comparison) node(at string, was, is any, additive bool) {
	old, ok1 := was.(map[string]any)
	cur, ok2 := is.(map[string]any)

	if !ok1 || !ok2 {
		if !reflect.DeepEqual(was, is) {
			c.add(at, "changed from %s to %s", show(was), show(is))
		}

		return
	}

	for _, key := range union(old, cur) {
		pointer := at + "/" + escape(key)
		a, had := old[key]
		b, has := cur[key]

		switch {
		case key == "title" || key == "description" || key == "$comment":
		case !has:
			c.add(pointer, "was removed (frozen: %s)", show(a))
		case !had:
			c.add(pointer, "was added (%s)", show(b))
		default:
			c.keyword(pointer, key, a, b, additive && closed(old) && closed(cur), additive)
		}
	}
}

// keyword compares the values of one keyword that both schemas have. newKeys tells whether the
// object may get new optional keys.
func (c *comparison) keyword(at, key string, was, is any, newKeys, additive bool) {
	switch key {
	case "properties":
		c.members(at, was, is, newKeys, additive)
	case "$defs":
		c.members(at, was, is, true, additive)
	case "items", "additionalProperties":
		c.node(at, was, is, additive)
	case "not", "propertyNames":
		c.node(at, was, is, false)
	case "oneOf", "anyOf", "allOf":
		a, ok1 := was.([]any)
		b, ok2 := is.([]any)

		if !ok1 || !ok2 || len(a) != len(b) {
			c.add(at, "the list of alternatives changed")
			return
		}

		for i := range a {
			c.node(fmt.Sprintf("%s/%d", at, i), a[i], b[i], additive)
		}
	case "enum":
		c.list(at, was, is, "%s was removed", "%s was added; an older binary does not know the value")
	case "required":
		c.list(at, was, is, "%s is no longer required", "%s became required")
	default:
		if !reflect.DeepEqual(was, is) {
			c.add(at, "changed from %s to %s", show(was), show(is))
		}
	}
}

// members compares two maps from a name to a schema.
func (c *comparison) members(at string, was, is any, newNames, additive bool) {
	old, ok1 := was.(map[string]any)
	cur, ok2 := is.(map[string]any)

	if !ok1 || !ok2 {
		c.add(at, "is not an object")
		return
	}

	for _, name := range union(old, cur) {
		pointer := at + "/" + escape(name)
		a, had := old[name]
		b, has := cur[name]

		switch {
		case !has:
			c.add(pointer, "was removed or renamed")
		case had:
			c.node(pointer, a, b, additive)
		case !newNames:
			c.add(pointer, "is new in an object where an older binary does not reject an unknown key")
		}
	}
}

// list compares two lists as sets and reports each value that only one of them has.
func (c *comparison) list(at string, was, is any, removed, added string) {
	a, ok1 := was.([]any)
	b, ok2 := is.([]any)

	if !ok1 || !ok2 {
		c.add(at, "is not a list")
		return
	}

	without := func(from, other []any, format string) {
		for _, v := range from {
			if !slices.ContainsFunc(other, func(o any) bool { return reflect.DeepEqual(v, o) }) {
				c.add(at, format, show(v))
			}
		}
	}

	without(a, b, removed)
	without(b, a, added)
}

// closed reports whether an object schema refuses unknown keys.
func closed(node map[string]any) bool { return node["additionalProperties"] == false }

func union(a, b map[string]any) []string {
	names := slices.AppendSeq(slices.Collect(maps.Keys(a)), maps.Keys(b))
	slices.Sort(names)

	return slices.Compact(names)
}

// escape is the escaping of one reference token of a JSON pointer (RFC 6901).
func escape(name string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
}

// show renders a value for a message, shortened to one line of readable length.
func show(v any) string {
	text, err := json.Marshal(v)
	if err != nil {
		return "a value that cannot be shown"
	}

	if r := []rune(string(text)); len(r) > 120 {
		return string(r[:120]) + "…"
	}

	return string(text)
}
