// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// ErrNotJSON is the error of RedactJSON for input that is not exactly one
// JSON value. It never carries the input.
var ErrNotJSON = errors.New("not one JSON value")

// RedactJSON redacts a JSON document string by string (guard-classification
// §8.4): every string value is redacted in form, with the member name that
// holds it as the key name (array elements take the name of the array), so
// that {"password": "…"} is redacted as an assignment. A number is checked
// the same way and, when a span of it is replaced, becomes the redacted
// string. A member name is kept unless it holds a span itself: then it is
// redacted like a string without a key name (FR-3.12: matches are redacted in
// every log and message). The result is compact JSON
// with members sorted by their output name and then by their input name, so
// two names redacted to the same token both stay, in a fixed order. Numbers
// are kept exactly, and of a repeated member name the last value. Input that is
// not one JSON value, or that is nested deeper than encoding/json accepts (10,000
// levels), gives "" and ErrNotJSON (fail closed: nothing of the input is returned).
func (s *Set) RedactJSON(doc string, form Form) (string, error) {
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", ErrNotJSON
	}
	if strings.TrimSpace(doc[dec.InputOffset():]) != "" {
		return "", ErrNotJSON
	}
	var b strings.Builder
	if err := s.writeValue(&b, v, "", form); err != nil {
		return "", ErrNotJSON
	}
	return b.String(), nil
}

// member is one member of an object: its output (redacted) and input name.
type member struct{ out, in string }

// writeValue writes v, redacted, to b as compact JSON; key is the member name
// that holds v.
func (s *Set) writeValue(b *strings.Builder, v any, key string, form Form) error {
	switch x := v.(type) {
	case string:
		out, _ := s.redact(x, key, form)
		return writeString(b, out)
	case json.Number:
		out, tokens := s.redact(x.String(), key, form)
		if tokens == nil {
			b.WriteString(out)
			return nil
		}
		return writeString(b, out)
	case map[string]any:
		ms := make([]member, 0, len(x))
		for k := range x {
			out, _ := s.redact(k, "", form)
			ms = append(ms, member{out: out, in: k})
		}
		slices.SortFunc(ms, func(a, c member) int {
			if o := strings.Compare(a.out, c.out); o != 0 {
				return o
			}
			return strings.Compare(a.in, c.in)
		})
		b.WriteByte('{')
		for i, m := range ms {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, m.out); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := s.writeValue(b, x[m.in], m.in, form); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := s.writeValue(b, item, key, form); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	default: // bool or null: no span can be in them
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		b.Write(raw)
	}
	return nil
}

// writeString writes v as a JSON string without escaping HTML characters.
func writeString(b *strings.Builder, v string) error {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	b.WriteString(strings.TrimSuffix(buf.String(), "\n"))
	return nil
}
