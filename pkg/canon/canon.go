// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package canon

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxDepth is the deepest nesting of arrays and objects that Transform accepts.
const maxDepth = 512

// ErrInvalid is wrapped by every error that Transform and Marshal return for input that has
// no canonical form. Error messages never include input content; Transform parse errors
// also carry a byte offset.
var ErrInvalid = errors.New("canon: input has no canonical form")

// Transform returns the RFC 8785 canonical form of the JSON text raw: members sorted by
// UTF-16 code units, no insignificant white space, ECMAScript number rendering and minimal
// string escaping. It returns an error and no bytes for invalid JSON, invalid UTF-8, lone
// surrogates, duplicate member names, numbers outside the IEEE 754 double range and nesting
// deeper than 512. Strings are not NFC-normalised; callers normalise before canonicalising.
//
// As the RFC specifies, a number that a double does not represent exactly, such as an integer
// above 2^53, is rounded to the nearest double and not rejected. The size of raw is not
// limited: callers limit it for input that they do not trust. Memory grows with the size and
// not with the depth. The bytes of an object are moved once more for every enclosing object
// whose members are out of order, so the time can grow with size times depth.
func Transform(raw []byte) ([]byte, error) {
	return transform(raw, false)
}

// Marshal returns the RFC 8785 canonical JSON encoding of v, as encoding/json encodes it and
// then Transform. Unlike encoding/json, it returns an error for strings with invalid UTF-8
// and for integers that an IEEE 754 double does not represent exactly, instead of changing
// them.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		// Marshal errors can contain input bytes or arbitrary user-supplied error text.
		return nil, fmt.Errorf("%w: JSON marshaling failed", ErrInvalid)
	}
	// encoding/json replaces invalid UTF-8 with U+FFFD; check the source strings and text.
	if err := checkUTF8(reflect.ValueOf(v), 0); err != nil {
		return nil, err
	}
	return transform(raw, true)
}

// checkUTF8 reports an error for a string with invalid UTF-8 anywhere in the strings, map keys,
// slices, arrays, pointers, interfaces and exported struct fields reachable from v. It skips
// fields that encoding/json always ignores, but not those it drops because of a name conflict.
func checkUTF8(v reflect.Value, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: value nested too deep", ErrInvalid)
	}
	if handled, err := checkMarshalerUTF8(v, false); handled {
		return err
	}
	return checkContentUTF8(v, depth)
}

// checkContentUTF8 is checkUTF8 without regard to the marshalers of v itself.
func checkContentUTF8(v reflect.Value, depth int) error {
	k := v.Kind()
	if k == reflect.String && !utf8.ValidString(v.String()) {
		return fmt.Errorf("%w: invalid UTF-8 in a string", ErrInvalid)
	}
	var children []reflect.Value
	if (k == reflect.Pointer || k == reflect.Interface) && !v.IsNil() {
		children = append(children, v.Elem())
	}
	// Byte slices and arrays are base64 or raw JSON; raw JSON is checked by transform.
	if (k == reflect.Slice || k == reflect.Array) && v.Type().Elem().Kind() != reflect.Uint8 {
		for i := range v.Len() {
			children = append(children, v.Index(i))
		}
	}
	if k == reflect.Map {
		for it := v.MapRange(); it.Next(); {
			key := it.Key()
			if handled, err := checkMarshalerUTF8(key, true); handled {
				if err != nil {
					return err
				}
			} else {
				children = append(children, key)
			}
			children = append(children, it.Value())
		}
	}
	if k == reflect.Struct {
		for i := range v.NumField() {
			f, fv := v.Type().Field(i), v.Field(i)
			if f.Tag.Get("json") == "-" {
				continue // Never encoded.
			}
			if s := embeddedStruct(f, fv); s.IsValid() {
				if depth >= maxDepth {
					return fmt.Errorf("%w: value nested too deep", ErrInvalid)
				}
				// A named field is not flattened, unless encoding/json ignores the name as
				// invalid, so check both forms.
				if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" {
					if _, err := checkMarshalerUTF8(fv, false); err != nil {
						return err
					}
				}
				if err := checkContentUTF8(s, depth+1); err != nil {
					return err
				}
				continue
			}
			if f.IsExported() {
				children = append(children, fv)
			}
		}
	}
	for _, c := range children {
		if err := checkUTF8(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// embeddedStruct returns the struct that field f with value v embeds, directly or by a
// pointer, and the zero Value otherwise. encoding/json flattens the fields of an embedded
// struct without a name in its tag and does not call the marshalers of its type.
func embeddedStruct(f reflect.StructField, v reflect.Value) reflect.Value {
	if f.Anonymous && v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if f.Anonymous && v.Kind() == reflect.Struct {
		return v
	}
	return reflect.Value{}
}

// checkMarshalerUTF8 follows encoding/json's method precedence. Map keys use their
// string value directly, or MarshalText even when MarshalJSON is also implemented.
// Text marshalers must return stable text: encoding/json and this check call them separately.
func checkMarshalerUTF8(v reflect.Value, mapKey bool) (bool, error) {
	if !v.IsValid() || (v.Kind() == reflect.Interface && !mapKey) {
		return false, nil
	}
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return true, nil
	}
	if mapKey && v.Kind() == reflect.String {
		if !utf8.ValidString(v.String()) {
			return true, fmt.Errorf("%w: invalid UTF-8 in a map key", ErrInvalid)
		}
		return true, nil
	}
	if !mapKey && v.CanAddr() && v.Addr().CanInterface() {
		addr := v.Addr().Interface()
		if _, ok := addr.(json.Marshaler); ok {
			return true, nil // Transform checks the raw JSON.
		}
		if text, ok := addr.(encoding.TextMarshaler); ok {
			return true, checkTextUTF8(text)
		}
	}
	if v.CanInterface() {
		value := v.Interface()
		if _, ok := value.(json.Marshaler); ok && !mapKey {
			return true, nil
		}
		if text, ok := value.(encoding.TextMarshaler); ok {
			return true, checkTextUTF8(text)
		}
	}
	return false, nil
}

func checkTextUTF8(text encoding.TextMarshaler) error {
	data, err := text.MarshalText()
	if err != nil {
		return fmt.Errorf("%w: text marshaling failed during validation", ErrInvalid)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 in marshaled text", ErrInvalid)
	}
	return nil
}

// transform parses raw and serialises it canonically. In strict mode, used for the output of
// encoding/json, an integer whose canonical form is neither its own digits nor the exact
// value of the double it parses to is rejected, because the double does not represent it.
func transform(raw []byte, strict bool) ([]byte, error) {
	p := parser{in: raw, strict: strict, out: make([]byte, 0, len(raw))}
	p.skipSpace()
	if err := p.value(0); err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.in) {
		return nil, p.fail("content after the value")
	}
	return p.out, nil
}

type parser struct {
	in      []byte
	pos     int
	strict  bool
	out     []byte // Canonical bytes of the input before pos.
	scratch []byte // Reused by sortMembers.
}

func (p *parser) fail(what string) error {
	return fmt.Errorf("%w: %s at offset %d", ErrInvalid, what, p.pos)
}

func (p *parser) skipSpace() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

// value parses one JSON value at p.pos and appends its canonical bytes to p.out.
func (p *parser) value(depth int) error {
	if p.pos >= len(p.in) {
		return p.fail("unexpected end of input")
	}
	switch c := p.in[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		s, err := p.string()
		if err != nil {
			return err
		}
		p.out = appendString(p.out, s)
		return nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		for _, lit := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(p.in[p.pos:], []byte(lit)) {
				p.pos += len(lit)
				p.out = append(p.out, lit...)
				return nil
			}
		}
		return p.fail("unexpected character")
	}
}

// member is an object member whose canonical bytes, name included, are out[start:end].
type member struct {
	key        []uint16
	start, end int
}

func (p *parser) object(depth int) error {
	if depth > maxDepth {
		return p.fail("nesting too deep")
	}
	p.pos++ // '{'
	p.out = append(p.out, '{')
	var members []member
	seen := map[string]bool{}
	p.skipSpace()
	if p.pos < len(p.in) && p.in[p.pos] == '}' {
		p.pos++
		p.out = append(p.out, '}')
		return nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.in) || p.in[p.pos] != '"' {
			return p.fail("expected a member name")
		}
		start := p.pos
		name, err := p.string()
		if err != nil {
			return err
		}
		if seen[name] {
			p.pos = start
			return p.fail("duplicate member name")
		}
		seen[name] = true
		p.skipSpace()
		if p.pos >= len(p.in) || p.in[p.pos] != ':' {
			return p.fail("expected ':'")
		}
		p.pos++
		p.skipSpace()
		if len(members) > 0 {
			p.out = append(p.out, ',')
		}
		start = len(p.out)
		p.out = append(appendString(p.out, name), ':')
		if err := p.value(depth); err != nil {
			return err
		}
		members = append(members, member{key: utf16.Encode([]rune(name)), start: start, end: len(p.out)})
		p.skipSpace()
		if p.pos < len(p.in) && p.in[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.in) && p.in[p.pos] == '}' {
			p.pos++
			break
		}
		return p.fail("expected ',' or '}'")
	}
	p.sortMembers(members)
	p.out = append(p.out, '}')
	return nil
}

// sortMembers sorts members, which are the last bytes of p.out, by the UTF-16 code units of
// their names.
func (p *parser) sortMembers(members []member) {
	byKey := func(a, b member) int { return slices.Compare(a.key, b.key) }
	if slices.IsSortedFunc(members, byKey) {
		return
	}
	first := members[0].start
	p.scratch = append(p.scratch[:0], p.out[first:]...)
	slices.SortFunc(members, byKey)
	p.out = p.out[:first]
	for i, m := range members {
		if i > 0 {
			p.out = append(p.out, ',')
		}
		p.out = append(p.out, p.scratch[m.start-first:m.end-first]...)
	}
}

func (p *parser) array(depth int) error {
	if depth > maxDepth {
		return p.fail("nesting too deep")
	}
	p.pos++ // '['
	p.out = append(p.out, '[')
	p.skipSpace()
	if p.pos < len(p.in) && p.in[p.pos] == ']' {
		p.pos++
		p.out = append(p.out, ']')
		return nil
	}
	for {
		p.skipSpace()
		if err := p.value(depth); err != nil {
			return err
		}
		p.skipSpace()
		if p.pos < len(p.in) && p.in[p.pos] == ',' {
			p.pos++
			p.out = append(p.out, ',')
			continue
		}
		if p.pos < len(p.in) && p.in[p.pos] == ']' {
			p.pos++
			p.out = append(p.out, ']')
			return nil
		}
		return p.fail("expected ',' or ']'")
	}
}

// string parses a JSON string at p.pos and returns its decoded value.
func (p *parser) string() (string, error) {
	p.pos++ // '"'
	var b []byte
	for {
		if p.pos >= len(p.in) {
			return "", p.fail("unterminated string")
		}
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(b), nil
		case c == '\\':
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			b = utf8.AppendRune(b, r)
		case c < 0x20:
			return "", p.fail("control character in string")
		case c < utf8.RuneSelf:
			b = append(b, c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && size <= 1 {
				return "", p.fail("invalid UTF-8")
			}
			b = append(b, p.in[p.pos:p.pos+size]...)
			p.pos += size
		}
	}
}

// escape decodes one escape sequence, including a surrogate pair, at p.pos.
func (p *parser) escape() (rune, error) {
	if p.pos+1 >= len(p.in) {
		return 0, p.fail("unterminated escape")
	}
	c := p.in[p.pos+1]
	p.pos += 2
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
	default:
		p.pos -= 2
		return 0, p.fail("invalid escape")
	}
	r, err := p.hex4()
	if err != nil {
		return 0, err
	}
	if utf16.IsSurrogate(r) {
		if r >= 0xdc00 || !bytes.HasPrefix(p.in[p.pos:], []byte(`\u`)) {
			return 0, p.fail("lone surrogate")
		}
		p.pos += 2
		lo, err := p.hex4()
		if err != nil {
			return 0, err
		}
		if r = utf16.DecodeRune(r, lo); r == utf8.RuneError {
			return 0, p.fail("lone surrogate")
		}
	}
	return r, nil
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.in) {
		return 0, p.fail("short unicode escape")
	}
	n, err := strconv.ParseUint(string(p.in[p.pos:p.pos+4]), 16, 16)
	if err != nil {
		return 0, p.fail("invalid unicode escape")
	}
	p.pos += 4
	return rune(n), nil
}

// number parses a JSON number at p.pos per the RFC 8259 grammar and appends its rendering
// to p.out.
func (p *parser) number() error {
	start := p.pos
	digits := func() int {
		n := 0
		for p.pos < len(p.in) && p.in[p.pos] >= '0' && p.in[p.pos] <= '9' {
			p.pos++
			n++
		}
		return n
	}
	if p.in[p.pos] == '-' {
		p.pos++
	}
	intStart := p.pos
	if n := digits(); n == 0 || (n > 1 && p.in[intStart] == '0') {
		return p.fail("invalid number")
	}
	integer := true
	if p.pos < len(p.in) && p.in[p.pos] == '.' {
		p.pos++
		integer = false
		if digits() == 0 {
			return p.fail("invalid number")
		}
	}
	if p.pos < len(p.in) && (p.in[p.pos] == 'e' || p.in[p.pos] == 'E') {
		p.pos++
		integer = false
		if p.pos < len(p.in) && (p.in[p.pos] == '+' || p.in[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return p.fail("invalid number")
		}
	}
	lit := string(p.in[start:p.pos])
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		p.pos = start
		return p.fail("number out of range")
	}
	s, err := formatNumber(f)
	if err != nil {
		return err
	}
	if p.strict && integer && s != lit && strconv.FormatFloat(f, 'f', 0, 64) != lit {
		p.pos = start
		return p.fail("integer not exactly representable")
	}
	p.out = append(p.out, s...)
	return nil
}

// formatNumber renders f as ECMAScript Number.prototype.toString does (RFC 8785 §3.2.2.3).
func formatNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: NaN or Infinity", ErrInvalid)
	}
	if f == 0 {
		return "0", nil
	}
	if a := math.Abs(f); a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Go writes at least two exponent digits ("1e-07"); ECMAScript writes none extra.
	if i := len(s) - 2; s[i] == '0' && (s[i-1] == '-' || s[i-1] == '+') {
		s = s[:i] + s[i+1:]
	}
	return s, nil
}

// appendString appends s as a JSON string with the minimal escaping of RFC 8785 §3.2.2.2.
func appendString(out []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			out = append(out, '\\', c)
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if c < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			} else {
				out = append(out, c)
			}
		}
	}
	return append(out, '"')
}
