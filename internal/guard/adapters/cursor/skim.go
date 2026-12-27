// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Limits of the skim parser (guard-runtime §2.2 step 2).
const (
	maxKeptBytes = 1 << 20 // the kept members together
	maxKeyBytes  = 256     // a top-level member name
	maxSkimDepth = 64      // nesting of any value
	maxScalar    = 64      // a number or literal
)

// errSkim is the error of skim. It is a function, not a package-level variable, so that loading
// the package does no work on the hook's path (guard-runtime §2.1 rule 3, TestInitOrder).
func errSkim() error {
	return fmt.Errorf("%w: not one well-formed JSON object within the limits", ErrPayload)
}

// skimmer reads one JSON object as a stream. A value of a member that is not kept is checked
// for its structure and discarded as it is read; only kept members are copied.
type skimmer struct {
	r    *bufio.Reader
	kept int
	eof  bool
}

// skim returns the members of the top-level object of r whose names are in keep, as raw JSON,
// reading r to its end. Every other member, content in particular, is never held in memory.
// It returns errSkim for input that is not exactly one object, a repeated kept member, a key
// longer than maxKeyBytes, nesting deeper than maxSkimDepth and kept members larger than
// maxKeptBytes together.
func skim(r io.Reader, keep []string) (map[string]json.RawMessage, error) {
	s := &skimmer{r: bufio.NewReader(r)}
	out := map[string]json.RawMessage{}
	if s.next() != '{' {
		return nil, errSkim()
	}
	c := s.next()
	for c != '}' {
		key := append(make([]byte, 0, 32), '"')
		var name string
		if c != '"' || !s.str(&key, maxKeyBytes) || s.next() != ':' || json.Unmarshal(key, &name) != nil {
			return nil, errSkim()
		}
		if _, dup := out[name]; dup {
			return nil, errSkim()
		}
		var value *[]byte
		if slices.Contains(keep, name) {
			value = new([]byte)
		}
		if !s.value(value, 0) {
			return nil, errSkim()
		}
		if value != nil {
			out[name] = *value
		}
		switch c = s.next(); c {
		case ',':
			if c = s.next(); c == '}' {
				return nil, errSkim()
			}
		case '}':
		default:
			return nil, errSkim()
		}
	}
	if s.next(); !s.eof {
		return nil, errSkim()
	}
	return out, nil
}

// next returns the next byte that is not white space; at the end of the input it sets eof and
// returns 0, which no caller accepts as a token.
func (s *skimmer) next() byte {
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			s.eof = true
			return 0
		}
		if b != ' ' && b != '\t' && b != '\n' && b != '\r' {
			return b
		}
	}
}

// put appends bytes to dst, a kept value, within maxKeptBytes; it discards them when dst is nil.
func (s *skimmer) put(dst *[]byte, b ...byte) bool {
	if dst == nil {
		return true
	}
	s.kept += len(b)
	*dst = append(*dst, b...)
	return s.kept <= maxKeptBytes
}

// value reads one JSON value.
func (s *skimmer) value(dst *[]byte, depth int) bool {
	switch c := s.next(); {
	case c == '"':
		return s.put(dst, '"') && s.str(dst, 0)
	case c == '{' || c == '[':
		return depth < maxSkimDepth && s.put(dst, c) && s.container(dst, c, depth+1)
	case c == '-' || (c >= '0' && c <= '9') || c == 't' || c == 'f' || c == 'n':
		return s.scalar(dst, c)
	}
	return false
}

// container reads the rest of an object or array after its opening bracket.
func (s *skimmer) container(dst *[]byte, open byte, depth int) bool {
	end := byte('}')
	if open == '[' {
		end = ']'
	}
	switch c := s.next(); {
	case c == end:
		return s.put(dst, end)
	case s.eof || s.r.UnreadByte() != nil:
		return false
	}
	for {
		if open == '{' && (s.next() != '"' || !s.put(dst, '"') || !s.str(dst, 0) || s.next() != ':' || !s.put(dst, ':')) {
			return false
		}
		if !s.value(dst, depth) {
			return false
		}
		switch s.next() {
		case ',':
			if !s.put(dst, ',') {
				return false
			}
		case end:
			return s.put(dst, end)
		default:
			return false
		}
	}
}

// str reads the rest of a string after its opening quote; limit > 0 bounds its length.
func (s *skimmer) str(dst *[]byte, limit int) bool {
	for n := 0; limit == 0 || n < limit; n++ {
		if dst == nil && !s.skipPlain() {
			return false
		}
		b, err := s.r.ReadByte()
		if err != nil || b < 0x20 || !s.put(dst, b) {
			return false
		}
		switch b {
		case '"':
			return true
		case '\\':
			e, err := s.r.ReadByte()
			if err != nil || !strings.ContainsRune(`"\/bfnrtu`, rune(e)) || !s.put(dst, e) {
				return false
			}
		}
	}
	return false
}

// skipPlain discards the buffered bytes of a skipped string up to the next quote, backslash or
// control character, which str checks; content is mostly such bytes.
func (s *skimmer) skipPlain() bool {
	buf, _ := s.r.Peek(s.r.Buffered()) // never more than is buffered: no read, no error
	n := 0
	for n < len(buf) && buf[n] != '"' && buf[n] != '\\' && buf[n] >= 0x20 {
		n++
	}
	_, err := s.r.Discard(n)
	return err == nil
}

// scalar reads a number or a literal that starts with first.
func (s *skimmer) scalar(dst *[]byte, first byte) bool {
	var buf [maxScalar]byte
	buf[0] = first
	n := 1
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			break
		}
		if !strings.ContainsRune("0123456789+-.eEtruefalsn", rune(b)) {
			if s.r.UnreadByte() != nil {
				return false
			}
			break
		}
		if n == maxScalar {
			return false
		}
		buf[n] = b
		n++
	}
	return json.Valid(buf[:n]) && s.put(dst, buf[:n]...)
}
