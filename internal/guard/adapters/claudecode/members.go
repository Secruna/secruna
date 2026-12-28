// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"bytes"
	"encoding/json"
)

// jsonSpace is the white space of JSON.
const jsonSpace = " \t\r\n"

// objectMembers returns the members of the JSON object doc by their exact names. The values are
// parts of doc and not copies, so a member that is dropped, such as a tool output, costs no
// memory; a caller that keeps one longer than doc copies it (see document).
//
// It reports false for any other document and for a repeated member name, also of a member the
// adapter does not read: the readers of such a payload may disagree on which value counts.
func objectMembers(doc []byte) (map[string]json.RawMessage, bool) {
	rest := bytes.TrimLeft(doc, jsonSpace)
	if len(rest) == 0 || rest[0] != '{' || !json.Valid(doc) {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for rest = rest[1:]; ; {
		rest = bytes.TrimLeft(rest, jsonSpace+",")
		if rest[0] == '}' {
			return out, true
		}
		var name string
		n := valueLen(rest)
		if json.Unmarshal(rest[:n], &name) != nil {
			return nil, false
		}
		if _, repeated := out[name]; repeated {
			return nil, false
		}
		rest = bytes.TrimLeft(rest[n:], jsonSpace+":")
		n = valueLen(rest)
		out[name], rest = json.RawMessage(rest[:n:n]), rest[n:]
	}
}

// valueLen returns the length of the JSON value that v starts with. v is the rest of an object
// that json.Valid accepted, so every string and bracket is closed and a bracket follows the value.
func valueLen(v []byte) int {
	depth := 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '"':
			for i++; v[i] != '"'; i++ {
				if v[i] == '\\' {
					i++ // the escaped character is not the end of the string
				}
			}
		case '{', '[':
			depth++
			continue
		case '}', ']':
			depth--
		default:
			if depth == 0 { // a number, true, false or null
				return bytes.IndexAny(v, jsonSpace+",}]")
			}
			continue
		}
		if depth == 0 {
			return i + 1
		}
	}
	return len(v)
}
