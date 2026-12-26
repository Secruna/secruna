// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"strings"
	"unicode"
)

// Codes of policy-language A.9 that Parse reports.
const (
	CodeParse   = "POL-E001" // not valid YAML or JSON, duplicate key, refused tag, a limit
	CodeSchema  = "POL-E002" // schema violation: unknown key, wrong type, missing required key
	CodeVersion = "POL-E003" // language version not supported by this binary
)

// maxCleanRunes bounds the document text (a key name, a pointer) one message carries.
const maxCleanRunes = 120

// Diagnostic is one validation message with the position of the key it is about.
type Diagnostic struct {
	File    string
	Line    int // 1-based
	Column  int // 1-based
	Code    string
	Message string
}

// String renders the message in the form of A.9: <file>:<line>:<column>: <code> <message>.
func (d Diagnostic) String() string {
	return fmt.Sprintf("%s:%d:%d: %s %s", clean(d.File), d.Line, d.Column, d.Code, d.Message)
}

// Error is the error of Parse: the document was refused, for the listed reasons.
type Error struct {
	// Diagnostics has at least one entry. They are sorted by position, except
	// that the count of violations that are not listed, at 1:1, comes last.
	Diagnostics []Diagnostic
}

// Error returns one line per diagnostic.
func (e *Error) Error() string {
	lines := make([]string, len(e.Diagnostics))
	for i, d := range e.Diagnostics {
		lines[i] = d.String()
	}

	return strings.Join(lines, "\n")
}

// clean makes a file name, key name or pointer fit for one message line:
// unprintable characters become '?' and the text is cut at maxCleanRunes. The
// messages of Parse carry no value of the document (SEC-4) except one: POL-E003
// names the unsupported version, an integer written in at most maxNumberLen
// characters.
func clean(s string) string {
	var sb strings.Builder
	for i, r := range []rune(s) {
		if i == maxCleanRunes {
			sb.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
