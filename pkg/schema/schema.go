// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// Names of the embedded schemas: the file name in schemas/ without ".schema.json".
const (
	BaselineV1   = "baseline-v1"
	PRBaseV1     = "pr-base-v1"
	FeedV1       = "feed-v1"
	LockV1       = "lock-v1"
	RuleV1       = "rule-v1"
	ScanConfigV1 = "scan-config-v1"
	ScanV1       = "scan-v1"
)

// MaxDocumentSize is the largest document Validate accepts, in bytes.
const MaxDocumentSize = 16 << 20

// MaxDocumentDepth is the deepest nesting of arrays and objects Validate
// accepts. It equals the limit of pkg/canon, so a document that has a canonical
// form is never refused for its depth.
const MaxDocumentDepth = 512

// maxProblems bounds the problems one ValidationError lists.
const maxProblems = 20

// maxTokenRunes bounds one member name in the text of a ValidationError.
const maxTokenRunes = 64

// Errors of Validate. None of them carries any part of the document.
var (
	ErrUnknownSchema = errors.New("schema: unknown schema name")
	ErrNotJSON       = errors.New("schema: document is not exactly one JSON value")
	ErrTooLarge      = errors.New("schema: document too large")
	ErrTooDeep       = errors.New("schema: document nested too deep")
	errLoad          = errors.New("schema: no network or file loading; only the embedded schemas resolve")
)

// The schemas, copied from schemas/ by tools/gen/schemacopy.
//
//go:embed schemas/*.schema.json
var files embed.FS

// Problem is one failed keyword: the JSON pointer of the failing value in the
// document and the schema keyword that failed. For additionalProperties
// the pointer names the unknown member itself.
type Problem struct {
	Pointer string
	Keyword string
}

// ValidationError is returned when a document does not match its schema. Its
// text is built from pointers and keywords only, never from a value of the
// document or from the library's message (SEC-4). A pointer can hold a member
// name of the document, so the text cuts long names and replaces unprintable
// characters; Problem.Pointer is exact.
type ValidationError struct {
	Schema   string
	Problems []Problem // sorted, at most maxProblems
	Omitted  int       // problems beyond maxProblems
}

// Error lists the problems as "pointer (keyword)".
func (e *ValidationError) Error() string {
	var sb strings.Builder

	_, _ = fmt.Fprintf(&sb, "schema: document does not match %s:", e.Schema)

	for i, p := range e.Problems {
		if i > 0 {
			sb.WriteByte(';')
		}

		ptr := printable(p.Pointer)
		if ptr == "" {
			ptr = "(root)"
		}

		_, _ = fmt.Fprintf(&sb, " %s (%s)", ptr, p.Keyword)
	}

	if e.Omitted > 0 {
		_, _ = fmt.Fprintf(&sb, "; and %d more", e.Omitted)
	}

	return sb.String()
}

// Names returns the names of the embedded schemas, sorted.
func Names() []string {
	entries, err := files.ReadDir("schemas")
	if err != nil {
		return nil
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e.Name(), ".schema.json"))
	}

	slices.Sort(names)

	return names
}

// Source returns the bytes of the embedded schema name.
func Source(name string) ([]byte, bool) {
	if !slices.Contains(Names(), name) {
		return nil, false
	}

	b, err := files.ReadFile("schemas/" + name + ".schema.json")

	return b, err == nil
}

// Validate validates doc, one JSON value, against the embedded schema name
// (draft 2020-12). It returns nil only when the document matches; an unknown
// name, an oversized, too deeply nested or unparsable document and a schema that
// does not compile are errors. It compiles the schema on every call; use a Validator for many
// documents.
func Validate(name string, doc []byte) error {
	v, err := NewValidator(name)
	if err != nil {
		return err
	}

	return v.Validate(doc)
}

// Validator is one embedded schema, compiled once. It is safe for concurrent
// use. The zero value accepts no document.
type Validator struct {
	name   string
	schema *jsonschema.Schema
}

// NewValidator compiles the embedded schema name.
func NewValidator(name string) (*Validator, error) {
	sch, err := compile(name)
	if err != nil {
		return nil, err
	}

	return &Validator{name: name, schema: sch}, nil
}

// Validate validates doc like the function Validate.
func (v *Validator) Validate(doc []byte) error {
	if v == nil || v.schema == nil {
		return ErrUnknownSchema
	}

	if len(doc) > MaxDocumentSize {
		return ErrTooLarge
	}

	if tooDeep(doc) {
		return ErrTooDeep
	}

	value, err := decode(doc)
	if err != nil {
		return err
	}

	err = v.schema.Validate(value)
	if err == nil {
		return nil
	}

	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		return fmt.Errorf("schema: validation against %s failed", v.name)
	}

	problems := leaves(verr, nil)
	slices.SortFunc(problems, func(a, b Problem) int {
		return strings.Compare(a.Pointer+"\x00"+a.Keyword, b.Pointer+"\x00"+b.Keyword)
	})
	problems = slices.Compact(problems)

	out := &ValidationError{Schema: v.name, Problems: problems}
	if len(problems) > maxProblems {
		out.Problems, out.Omitted = problems[:maxProblems], len(problems)-maxProblems
	}

	return out
}

// compile compiles the embedded schema name with a loader that resolves no
// URL: only the embedded schema and the built-in metaschemas are known (S5).
func compile(name string) (*jsonschema.Schema, error) {
	src, ok := Source(name)
	if !ok {
		return nil, ErrUnknownSchema
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("schema: embedded %s is not JSON: %w", name, err)
	}

	url := "embedded:///" + name + ".schema.json"

	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(offline{})

	// The policy language v1 is frozen: it accepts a reference that is not a URI.
	if name != PolicyV1 {
		c.AssertFormat()
	}

	if err := c.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("schema: add %s: %w", name, err)
	}

	sch, err := c.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("schema: compile %s: %w", name, err)
	}

	return sch, nil
}

// offline refuses every URL.
type offline struct{}

func (offline) Load(string) (any, error) { return nil, errLoad }

// tooDeep reports whether arrays and objects nest deeper than MaxDocumentDepth.
// It counts brackets outside strings and does not check the syntax; decode does.
func tooDeep(doc []byte) bool {
	depth, inString := 0, false

	for i := 0; i < len(doc); i++ {
		switch c := doc[i]; {
		case inString && c == '\\':
			i++ // the escaped character
		case c == '"':
			inString = !inString
		case inString:
		case c == '[' || c == '{':
			if depth++; depth > MaxDocumentDepth {
				return true
			}
		case c == ']' || c == '}':
			depth--
		}
	}

	return false
}

// decode parses exactly one JSON value. Its errors carry no part of doc.
func decode(doc []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, ErrNotJSON
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrNotJSON
	}

	return v, nil
}

// leaves collects one Problem per leaf of the error tree.
func leaves(e *jsonschema.ValidationError, acc []Problem) []Problem {
	if len(e.Causes) > 0 {
		for _, c := range e.Causes {
			acc = leaves(c, acc)
		}

		return acc
	}

	ptr := pointer(e.InstanceLocation)

	if k, ok := e.ErrorKind.(*kind.AdditionalProperties); ok {
		for _, p := range k.Properties {
			acc = append(acc, Problem{Pointer: ptr + "/" + escape(p), Keyword: "additionalProperties"})
		}

		return acc
	}

	keyword := "false"
	if path := e.ErrorKind.KeywordPath(); len(path) > 0 {
		keyword = path[len(path)-1]
	}

	return append(acc, Problem{Pointer: ptr, Keyword: keyword})
}

// pointer builds an RFC 6901 JSON pointer from unescaped tokens.
func pointer(tokens []string) string {
	var sb strings.Builder
	for _, t := range tokens {
		sb.WriteByte('/')
		sb.WriteString(escape(t))
	}

	return sb.String()
}

// printable makes a pointer fit for one message line: each token is cut at
// maxTokenRunes and unprintable characters become '?'.
func printable(ptr string) string {
	var sb strings.Builder

	n := 0 // runes of the current token

	for _, r := range ptr {
		if r == '/' {
			n = 0

			sb.WriteByte('/')

			continue
		}

		n++

		switch {
		case n > maxTokenRunes+1:
		case n == maxTokenRunes+1:
			sb.WriteString("...")
		case unicode.IsPrint(r):
			sb.WriteRune(r)
		default:
			sb.WriteByte('?')
		}
	}

	return sb.String()
}

func escape(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}
