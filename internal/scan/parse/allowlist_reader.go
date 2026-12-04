// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// Restricted is the result of an allow-list read of a privacy-restricted file
// (scan-engine §2.9): a tree that holds the kept keys
// only, and the outcome of every value that was checked and then dropped.
type Restricted struct {
	// Tree holds the kept keys with their positions. The node of a checked
	// value (an env or headers member) is a string node whose text is the
	// redacted form of its outcome, never the value. A value of a type the
	// allow-list does not enter keeps its kind and position and no content.
	Tree *Tree
	// PrivacyRestricted is true for every allow-list read (§2.9 item 5).
	PrivacyRestricted bool
	// Outcomes maps the JSON pointer of every checked value to its outcome.
	Outcomes map[string]Outcome
}

// OutcomeKind is what the secret check found in a value that is not kept.
type OutcomeKind string

// The outcomes of §2.9 item 3. OutcomeUnknown is the outcome of a value that
// could not be checked (not a string, or longer than MaxRegexInputBytes); it
// is never "not_secret".
const (
	OutcomeUnknown   OutcomeKind = "unknown"
	OutcomeReference OutcomeKind = "reference"
	OutcomeNotSecret OutcomeKind = "not_secret"
	OutcomeSecret    OutcomeKind = "secret"
)

// Outcome is the only thing kept of an env or headers value.
type Outcome struct {
	Kind OutcomeKind
	// Summary is the FR-1.8 summary when Kind is OutcomeSecret.
	Summary model.SecretSummary
}

// form is the redacted text that stands for the value in the tree.
func (o Outcome) form() string {
	if o.Kind == OutcomeSecret {
		return "<secret:" + o.Summary.Pattern + ">"
	}
	return "<" + string(o.Kind) + ">"
}

// invalidJSONMessage is the whole message of a parse_error of an allow-list
// read: the position is given, the parser's text is not (§2.9 item 6).
const invalidJSONMessage = "file is not valid JSON"

// allowRule says what the allow-list reader does with one value. Every rule
// but keep enters an object; a value of another type keeps its kind only.
type allowRule struct {
	keep    bool                  // keep the whole value with positions
	check   bool                  // check every member value and keep only its outcome
	each    *allowRule            // read every member with this rule
	members map[string]*allowRule // read these members by their rules, discard the others
}

// CursorCLIConfig reads Cursor's cli-config.json with the allow-list reader:
// the keys version, permissions, approvalMode and sandbox are kept whole, every
// other key is discarded unread (scan-engine §2.2.2, §2.9).
func CursorCLIConfig(ctx context.Context, in Input) (*Restricted, []Diagnostic) {
	keep := &allowRule{keep: true}
	return readAllowList(ctx, in, &allowRule{members: map[string]*allowRule{
		"version": keep, "permissions": keep, "approvalMode": keep, "sandbox": keep,
	}})
}

// readAllowList reads a strict JSON file with root as the rule of its
// top-level value. Like JSONC it returns a complete result with its warning
// diagnostics, or no result and the one diagnostic that replaces the parse.
// Values outside the allow-list are consumed token by token and not stored.
func readAllowList(ctx context.Context, in Input, root *allowRule) (*Restricted, []Diagnostic) {
	data := bytes.TrimPrefix(in.Data, []byte(bom))
	in.Data, in.Syntax = data, SyntaxJSON
	at := Location{Unit: in.Unit, Path: in.Path}
	if d, ok := Prescan(ctx, in); !ok {
		return nil, []Diagnostic{positionOnly(d)}
	}
	if !utf8.Valid(data) {
		return nil, []Diagnostic{NewDiagnostic(CodeInvalidUTF8, at, "file is not valid UTF-8")}
	}
	p := &jsoncParser{ctx: ctx, at: at, data: data, pos: positioner{data: data, line: 1, col: 1}}
	p.dec = json.NewDecoder(bytes.NewReader(data))
	p.dec.UseNumber()
	// Release the decoder (including its buffered input) and both source
	// views on success and failure. The caller still owns in.Data.
	defer func() {
		p.dec, p.data, p.pos.data = nil, nil, nil
	}()
	r := &allowReader{p: p, outcomes: map[string]Outcome{}}
	tree, err := r.document(root)
	if err != nil {
		return nil, []Diagnostic{replacedBy(p, err)}
	}
	return &Restricted{Tree: tree, PrivacyRestricted: true, Outcomes: r.outcomes}, p.diags
}

// replacedBy returns the one diagnostic that replaces the read after err. The
// reader's errors are all *failure; any other error still gets the position
// the decoder reached, never line and column 0 (§2.9 item 6).
func replacedBy(p *jsoncParser, err error) Diagnostic {
	var f *failure
	if errors.As(err, &f) {
		return positionOnly(f.d)
	}
	return positionOnly(NewDiagnostic(CodeParseError, p.loc(int(p.dec.InputOffset()), ""), ""))
}

// positionOnly replaces the message and key of a parse_error, so that no
// excerpt of the file reaches it.
func positionOnly(d Diagnostic) Diagnostic {
	if d.Code != CodeParseError {
		return d
	}
	return NewDiagnostic(CodeParseError, Location{Unit: d.Unit, Path: d.Path, Line: d.Line, Column: d.Column}, invalidJSONMessage)
}

// allowReader walks the tokens of the JSONC parser by the rules.
type allowReader struct {
	p        *jsoncParser
	outcomes map[string]Outcome
}

func (r *allowReader) document(rule *allowRule) (*Tree, error) {
	tok, start, end, err := r.p.next()
	if err != nil {
		return nil, err
	}
	root, err := r.read(rule, tok, start, end, "", 1)
	if err != nil {
		return nil, err
	}
	off := r.p.skip(int(r.p.dec.InputOffset()))
	if _, err := r.p.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, r.p.fail(CodeParseError, off, "", "data after the top-level value")
	}
	return &Tree{Root: root}, nil
}

// read reads the value that starts with tok by rule; depth is the nesting
// level a container at this place would have.
func (r *allowReader) read(rule *allowRule, tok json.Token, start, end int, ptr string, depth int) (*Node, error) {
	if rule.keep {
		n, err := r.p.value(tok, start, end, ptr, depth)
		if err != nil {
			return nil, err
		}
		cloneKeptStrings(n)
		return n, nil
	}
	n := &Node{Kind: kindOf(tok), Pointer: ptr, StartOffset: start, Start: r.p.pos.at(start)}
	if tok == json.Delim('{') {
		if depth > MaxDepth {
			return nil, r.p.limit(LimitDepth, start, ptr)
		}
		if err := r.object(n, rule, depth); err != nil {
			return nil, err
		}
	} else if err := r.discard(tok); err != nil {
		return nil, err
	} else if rule.check {
		// An env or headers value that is not an object was not checked;
		// its outcome is unknown, so that a credential in it leaves a trace.
		r.record(ptr, Outcome{Kind: OutcomeUnknown})
	}
	n.EndOffset = int(r.p.dec.InputOffset())
	n.End = r.p.pos.at(n.EndOffset)
	return n, nil
}

// record keeps the outcome of ptr. A repeated name shares one pointer; it
// keeps the most severe outcome of its values, so that a later plain value
// never hides an earlier secret (fail closed). It returns the kept outcome.
func (r *allowReader) record(ptr string, o Outcome) Outcome {
	if was, dup := r.outcomes[ptr]; dup && severity(was.Kind) >= severity(o.Kind) {
		o = was
	}
	r.outcomes[ptr] = o
	return o
}

// cloneKeptStrings detaches a kept subtree from token backing storage. This
// includes nested cli-config values and member names, not just scalar leaves.
func cloneKeptStrings(n *Node) {
	n.String = strings.Clone(n.String)
	n.Number = strings.Clone(n.Number)
	n.Pointer = strings.Clone(n.Pointer)
	for i := range n.Members {
		m := &n.Members[i]
		m.Name = strings.Clone(m.Name)
		cloneKeptStrings(m.Value)
	}
	for _, e := range n.Elements {
		cloneKeptStrings(e)
	}
}

// object reads the members of an object by rule. A member the rule does not
// name is discarded before any position or pointer is computed for it.
func (r *allowReader) object(n *Node, rule *allowRule, depth int) error {
	p := r.p
	seen := map[string]int{}
	for {
		tok, start, end, err := p.next()
		if err != nil {
			return err
		}
		if tok == json.Delim('}') {
			return nil
		}
		name, ok := tok.(string)
		if !ok {
			return p.fail(CodeParseError, start, "", "member name is not a string")
		}
		if depth == 1 {
			if err := p.expired(); err != nil {
				return err
			}
		}
		sub := rule.each
		if sub == nil {
			sub = rule.members[name]
		}
		if !rule.check && sub == nil {
			if tok, _, _, err = p.next(); err == nil {
				err = r.discard(tok)
			}
			if err != nil {
				return err
			}
			continue
		}
		if len(n.Members) >= MaxObjectMembers {
			return p.limit(LimitMembers, start, n.Pointer)
		}
		name = strings.Clone(name)
		ptr := n.Pointer + "/" + pointerToken(name)
		m := Member{Name: name, NameStartOffset: start, NameEndOffset: end, NameStart: p.pos.at(start), NameEnd: p.pos.at(end)}
		if i, dup := seen[name]; dup {
			was := n.Members[i].NameStart
			msg := fmt.Sprintf("duplicate member name: first at line %d column %d, again at line %d column %d; the last is used",
				was.Line, was.Column, m.NameStart.Line, m.NameStart.Column)
			p.diags = append(p.diags, NewDiagnostic(CodeDuplicateKey, p.locAt(m.NameStart, ptr), msg))
		} else {
			seen[name] = len(n.Members)
		}
		if tok, start, end, err = p.next(); err != nil {
			return err
		}
		if rule.check {
			m.Value, err = r.checked(tok, start, ptr, name)
		} else {
			m.Value, err = r.read(sub, tok, start, end, ptr, depth+1)
		}
		if err != nil {
			return err
		}
		n.Members = append(n.Members, m)
	}
}

// checked reads one env or headers value. A string is passed once to the
// reference check and to secrets.Detect, and only the outcome is kept; any
// other value is discarded with the outcome unknown. A repeated name keeps
// the most severe outcome of its values (record).
func (r *allowReader) checked(tok json.Token, start int, ptr, name string) (*Node, error) {
	n := &Node{Kind: KindString, Pointer: ptr, StartOffset: start, Start: r.p.pos.at(start)}
	o := Outcome{Kind: OutcomeUnknown}
	if s, ok := tok.(string); ok {
		o = outcomeOf(s, name)
	} else if err := r.discard(tok); err != nil {
		return nil, err
	}
	n.String = r.record(ptr, o).form()
	n.EndOffset = int(r.p.dec.InputOffset())
	n.End = r.p.pos.at(n.EndOffset)
	return n, nil
}

// severity orders the outcomes of a repeated name: secret above unknown above
// not_secret above reference. A kind it does not know ranks as unknown.
func severity(k OutcomeKind) int {
	switch k {
	case OutcomeSecret:
		return 3
	case OutcomeUnknown:
		return 2
	case OutcomeNotSecret:
		return 1
	case OutcomeReference:
		return 0
	}
	return 2
}

// outcomeOf checks a value that is not kept. A value too long for the
// detector is unknown, never not_secret.
func outcomeOf(value, keyName string) Outcome {
	switch {
	case len(value) > MaxRegexInputBytes:
		return Outcome{Kind: OutcomeUnknown}
	case secrets.IsReference(value):
		return Outcome{Kind: OutcomeReference}
	}
	if probe, ok := model.NewString(value, keyName, model.Loc{}).Secret(); ok {
		return Outcome{Kind: OutcomeSecret, Summary: probe.Summary()}
	}
	return Outcome{Kind: OutcomeNotSecret}
}

// discard consumes the rest of the value that starts with tok, token by
// token, and stores nothing.
func (r *allowReader) discard(tok json.Token) error {
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	for depth := 1; depth > 0; {
		tok, _, _, err := r.p.next()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// kindOf returns the kind of the value that starts with tok.
func kindOf(tok json.Token) Kind {
	switch tok.(type) {
	case json.Delim:
		if tok == json.Delim('[') {
			return KindArray
		}
		return KindObject
	case string:
		return KindString
	case json.Number:
		return KindNumber
	case bool:
		return KindBool
	default:
		return KindNull
	}
}
