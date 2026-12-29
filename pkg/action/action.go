// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// Action is the normalised tool call secruna.action/v1 (guard-classification §2.1). It is
// the record type of pkg/schema, so that one Go type carries the member names and the
// omission rules of the schema. Three members hold content: see ContentMembers.
type Action = schema.Action

// ErrPresence is wrapped by the error for an action that the schema accepts and that breaks a
// presence or absence rule of guard-classification §2.1.
var ErrPresence = errors.New("action: a member is present or absent against the rules")

// errMemberType is the error of Decode for a value that the schema accepts and the Go type of
// its member cannot hold, such as an integer written with an exponent.
var errMemberType = errors.New("action: decode: a member does not fit its type")

// ContentMembers names the members of an Action that hold content of the tool call
// (guard-classification §2.2). They are meant for memory and `explain` output only. This list
// and WithoutContent are a convention: nothing in this package makes a projection use them, so
// each projection must call WithoutContent itself or copy named members only, as the event
// record of pkg/event does. A test of this package fails for a member of Action that is
// classified neither as content nor as safe.
func ContentMembers() []string {
	return []string{"mcp.args", "shell.command", "secrets[].fingerprint"}
}

// WithoutContent returns a copy of a with the members of ContentMembers emptied; a itself is
// not changed. The result is the input of a projection. shell.command stays in its encoding as
// the empty string, because the schema requires the member, so a stripped command reads the
// same as an empty one. mcp.args and secrets[].fingerprint are omitted.
func WithoutContent(a Action) Action {
	if a.Shell != nil {
		shell := *a.Shell
		shell.Command = ""
		a.Shell = &shell
	}

	if a.MCP != nil {
		mcp := *a.MCP
		mcp.Args = nil
		a.MCP = &mcp
	}

	if a.Secrets != nil {
		secrets := make([]schema.Secret, len(a.Secrets))
		for i, s := range a.Secrets {
			s.Fingerprint = ""
			secrets[i] = s
		}

		a.Secrets = secrets
	}

	return a
}

// Validate checks the action-v1 schema, requires time and rejects shell, mcp, fetch and
// subagent objects on other kinds. It does not enforce the remaining presence rules of
// guard-classification §2.1. Callers must omit identity without enrollment, bindings and
// fingerprint_v2 outside the approver route, client_version, tool_use_id and session.id without
// a source, tool_use_id for the specified Cursor events, session.client_permission_mode for Cursor or
// an event without that field, and session.agent_type outside subagent calls.
//
// Validate does not compare the member fingerprint with Fingerprint(a): a redacted action that
// `explain` shows keeps the fingerprint of the original. A valid action, and so the result of
// Decode, can carry a forged fingerprint; whoever binds a grant to an action that this process
// did not normalise must compute Fingerprint again.
func Validate(a Action) error {
	_, err := Encode(a)

	return err
}

// Encode returns the JSON form of a. An absent member is omitted and never null; a slice that
// is always present is written as [] when it is nil. Encode returns no bytes and an error for
// an action that Validate refuses, including one with a string that has no canonical form
// (invalid UTF-8), which encoding/json would otherwise rewrite to U+FFFD.
func Encode(a Action) ([]byte, error) {
	p := present(a)

	if _, err := canon.Marshal(p); err != nil {
		return nil, fmt.Errorf("action: encode: %w", err)
	}

	doc, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("action: encode: %w", err)
	}

	if err := schema.Validate(schema.ActionV1, doc); err != nil {
		return nil, fmt.Errorf("action: %w", contentFree(err))
	}

	if err := checkPresence(a); err != nil {
		return nil, err
	}

	return doc, nil
}

// Decode returns the action in doc. It returns the zero Action and an error for a document
// that is not a valid secruna.action/v1, so null is not a way to write an absent member.
// Documents must fit schema.MaxDocumentSize and have a canonical form (conventions §4),
// including unique member names at every depth and at most 512 levels of nesting.
//
// Decode refuses a member that the schema does not name, at every depth outside mcp.args. The
// description of the schema tells readers to ignore unknown members; its additionalProperties
// is false and wins here, because a dropped member could be one that a policy has to see. A
// new member therefore needs a reader that knows it before a writer sends it.
func Decode(doc []byte) (Action, error) {
	if len(doc) > schema.MaxDocumentSize {
		return Action{}, fmt.Errorf("action: %w", schema.ErrTooLarge)
	}

	// Reject ambiguous JSON before either parser can collapse duplicate members. Keep
	// the original bytes for validation and decoding so number spellings are preserved.
	if _, err := canon.Transform(doc); err != nil {
		return Action{}, fmt.Errorf("action: decode: %w", err)
	}

	if err := schema.Validate(schema.ActionV1, doc); err != nil {
		return Action{}, fmt.Errorf("action: %w", contentFree(err))
	}

	var a Action
	if err := json.Unmarshal(doc, &a); err != nil {
		// The text of the encoding/json error quotes the number that did not fit.
		return Action{}, errMemberType
	}

	if err := checkPresence(a); err != nil {
		return Action{}, err
	}

	return a, nil
}

// checkPresence checks the rules of guard-classification §2.1 that the schema does not
// express: time is always present, and shell, mcp, fetch and subagent are present only for
// their kind. The schema requires shell, mcp and fetch for their kind.
func checkPresence(a Action) error {
	tests := []struct {
		member  string
		present bool
		kind    string
	}{
		{"shell", a.Shell != nil, "shell"},
		{"mcp", a.MCP != nil, "mcp_call"},
		{"fetch", a.Fetch != nil, "net_fetch"},
		{"subagent", a.Subagent != nil, "subagent"},
	}

	for _, tt := range tests {
		if tt.present && a.Kind != tt.kind {
			return fmt.Errorf("%w: %s is present and the kind is not %s", ErrPresence, tt.member, tt.kind)
		}
	}

	if a.Time == nil {
		return fmt.Errorf("%w: time is absent", ErrPresence)
	}

	return nil
}

// present returns a with every slice that the schema requires made non-nil, without changing
// what a shares with the caller.
func present(a Action) Action {
	a.WorkspaceRoots = nonNil(a.WorkspaceRoots)
	a.Paths = nonNil(a.Paths)
	a.Hosts = nonNil(a.Hosts)
	a.Secrets = nonNil(a.Secrets)

	if a.Shell != nil {
		shell := *a.Shell
		shell.Tags = nonNil(shell.Tags)
		shell.Segments = make([]schema.Segment, len(a.Shell.Segments))

		for i, seg := range a.Shell.Segments {
			seg.Tags = nonNil(seg.Tags)
			shell.Segments[i] = seg
		}

		a.Shell = &shell
	}

	if a.MCP != nil {
		mcp := *a.MCP
		mcp.ArgKeys = nonNil(mcp.ArgKeys)
		a.MCP = &mcp
	}

	return a
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}

	return s
}

// schemaError is a schema refusal whose text names the failed keywords and the number of
// problems only. The pointers of a *schema.ValidationError can carry member names of the input
// (for additionalProperties, the unknown name itself); errors.As still reaches them.
type schemaError struct{ err *schema.ValidationError }

func contentFree(err error) error {
	var ve *schema.ValidationError
	if !errors.As(err, &ve) {
		return err
	}

	return &schemaError{ve}
}

func (e *schemaError) Error() string {
	keywords := make([]string, 0, len(e.err.Problems))
	seen := map[string]bool{}

	for _, p := range e.err.Problems {
		if !seen[p.Keyword] {
			seen[p.Keyword] = true
			keywords = append(keywords, p.Keyword)
		}
	}

	return fmt.Sprintf("schema: document does not match %s: %d problem(s) (%s)",
		e.err.Schema, len(e.err.Problems)+e.err.Omitted, strings.Join(keywords, ", "))
}

func (e *schemaError) Unwrap() error { return e.err }
