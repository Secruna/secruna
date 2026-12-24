// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/action"
)

// Client is the value of --client for this adapter.
const Client = "codex"

// The events Guard registers with Codex (guard-runtime §4.3).
const (
	EventPreToolUse   = "PreToolUse"
	EventPostToolUse  = "PostToolUse"
	EventSessionStart = "SessionStart"
)

// Handling says what the hook does with a decoded payload.
type Handling string

// The handlings of a payload. Only Evaluate leads to an answer; for the others the hook
// writes nothing and exits 0 (guard-runtime §4 general rule 1).
const (
	// Evaluate: PreToolUse. Normalise with Action, evaluate, answer with Render.
	Evaluate Handling = "evaluate"
	// LogOutcome: PostToolUse. Log Result, and compare the fingerprint of Action with the one
	// of the decision (§4 general rule 7).
	LogOutcome Handling = "log_outcome"
	// SessionRecord: SessionStart. Write the session record and spawn the sync.
	SessionRecord Handling = "session_record"
)

// The values of Payload.Result (guard-runtime §4.3).
const (
	ResultSuccess = "success"
	ResultFailure = "failure"
	ResultUnknown = "unknown"
)

// ErrPayload is wrapped by every error of this package. No message carries content of the
// payload. The hook answers such an error with the failure rule of guard-runtime §9.
var ErrPayload = errors.New("codex: the payload cannot be used")

// Payload holds the members of a hook payload that Guard reads for the event
// (guard-runtime §4.3 "Fields read"). A member that the event does not list is empty.
// transcript_path, model and the content of tool_response are never kept.
type Payload struct {
	Event          string
	Handling       Handling
	SessionID      string
	TurnID         string // PreToolUse
	CWD            string
	PermissionMode string // PreToolUse, SessionStart; verbatim, input of the session-mode detection
	ToolName       string
	ToolUseID      string
	Source         string // SessionStart: how the session started
	Result         string // PostToolUse: ResultSuccess, ResultFailure or ResultUnknown

	doc []byte // the members pkg/action reads, for the events that carry a tool input
}

// members holds every member the adapter hands on, for all events. Its encoding is the
// document handed to pkg/action, so no other member of a payload reaches the Action.
type members struct {
	SessionID      string          `json:"session_id,omitempty"`
	TurnID         string          `json:"turn_id,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	HookEventName  string          `json:"hook_event_name,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	Source         string          `json:"source,omitempty"`
}

// allowList returns the members read for an event (guard-runtime §4.3), or nil for an
// event Guard does not register. hook_event_name is read to refuse a payload of another event.
func allowList(event string) []string {
	switch event {
	case EventPreToolUse:
		return []string{"session_id", "turn_id", "cwd", "permission_mode", "hook_event_name", "tool_name", "tool_use_id", "tool_input"}
	case EventPostToolUse:
		return []string{"session_id", "cwd", "hook_event_name", "tool_name", "tool_use_id", "tool_input"}
	case EventSessionStart:
		return []string{"session_id", "cwd", "hook_event_name", "source", "permission_mode"}
	}
	return nil
}

// Decode reads the payload of an event. It keeps the members of the event's allow-list and
// no other; of the tool_response of PostToolUse it reads only the outcome (see result).
//
// It returns the zero Payload and an error wrapping ErrPayload for an event that is not
// registered, for input larger than action.MaxInputSize or that is not one JSON object, for a
// member of an unexpected type, for a payload that names another event, and for a tool event
// without a tool name or a tool_input object.
func Decode(event string, stdin []byte) (Payload, error) {
	keys := allowList(event)
	var top map[string]json.RawMessage
	switch {
	case keys == nil:
		return Payload{}, fmt.Errorf("%w: the event is not registered", ErrPayload)
	case len(stdin) > action.MaxInputSize:
		return Payload{}, fmt.Errorf("%w: larger than %d bytes", ErrPayload, action.MaxInputSize)
	case json.Unmarshal(stdin, &top) != nil || top == nil:
		return Payload{}, fmt.Errorf("%w: not one JSON object", ErrPayload)
	}

	kept := map[string]json.RawMessage{}
	for _, name := range keys {
		if v, ok := top[name]; ok {
			kept[name] = v
		}
	}
	var m members
	if doc, err := json.Marshal(kept); err != nil || json.Unmarshal(doc, &m) != nil {
		return Payload{}, fmt.Errorf("%w: a member has an unexpected type", ErrPayload)
	}
	if m.HookEventName != "" && m.HookEventName != event {
		return Payload{}, fmt.Errorf("%w: the payload names another event", ErrPayload)
	}

	p := Payload{
		Event: event, SessionID: m.SessionID, TurnID: m.TurnID, CWD: m.CWD, PermissionMode: m.PermissionMode,
		ToolName: m.ToolName, ToolUseID: m.ToolUseID, Source: m.Source,
	}
	switch event {
	case EventSessionStart:
		p.Handling = SessionRecord
		return p, nil
	case EventPostToolUse:
		p.Handling, p.Result = LogOutcome, result(top["tool_response"])
	default:
		p.Handling = Evaluate
	}
	if m.ToolName == "" || len(m.ToolInput) == 0 || m.ToolInput[0] != '{' {
		return Payload{}, fmt.Errorf("%w: no tool name or no tool input object", ErrPayload)
	}
	doc, err := json.Marshal(m)
	if err != nil {
		return Payload{}, fmt.Errorf("%w: the members have no encoding", ErrPayload)
	}
	p.doc = doc
	return p, nil
}

// result is the outcome of a PostToolUse from its tool_response (guard-runtime §4.3): of
// an object, an integer exit_code or exitCode member (0 is success), else a boolean isError
// member. Any other value, and an absent tool_response, is ResultUnknown, never success.
func result(response json.RawMessage) string {
	var obj map[string]json.RawMessage
	if json.Unmarshal(response, &obj) != nil || obj == nil {
		return ResultUnknown
	}
	for _, name := range []string{"exit_code", "exitCode"} {
		var code int64
		if v := obj[name]; len(v) > 0 && v[0] != 'n' && json.Unmarshal(v, &code) == nil {
			if code == 0 {
				return ResultSuccess
			}
			return ResultFailure
		}
	}
	var isError bool
	if v := obj["isError"]; len(v) > 0 && v[0] != 'n' && json.Unmarshal(v, &isError) == nil {
		if isError {
			return ResultFailure
		}
		return ResultSuccess
	}
	return ResultUnknown
}

// Action returns the normalised Action of a tool event (guard-classification §2, §3.3):
// pkg/action maps the allow-listed members with the Codex rows of clientmap.yaml, reads the
// paths of an apply_patch text resolved against cwd (op write; none readable, or a marker
// line it cannot read, gives paths_unresolved), and names an MCP server by the longest
// configured server name of env.MCPServers before the first-"__" rule (§3.4). The adapter adds
// the type of a subagent start (see subagentType).
//
// It returns the zero Action and an error wrapping ErrPayload for SessionStart, a malformed
// subagent type and whatever pkg/action refuses; the hook fails closed.
func (p Payload) Action(env action.Env) (action.Action, error) {
	if p.doc == nil {
		return action.Action{}, fmt.Errorf("%w: the event carries no tool input", ErrPayload)
	}
	a, err := action.Normalise(Client, p.Event, p.doc, env)
	if err != nil {
		return action.Action{}, fmt.Errorf("%w: %w", ErrPayload, err)
	}
	if p.ToolName == "apply_patch" && unreadMarker(p.doc) {
		a.PathsUnresolved = true // not a member of the fingerprint
	}
	if a.Kind == "subagent" {
		if err := p.subagentType(&a); err != nil {
			return action.Action{}, err
		}
	}
	return a, nil
}

// maxSubagentType is the longest subagent type action-v1 allows; bytes, which is stricter
// than its characters.
const maxSubagentType = 128

// subagentType sets the subagent type from tool_input.agent_type. The Codex reference does not
// document that member, so an absent or null one leaves the type out; any other value that is
// not a string within the limit is an error.
func (p Payload) subagentType(a *action.Action) error {
	var m struct {
		ToolInput map[string]json.RawMessage `json:"tool_input"` // a map: the name matches exactly
	}
	if json.Unmarshal(p.doc, &m) != nil {
		return fmt.Errorf("%w: the tool input cannot be read", ErrPayload)
	}
	raw, ok := m.ToolInput["agent_type"]
	if !ok || string(raw) == "null" {
		return nil
	}
	// Decoded through the member of the Action, so that the adapter needs no schema type.
	if json.Unmarshal([]byte(`{"type":`+string(raw)+`}`), &a.Subagent) != nil || len(a.Subagent.Type) > maxSubagentType {
		return fmt.Errorf("%w: the subagent type cannot be used", ErrPayload)
	}
	return nil
}

// pathMarkers returns the apply_patch lines that name a file (assumption CA1), in the exact
// form the parser of pkg/action reads.
func pathMarkers() []string {
	return []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "}
}

// unreadMarker reports whether the apply_patch text of doc has a line that looks like a path
// marker but that the parser does not read as a path: leading (Unicode) white space, another
// case, no space after the colon, or an empty path. Such a path is missing from the Action
// even when another path was read, so the Action must say paths_unresolved (fail closed).
// Lines that start with "***" without a marker word (hunk text such as "***bold***") are not
// markers.
func unreadMarker(doc []byte) bool {
	var m struct {
		ToolInput map[string]any `json:"tool_input"` // a map: pkg/action matches "command" exactly
	}
	if json.Unmarshal(doc, &m) != nil {
		return true
	}
	text, ok := m.ToolInput["command"].(string)
	if !ok {
		return true
	}
	markers := pathMarkers()
	for line := range strings.Lines(text) {
		head, ok := strings.CutPrefix(strings.TrimSpace(line), "***")
		head = strings.ToLower(strings.TrimSpace(head))
		if !ok || !slices.ContainsFunc(markers, func(mk string) bool {
			return strings.HasPrefix(head, strings.ToLower(strings.TrimSuffix(mk[4:], ": ")))
		}) {
			continue
		}
		read := slices.ContainsFunc(markers, func(mk string) bool {
			rest, found := strings.CutPrefix(line, mk)
			return found && strings.TrimSpace(rest) != ""
		})
		if !read {
			return true
		}
	}
	return false
}
