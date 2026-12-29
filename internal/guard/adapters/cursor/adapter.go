// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// Limits of the schema action-v1 on the paths that the adapter adds.
const (
	maxPaths     = 256
	maxPathBytes = 4096
)

// Client is the value of --client for this adapter.
const Client = "cursor"

// The events Guard registers with Cursor (guard-runtime §4.2).
const (
	EventPreToolUse         = "preToolUse"
	EventBeforeShell        = "beforeShellExecution"
	EventBeforeMCP          = "beforeMCPExecution"
	EventBeforeReadFile     = "beforeReadFile"
	EventPostToolUse        = "postToolUse"
	EventPostToolUseFailure = "postToolUseFailure"
	EventSessionStart       = "sessionStart"
)

// Handling says what the hook does with a decoded payload.
type Handling string

// The handlings of a payload.
const (
	// Evaluate: one of the four permission events. Normalise with Action, decide with Run.
	Evaluate Handling = "evaluate"
	// LogOutcome: postToolUse or postToolUseFailure. Log Result and DurationMS; nothing is written.
	LogOutcome Handling = "log_outcome"
	// SessionRecord: sessionStart. Write the session record of session-mode signal 4
	// (guard-runtime §5 note 5) from ConversationID, IsBackgroundAgent and ComposerMode.
	SessionRecord Handling = "session_record"
)

// The values of Payload.Result: outcomes of secruna.event/v1 (guard-runtime §8.2). A call that
// failed, timed out or was denied is a failure; the record has no member for failure_type.
const (
	ResultSuccess     = "success"
	ResultFailure     = "failure"
	ResultInterrupted = "interrupted"
)

// ErrPayload is wrapped by every error of this package. No message carries content of the
// payload. The hook answers such an error with fail_closed (input_invalid, §9).
var ErrPayload = errors.New("cursor: the payload cannot be used")

// Payload holds the members of a hook payload that Guard reads for the event
// (guard-runtime §4.2 "Input fields used"). user_email, model, model_id, model_params and
// transcript_path are never decoded.
type Payload struct {
	Event             string
	Handling          Handling
	ConversationID    string
	GenerationID      string
	CursorVersion     string
	SessionID         string // sessionStart
	CWD               string // the working directory of the call (Shell: tool_input.working_directory)
	ToolName          string
	ToolUseID         string
	IsBackgroundAgent bool   // sessionStart; a value that is not a boolean counts as true
	ComposerMode      string // sessionStart
	Result            string // post-execution events
	DurationMS        int64  // post-execution events; 0 when absent

	subject string // the command of a shell call, for CallKey
	args    []byte // the tool input object (decoded on beforeMCPExecution), for CallKey
	doc     []byte // the allow-listed members handed to pkg/action
}

// attachment is an entry of beforeReadFile attachments[]; its type is not read.
type attachment struct {
	FilePath *string `json:"file_path"`
}

// members holds every member the adapter reads, for all events. Its encoding is the document
// handed to pkg/action, so no other member of a payload reaches the Action.
type members struct {
	ConversationID string          `json:"conversation_id,omitempty"`
	GenerationID   string          `json:"generation_id,omitempty"`
	HookEventName  string          `json:"hook_event_name,omitempty"`
	CursorVersion  string          `json:"cursor_version,omitempty"`
	WorkspaceRoots []string        `json:"workspace_roots,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	Command        string          `json:"command,omitempty"`
	Sandbox        bool            `json:"sandbox,omitempty"`
	MCPServerName  string          `json:"mcp_server_name,omitempty"`
	URL            string          `json:"url,omitempty"`
	MCPServerURL   string          `json:"mcp_server_url,omitempty"`
	FilePath       string          `json:"file_path,omitempty"`
	Attachments    []attachment    `json:"attachments,omitempty"`
	Duration       float64         `json:"duration,omitempty"`
	Interrupt      json.RawMessage `json:"is_interrupt,omitempty"`
	SessionID      string          `json:"session_id,omitempty"`
	Background     json.RawMessage `json:"is_background_agent,omitempty"`
	ComposerMode   string          `json:"composer_mode,omitempty"`
}

// allowList returns the members read for an event (guard-runtime §4.2), or nil for an event
// Guard does not register. The post-execution events also read tool_input and cwd: the call is
// matched with its decision by CallKey, and the fingerprint that §4 general rule 7 compares
// binds both. They serve that match only; the outcome record holds neither.
func allowList(event string) []string {
	all := []string{"conversation_id", "generation_id", "hook_event_name", "cursor_version", "workspace_roots"}
	switch event {
	case EventPreToolUse:
		return append(all, "tool_name", "tool_input", "tool_use_id", "cwd")
	case EventBeforeShell:
		return append(all, "command", "cwd", "sandbox")
	case EventBeforeMCP:
		return append(all, "tool_name", "tool_input", "mcp_server_name", "url", "mcp_server_url", "command")
	case EventBeforeReadFile:
		return append(all, "file_path", "attachments")
	case EventPostToolUse:
		return append(all, "tool_name", "tool_input", "tool_use_id", "cwd", "duration")
	case EventPostToolUseFailure:
		return append(all, "tool_name", "tool_input", "tool_use_id", "cwd", "duration", "is_interrupt")
	case EventSessionStart:
		return append(all, "session_id", "is_background_agent", "composer_mode")
	}
	return nil
}

// Decode reads the payload of an event from r. beforeReadFile is read by the streaming skim
// parser, which keeps the allow-listed members and discards content without buffering it
// (guard-runtime §2.2 step 2); every other event is read up to action.MaxInputSize.
//
// It returns the zero Payload and an error wrapping ErrPayload for an event that is not
// registered, for input that is too large or not one JSON object, for a member of an
// unexpected type, for a payload that names another event, and for a permission event without
// its subject: a tool name and a tool_input object (preToolUse), a command
// (beforeShellExecution), a tool name and a tool_input string that holds a JSON object
// (beforeMCPExecution, input_invalid otherwise), a file_path (beforeReadFile).
func Decode(event string, r io.Reader) (Payload, error) {
	keys := allowList(event)
	if keys == nil {
		return Payload{}, fmt.Errorf("%w: the event is not registered", ErrPayload)
	}
	var top map[string]json.RawMessage
	if event == EventBeforeReadFile {
		var err error
		if top, err = skim(r, keys); err != nil {
			return Payload{}, err
		}
	} else {
		raw, err := io.ReadAll(io.LimitReader(r, action.MaxInputSize+1))
		switch {
		case err != nil || len(raw) > action.MaxInputSize:
			return Payload{}, fmt.Errorf("%w: unreadable or larger than %d bytes", ErrPayload, action.MaxInputSize)
		case json.Unmarshal(raw, &top) != nil || top == nil:
			return Payload{}, fmt.Errorf("%w: not one JSON object", ErrPayload)
		}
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
	return build(event, m)
}

// build checks the subject of the event and fills the Payload.
func build(event string, m members) (Payload, error) {
	p := Payload{
		Event: event, Handling: Evaluate, ConversationID: m.ConversationID, GenerationID: m.GenerationID,
		CursorVersion: m.CursorVersion, CWD: m.CWD, ToolName: m.ToolName, ToolUseID: m.ToolUseID,
	}
	bad := false
	switch event {
	case EventSessionStart:
		p.Handling, p.SessionID, p.ComposerMode = SessionRecord, m.SessionID, m.ComposerMode
		p.IsBackgroundAgent = len(m.Background) > 0 && string(m.Background) != "false"
		return p, nil
	case EventPostToolUse, EventPostToolUseFailure:
		p.Handling, p.Result = LogOutcome, ResultSuccess
		if event == EventPostToolUseFailure {
			p.Result = ResultFailure
			if string(m.Interrupt) == "true" {
				p.Result = ResultInterrupted
			}
		}
		if m.Duration > 0 && m.Duration < 1<<53 {
			p.DurationMS = int64(m.Duration)
		}
		bad = m.ToolName == "" || (len(m.ToolInput) > 0 && m.ToolInput[0] != '{')
	case EventPreToolUse:
		bad, p.args = m.ToolName == "" || len(m.ToolInput) == 0 || m.ToolInput[0] != '{', m.ToolInput
	case EventBeforeShell:
		bad, p.subject = m.Command == "", m.Command
	case EventBeforeMCP:
		var s string
		bad = m.ToolName == "" || json.Unmarshal(m.ToolInput, &s) != nil || !strings.HasPrefix(strings.TrimSpace(s), "{") || !json.Valid([]byte(s))
		p.args = []byte(s)
	case EventBeforeReadFile:
		bad = m.FilePath == ""
		for _, at := range m.Attachments {
			bad = bad || at.FilePath == nil || *at.FilePath == ""
		}
	}
	if bad {
		return Payload{}, fmt.Errorf("%w: the event's subject is absent or not of the expected form", ErrPayload)
	}
	if m.ToolName == "Shell" && len(m.ToolInput) > 0 {
		var in struct {
			Command          string `json:"command"`
			WorkingDirectory string `json:"working_directory"`
		}
		if json.Unmarshal(m.ToolInput, &in) != nil {
			return Payload{}, fmt.Errorf("%w: the Shell input is not of the expected form", ErrPayload)
		}
		p.subject = in.Command
		if in.WorkingDirectory != "" {
			p.CWD, m.CWD = in.WorkingDirectory, in.WorkingDirectory
		}
	}
	doc, err := json.Marshal(m)
	if err != nil {
		return Payload{}, fmt.Errorf("%w: the members have no encoding", ErrPayload)
	}
	p.doc = doc
	return p, nil
}

// Action returns the normalised Action of a tool event (guard-classification §2, §3.2):
// pkg/action maps the allow-listed members with the Cursor rows of clientmap.yaml and the server
// identity rule of §3.4 (client_config, payload_url, payload_command). The adapter completes
// what the mapping cannot express: MCP:<tool> of preToolUse names the tool without the prefix
// (the server stays <unknown>), Grep without path reads cwd, and beforeReadFile adds every
// attachments[].file_path with source attachment.
//
// It returns the zero Action and an error wrapping ErrPayload for sessionStart and whatever
// pkg/action refuses; the hook fails closed.
func (p Payload) Action(env action.Env) (action.Action, error) {
	if p.doc == nil {
		return action.Action{}, fmt.Errorf("%w: the event carries no tool call", ErrPayload)
	}
	a, err := action.Normalise(Client, p.Event, p.doc, env)
	if err != nil {
		return action.Action{}, fmt.Errorf("%w: %w", ErrPayload, err)
	}
	if a.MCP != nil {
		a.MCP.Tool = strings.TrimPrefix(a.MCP.Tool, "MCP:")
	}
	var m members
	var input map[string]json.RawMessage
	if json.Unmarshal(p.doc, &m) != nil {
		return action.Action{}, fmt.Errorf("%w: the members cannot be read again", ErrPayload)
	}
	_ = json.Unmarshal(m.ToolInput, &input) // only Grep reads it; Normalise accepted it, and it may be absent after execution
	switch {
	case a.NativeTool == "Grep" && input["path"] == nil:
		a.Paths, a.PathsUnresolved = nil, false
		addPath(&a, a.CWD, "tool", env)
	case p.Event == EventBeforeReadFile:
		if len(m.Attachments) > maxPaths-1 {
			a.PathsUnresolved = true
			m.Attachments = m.Attachments[:maxPaths-1]
		}
		for _, at := range m.Attachments {
			addPath(&a, *at.FilePath, "attachment", env)
		}
	}
	return a, nil
}

// addPath adds a path that is read, normalised as pkg/action normalises the path of a file tool.
// A path that cannot be normalised, or that action-v1 cannot hold, marks the Action instead.
func addPath(a *action.Action, word, source string, env action.Env) {
	path, info := action.NormalisePath(word, action.PathContext{OS: env.OS, Home: env.Home, Cwd: a.CWD, Env: env.Vars, Lookups: env.Lookups})
	if info.Unresolved || len(path) > maxPathBytes {
		a.PathsUnresolved = true
		return
	}
	ref := schema.PathRef{Path: path, Op: "read", Source: source, Exists: &info.Exists}
	if info.SymlinkResolved {
		ref.SymlinkResolved = &info.SymlinkResolved
	}
	a.Paths = append(a.Paths, ref)
}

// CallKey returns the correlation key Kc of guard-runtime §4.2 rule 1: the first 32
// hexadecimal characters of the SHA-256 of conversation_id, generation_id, kind and subject
// joined by newlines. The subject is the command of a shell call, the normalised path of a
// file read by Read or beforeReadFile (the input hash when it has none), and the tool and the
// JCS form of the arguments for an MCP call, the same for the object of preToolUse and the
// decoded string of beforeMCPExecution. It returns "" (no record, always decide) when the
// conversation or generation is unknown or the arguments have no JCS form, and for every other
// tool: Grep, Write, Delete and the rest fire only preToolUse, so there is no later event to
// share a decision with, and a key would replay one call's decision (and its single-use grant)
// for another, such as a read's decision for a Grep of the same path.
func CallKey(p Payload, a action.Action) string {
	if p.ConversationID == "" || p.GenerationID == "" {
		return ""
	}
	subject := a.InputSHA256
	switch a.Kind {
	case "shell":
		subject = p.subject
	case "file_read":
		if p.Event == EventPreToolUse && p.ToolName != "Read" {
			return ""
		}
		for _, ref := range a.Paths {
			if ref.Source == "tool" {
				subject = ref.Path
				break
			}
		}
	case "mcp_call":
		args, err := canon.Transform(p.args)
		if a.MCP == nil || err != nil {
			return ""
		}
		subject = a.MCP.Tool + "\n" + string(args)
	default:
		return ""
	}
	sum := sha256.Sum256([]byte(p.ConversationID + "\n" + p.GenerationID + "\n" + a.Kind + "\n" + subject))
	return hex.EncodeToString(sum[:])[:32]
}
