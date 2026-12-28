// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/action"
)

// Client is the value of --client for this adapter.
const Client = "claude-code"

// The events Guard registers with Claude Code (guard-runtime §4.1).
const (
	EventPreToolUse         = "PreToolUse"
	EventPostToolUse        = "PostToolUse"
	EventPostToolUseFailure = "PostToolUseFailure"
	EventSessionStart       = "SessionStart"
	EventConfigChange       = "ConfigChange"
)

// Handling says what the hook does with a decoded payload.
type Handling string

// The handlings of a payload. Only Evaluate and CursorImport lead to an answer; for every
// other one the hook writes nothing and exits 0.
const (
	// Evaluate: a PreToolUse of Claude Code. Normalise with Action, evaluate, answer with Render.
	Evaluate Handling = "evaluate"
	// LogOutcome: a post-execution event. Log Result and DurationMS, and compare the
	// fingerprint of Action with the one of the decision (guard-runtime §4 rule 7).
	LogOutcome Handling = "log_outcome"
	// SessionRecord: SessionStart. Write the session record and spawn the sync.
	SessionRecord Handling = "session_record"
	// TamperCheck: ConfigChange. Run the tamper check of guard-runtime §10.4 at once.
	TamperCheck Handling = "tamper_check"
	// CursorImport: Cursor ran this registration and has no native Guard install. The hook
	// hands the input to the Cursor adapter as preToolUse and answers with Render (§4.2 rule 6).
	CursorImport Handling = "cursor_import"
	// Ignore: Cursor ran this registration beside a native Guard install, which decides and
	// logs the call. No answer and no log record.
	Ignore Handling = "ignore"
	// Unsupported: GitHub Copilot ran this registration. No answer; the hook logs one
	// guard.error with the code ErrorUnsupported per session (policy-language B.13 item 5).
	Unsupported Handling = "unsupported"
)

// ErrorUnsupported is the code of the guard.error record for a payload of a client that is
// not a Guard target.
const ErrorUnsupported = "client.unsupported"

// The values of Payload.Result (guard-runtime §4.1).
const (
	ResultSuccess     = "success"
	ResultFailure     = "failure"
	ResultInterrupted = "interrupted"
)

// Outcome is an outcome of guard-runtime §3.1.
type Outcome string

// The outcomes of guard-runtime §3.1.
const (
	NoObjection     Outcome = "no_objection"
	PreApprove      Outcome = "pre_approve"
	AskNative       Outcome = "ask_native"
	DenyGrantNeeded Outcome = "deny_grant_needed"
	AllowByGrant    Outcome = "allow_by_grant"
	DenyWaiting     Outcome = "deny_waiting"
	Deny            Outcome = "deny"
	FailClosed      Outcome = "fail_closed"
	FailOpen        Outcome = "fail_open"
)

// FailClosedMessage is the text of the fail-closed outcome (guard-runtime §3.2), written to
// standard error with exit code 2.
const FailClosedMessage = `Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run "secruna guard doctor".`

// MaxMessage is the most characters a message of guard-runtime §3.2 has.
const MaxMessage = 1000

// ErrPayload is wrapped by every error of this package. No message carries content of the
// payload. The hook answers such an error with the failure rule of guard-runtime §9.
var ErrPayload = errors.New("claudecode: the payload cannot be used")

// Options is what Decode needs from the install manifest.
type Options struct {
	// NativeCursor is true when the manifest holds a Guard install for Cursor.
	NativeCursor bool
}

// Payload holds the members of a hook payload that Guard reads for the event
// (guard-runtime §4.1 "Input fields used"). A member that the event does not list is empty.
type Payload struct {
	Event          string
	Handling       Handling
	SessionID      string
	CWD            string
	PermissionMode string // verbatim; input of the session-mode detection
	ToolName       string
	ToolUseID      string
	AgentType      string
	Source         string // SessionStart: how the session started; ConfigChange: the settings source
	FilePath       string // ConfigChange: the settings file that changed
	Result         string // post-execution events: ResultSuccess, ResultFailure or ResultInterrupted
	DurationMS     int64  // post-execution events: whole milliseconds; 0 when absent, negative or not below 2^53

	doc []byte // the members pkg/action reads, for the events that carry a tool input
}

// Output is what the hook writes and the code it exits with.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// members holds every member the adapter reads, for all events.
type members struct {
	SessionID      string          `json:"session_id,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	HookEventName  string          `json:"hook_event_name,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	MCPServer      *struct {
		Name   string `json:"name,omitempty"`
		Source string `json:"source,omitempty"`
	} `json:"mcp_server,omitempty"` // Decode keeps these two members and no other
	AgentID     string  `json:"agent_id,omitempty"`
	AgentType   string  `json:"agent_type,omitempty"`
	DurationMS  float64 `json:"duration_ms,omitempty"`
	IsInterrupt bool    `json:"is_interrupt,omitempty"`
	Source      string  `json:"source,omitempty"`
	FilePath    string  `json:"file_path,omitempty"`
}

// allowList returns the members read for an event (guard-runtime §4.1), or nil for an
// event Guard does not register. ConfigChange is read by configChange.
func allowList(event string) []string {
	tool := []string{"session_id", "cwd", "tool_name", "tool_input", "tool_use_id"}
	switch event {
	case EventPreToolUse:
		return append(tool, "permission_mode", "hook_event_name", "mcp_server", "agent_id", "agent_type")
	case EventPostToolUse:
		return append(tool, "duration_ms")
	case EventPostToolUseFailure:
		return append(tool, "duration_ms", "is_interrupt")
	case EventSessionStart:
		return []string{"session_id", "cwd", "source", "permission_mode"}
	}
	return nil
}

// Decode reads the payload of an event. Of a Claude Code payload it reads the members of the
// event's allow-list and no other: tool_response, error and transcript_path are checked for
// their JSON structure and dropped without a copy. A payload of Cursor (cursor_version or
// conversation_id is present) or of GitHub Copilot (timestamp is present and transcript_path is
// not) is recognised by the presence of those names alone and gets the handling CursorImport,
// Ignore or Unsupported.
//
// A ConfigChange always gets the handling TamperCheck and no error, whatever the payload: the
// tamper check needs nothing from it. Source and FilePath are kept when they are strings and
// the payload is one JSON object without a repeated member.
//
// Otherwise it returns the zero Payload and an error wrapping ErrPayload for an event that is not
// registered, for input larger than action.MaxInputSize or that is not one JSON object, for a
// repeated member at the top level or in mcp_server, for a member of an unexpected type, and for
// a tool event without a tool name or a tool input object. A repeated member inside the tool
// input is refused by Action.
func Decode(event string, stdin []byte, opts Options) (Payload, error) {
	if event == EventConfigChange {
		return configChange(stdin), nil
	}
	keys := allowList(event)
	switch {
	case keys == nil:
		return Payload{}, fmt.Errorf("%w: the event is not registered", ErrPayload)
	case len(stdin) > action.MaxInputSize:
		return Payload{}, fmt.Errorf("%w: larger than %d bytes", ErrPayload, action.MaxInputSize)
	}
	top, ok := objectMembers(stdin)
	if !ok {
		return Payload{}, fmt.Errorf("%w: not one JSON object with unique members", ErrPayload)
	}

	has := func(name string) bool { _, ok := top[name]; return ok }
	switch {
	case (has("cursor_version") || has("conversation_id")) && event == EventPreToolUse && !opts.NativeCursor:
		return Payload{Event: event, Handling: CursorImport}, nil
	case has("cursor_version") || has("conversation_id"):
		return Payload{Event: event, Handling: Ignore}, nil
	case has("timestamp") && !has("transcript_path"):
		// The session of the one log record. Copilot names it session_id in the payloads that
		// follow Claude Code and sessionId in its own; a value that is not a string is none.
		p := Payload{Event: event, Handling: Unsupported}
		for _, name := range []string{"session_id", "sessionId"} {
			if p.SessionID == "" {
				_ = json.Unmarshal(top[name], &p.SessionID)
			}
		}
		return p, nil
	}

	kept := map[string]json.RawMessage{}
	for _, name := range keys {
		if has(name) {
			kept[name] = top[name]
		}
	}
	if raw, present := kept["mcp_server"]; present {
		delete(kept, "mcp_server")
		if string(raw) != "null" {
			server, ok := objectMembers(raw)
			if !ok {
				return Payload{}, fmt.Errorf("%w: mcp_server is not one JSON object with unique members", ErrPayload)
			}
			kept["mcp_server"] = document([]string{"name", "source"}, server)
		}
	}
	var m members
	if json.Unmarshal(document(keys, kept), &m) != nil {
		return Payload{}, fmt.Errorf("%w: a member has an unexpected type", ErrPayload)
	}

	p := Payload{
		Event: event, SessionID: m.SessionID, CWD: m.CWD, PermissionMode: m.PermissionMode, ToolName: m.ToolName,
		ToolUseID: m.ToolUseID, AgentType: m.AgentType, Source: m.Source, FilePath: m.FilePath,
	}
	switch event {
	case EventSessionStart:
		p.Handling = SessionRecord
		return p, nil
	case EventPreToolUse:
		p.Handling = Evaluate
	default:
		p.Handling, p.Result = LogOutcome, ResultSuccess
		if event == EventPostToolUseFailure {
			p.Result = ResultFailure
		}
		if m.IsInterrupt {
			p.Result = ResultInterrupted
		}
		if m.DurationMS > 0 && m.DurationMS < 1<<53 {
			p.DurationMS = int64(m.DurationMS)
		}
	}

	switch {
	case m.HookEventName != "" && m.HookEventName != event:
		return Payload{}, fmt.Errorf("%w: the payload names another event", ErrPayload)
	case m.ToolName == "" || len(m.ToolInput) == 0 || m.ToolInput[0] != '{':
		return Payload{}, fmt.Errorf("%w: no tool name or no tool input object", ErrPayload)
	}
	p.doc = document(keys, kept)
	return p, nil
}

// document joins the members of kept that keys names, in that order, to one JSON object. The
// values are copied as they are: json.Marshal would escape "<", ">", "&", U+2028 and U+2029, and
// a tool input below action.MaxInputSize could grow over it.
func document(keys []string, kept map[string]json.RawMessage) []byte {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for _, name := range keys {
		value, ok := kept[name]
		if !ok {
			continue
		}
		if buf.Len() > 1 {
			buf.WriteByte(',')
		}
		buf.WriteString(`"` + name + `":`)
		buf.Write(value)
	}
	buf.WriteByte('}')
	return buf.Bytes()
}

// configChange reads a ConfigChange payload for the tamper check, which runs whatever it holds.
func configChange(stdin []byte) Payload {
	p := Payload{Event: EventConfigChange, Handling: TamperCheck}
	if len(stdin) > action.MaxInputSize {
		return p
	}
	top, _ := objectMembers(stdin)                    // no members when they are ambiguous
	_ = json.Unmarshal(top["source"], &p.Source)      // kept only when a string
	_ = json.Unmarshal(top["file_path"], &p.FilePath) // kept only when a string
	return p
}

// Action returns the normalised Action of a tool event (guard-classification §2, §3.1):
// pkg/action maps the allow-listed members with the Claude Code rows of clientmap.yaml and the
// server-name rule of §3.4 (mcp_server.name when present, else the split at the first "__").
// Server source comes from the payload or configuration through Normalise; the server's
// name alone does not establish its source.
//
// The allow-list of the post-execution events has neither permission_mode nor mcp_server
// (guard-runtime §4.1), so their Action has no client permission mode and names the server by
// the split; both may differ from the Action of the PreToolUse of the same call. The input
// hash, which tells whether the decided input was executed, depends on neither.
//
// It returns the zero Action and an error wrapping ErrPayload for an event without a tool
// input, a payload of another client and whatever pkg/action refuses; the hook fails closed.
// The error has a fixed text: the reason pkg/action or a probe gives is dropped, because it
// could name a path, a command or a host of the payload.
func (p Payload) Action(env action.Env) (action.Action, error) {
	if p.doc == nil {
		return action.Action{}, fmt.Errorf("%w: the event carries no tool input", ErrPayload)
	}
	a, err := action.Normalise(Client, p.Event, p.doc, env)
	if err == nil {
		err = p.completeFields(&a, env)
	}
	if err != nil {
		return action.Action{}, fmt.Errorf("%w: the tool input cannot be normalised", ErrPayload)
	}
	return a, nil
}

// completeFields supplies the §3.1 defaults that clientmap.yaml cannot express.
// Normalise has already validated the original input; its hash and fingerprint stay
// bound to that input, including when a separate path probe supplies the cwd default.
func (p Payload) completeFields(a *action.Action, env action.Env) error {
	switch a.NativeTool {
	case "Glob", "Grep", "Agent", "Task", "WebSearch", "Monitor":
	default:
		return nil
	}
	var m members
	var input map[string]json.RawMessage
	if json.Unmarshal(p.doc, &m) != nil || json.Unmarshal(m.ToolInput, &input) != nil {
		return errors.New("cannot read tool fields")
	}
	switch a.NativeTool {
	case "WebSearch":
		return p.completeSearch(a, m, input, env)
	case "Monitor":
		return p.completeMonitor(a, m, env)
	}
	if a.Kind == "subagent" {
		if raw, present := input["subagent_type"]; present {
			// Decode via the Action wire member so the adapter needs no separate
			// schema type or duplicate definition of the subagent record.
			if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) ||
				json.Unmarshal([]byte(`{"type":`+string(raw)+`}`), &a.Subagent) != nil || len(a.Subagent.Type) > 128 {
				return errors.New("invalid subagent type")
			}
		}
		return nil
	}
	if _, present := input["path"]; present {
		return nil // An invalid explicit path remains unresolved; it does not default.
	}
	input["path"], _ = json.Marshal(a.CWD)
	m.ToolInput, _ = json.Marshal(input)
	doc, err := json.Marshal(m)
	if err != nil {
		return errors.New("cannot encode default path")
	}
	probe, err := action.Normalise(Client, p.Event, doc, env)
	if err != nil {
		return fmt.Errorf("default path: %w", err)
	}
	a.Paths, a.PathsUnresolved = probe.Paths, probe.PathsUnresolved
	return nil
}

// completeMonitor classifies the command of Monitor like Bash while the kind stays other
// (guard-classification §3.1): a Bash probe of the same tool input supplies the paths,
// paths_unresolved and hosts that the shell classifier finds. The shell member itself stays
// absent, because §2.1 allows it for kind shell only; kind, native tool, input hash and
// fingerprint stay those of the original payload. A command that is absent or not a string
// gives no Action.
func (p Payload) completeMonitor(a *action.Action, m members, env action.Env) error {
	if a.Kind != "other" {
		return errors.New("unexpected Monitor kind")
	}
	m.ToolName = "Bash"
	doc, err := json.Marshal(m)
	if err != nil {
		return errors.New("cannot encode Monitor command")
	}
	probe, err := action.Normalise(Client, p.Event, doc, env)
	if err != nil {
		return fmt.Errorf("command of Monitor: %w", err)
	}
	if probe.Kind != "shell" || probe.Shell == nil {
		return errors.New("unclassified Monitor command")
	}
	a.Paths, a.PathsUnresolved, a.Hosts = probe.Paths, probe.PathsUnresolved, probe.Hosts
	return nil
}

// completeSearch maps §3.1 without treating a URL inside query text as a destination.
// The query and input hash came from the original payload. Bounded WebFetch probes reuse
// the shared host normalizer; their synthetic inputs and fingerprints are discarded.
func (p Payload) completeSearch(a *action.Action, m members, input map[string]json.RawMessage, env action.Env) error {
	if a.Kind != "net_fetch" || a.Fetch == nil || len(a.Fetch.URL) == 0 || len(a.Fetch.URL) > 2048 {
		return errors.New("invalid search query")
	}
	var domains []string
	if raw, present := input["allowed_domains"]; present {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &domains) != nil || len(domains) > 64 {
			return errors.New("invalid search domains")
		}
	}
	a.Fetch.Query, a.Fetch.URL, a.Fetch.Method = a.Fetch.URL, "search:", ""
	a.Hosts = nil
	for _, domain := range domains {
		// Domains are host names, not URLs, userinfo, ports or paths. Do not echo them.
		u, err := url.Parse("https://" + domain)
		if err != nil || domain == "" || u.Host != domain || u.User != nil || u.Port() != "" ||
			u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return errors.New("invalid search domain")
		}
		m.ToolName = "WebFetch"
		m.ToolInput, _ = json.Marshal(map[string]string{"url": u.String()})
		doc, err := json.Marshal(m)
		if err != nil {
			return errors.New("cannot encode search domain")
		}
		probe, err := action.Normalise(Client, p.Event, doc, env)
		if err != nil {
			return fmt.Errorf("search domain: %w", err)
		}
		if len(probe.Hosts) != 1 || probe.Hosts[0].Host == "<unknown>" {
			return errors.New("unresolved search domain")
		}
		host := probe.Hosts[0]
		host.Scheme, host.Port = "", 0 // Search does not specify a transport.
		a.Hosts = append(a.Hosts, host)
	}
	return nil
}

// answer is the PreToolUse output of Claude Code (guard-runtime §4.1). It has no member
// for rewritten input: Guard never returns updatedInput (§4 general rule 2).
type answer struct {
	Specific struct {
		Event    string `json:"hookEventName"`
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

// Render returns the output for an outcome of an event in the form of the table of
// guard-runtime §4.1. message is the permissionDecisionReason: the text of §3.2, which the hook
// builds from redacted material (Render does not build, check or redact it). An empty message,
// or one longer than MaxMessage characters, of an outcome that needs one is answered as
// fail_closed; fail_closed writes FailClosedMessage whatever message is.
//
// A post-execution or lifecycle event writes nothing and exits 0, whatever the outcome (§4
// general rule 1). An outcome that is not known, and every outcome but fail_open of an event
// that is not registered, is answered as fail_closed: exit 2 and nothing on standard output.
func Render(event string, outcome Outcome, message string) Output {
	closed := Output{Stderr: []byte(FailClosedMessage + "\n"), ExitCode: 2}
	switch event {
	case EventPostToolUse, EventPostToolUseFailure, EventSessionStart, EventConfigChange:
		return Output{}
	case EventPreToolUse:
	default:
		if outcome == FailOpen {
			return Output{}
		}
		return closed
	}

	var out answer
	switch outcome {
	case NoObjection, AllowByGrant, FailOpen:
		return Output{}
	case PreApprove:
		out.Specific.Decision = "allow"
	case AskNative:
		out.Specific.Decision = "ask"
	case Deny, DenyGrantNeeded, DenyWaiting:
		out.Specific.Decision = "deny"
	case FailClosed:
		return closed
	default:
		return closed
	}
	if message == "" || utf8.RuneCountInString(message) > MaxMessage {
		return closed
	}
	out.Specific.Event, out.Specific.Reason = EventPreToolUse, message

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return closed
	}
	return Output{Stdout: buf.Bytes()}
}
