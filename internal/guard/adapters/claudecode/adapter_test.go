// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
)

// everyMember is a payload with every member the adapter reads for some event and every member
// it never reads; the values of the latter carry the word IGNORED or have a type no reader
// would accept.
const everyMember = `{
	"session_id": "s-1", "cwd": "/home/alice/src/acme-app", "permission_mode": "default",
	"tool_name": "mcp__acme__search", "tool_input": {"q": "x"}, "tool_use_id": "toolu_01",
	"mcp_server": {"name": "acme", "source": "user", "url": "https://IGNORED.example.com"},
	"agent_id": "a-1", "agent_type": "reviewer", "duration_ms": 41, "is_interrupt": true,
	"source": "startup", "file_path": "/home/alice/.claude/settings.json",
	"transcript_path": "/home/alice/IGNORED.jsonl", "tool_response": {"stdout": "IGNORED"}, "error": ["IGNORED", 1],
	"prompt_id": "IGNORED", "scratchpad_dir": "/tmp/IGNORED", "effort": {"level": "IGNORED"}, "model": "IGNORED",
	"session_title": "IGNORED", "command": "IGNORED", "url": "https://IGNORED.example.com", "workspace_roots": ["/IGNORED"]
}`

// TestDecodeKeepsOnlyTheAllowList: for every event, what Decode keeps and what it hands to
// pkg/action holds no member outside the list of guard-runtime §4.1, whatever its type.
func TestDecodeKeepsOnlyTheAllowList(t *testing.T) {
	t.Parallel()

	for _, event := range allEvents() {
		p, err := Decode(event, []byte(everyMember), Options{})
		if err != nil {
			t.Fatalf("%s: %v", event, err)
		}
		if kept := fmt.Sprintf("%+v %s", p, p.doc); strings.Contains(kept, "IGNORED") {
			t.Errorf("%s: an ignored member was kept: %s", event, kept)
		}
		for _, name := range []string{"transcript_path", "tool_response", "error", "prompt_id", "model", "workspace_roots", "url"} {
			if bytes.Contains(p.doc, []byte(`"`+name+`"`)) {
				t.Errorf("%s: member %s reaches pkg/action", event, name)
			}
		}
	}
}

func TestDecodeHandling(t *testing.T) {
	t.Parallel()

	const cursor = `{"conversation_id":"c-1","cursor_version":"3.21.18","transcript_path":null,"tool_name":"Shell","tool_input":{"command":"ls"},"cwd":"/work/acme"}`
	tests := []struct {
		name, event, stdin string
		native             bool
		want               Payload
	}{
		{"pre", EventPreToolUse, everyMember, false, Payload{
			Handling: Evaluate, SessionID: "s-1", CWD: "/home/alice/src/acme-app", PermissionMode: "default",
			ToolName: "mcp__acme__search", ToolUseID: "toolu_01", AgentType: "reviewer",
		}},
		{"post", EventPostToolUse, everyMember, false, Payload{
			Handling: LogOutcome, SessionID: "s-1", CWD: "/home/alice/src/acme-app", ToolName: "mcp__acme__search",
			ToolUseID: "toolu_01", Result: "success", DurationMS: 41,
		}},
		{"post failure, interrupted", EventPostToolUseFailure, everyMember, false, Payload{
			Handling: LogOutcome, SessionID: "s-1", CWD: "/home/alice/src/acme-app", ToolName: "mcp__acme__search",
			ToolUseID: "toolu_01", Result: "interrupted", DurationMS: 41,
		}},
		{
			"post failure", EventPostToolUseFailure, `{"session_id":"s-1","tool_name":"Bash","tool_input":{"command":"ls"},"error":"x","is_interrupt":false}`, false,
			Payload{Handling: LogOutcome, SessionID: "s-1", ToolName: "Bash", Result: "failure"},
		},
		{"session start", EventSessionStart, everyMember, false, Payload{
			Handling: SessionRecord, SessionID: "s-1", CWD: "/home/alice/src/acme-app", PermissionMode: "default", Source: "startup",
		}},
		{"config change asks for the tamper check", EventConfigChange, everyMember, false, Payload{
			Handling: TamperCheck, Source: "startup", FilePath: "/home/alice/.claude/settings.json",
		}},
		{"cursor import without a native install", EventPreToolUse, cursor, false, Payload{Handling: CursorImport}},
		{"cursor import beside a native install", EventPreToolUse, cursor, true, Payload{Handling: Ignore}},
		{"conversation_id alone is a cursor payload", EventPreToolUse, `{"conversation_id":"c-1","tool_name":"Shell"}`, true, Payload{Handling: Ignore}},
		{"cursor payload of another event", EventPostToolUse, cursor, false, Payload{Handling: Ignore}},
		{
			"copilot", EventPreToolUse, `{"timestamp":"2026-11-22T14:31:05Z","session_id":"s-9","toolName":"bash"}`, false,
			Payload{Handling: Unsupported, SessionID: "s-9"},
		},
		{
			"a timestamp beside transcript_path is not copilot", EventPreToolUse,
			`{"timestamp":1,"transcript_path":"/x","session_id":"s-1","tool_name":"Bash","tool_input":{"command":"ls"}}`, false,
			Payload{Handling: Evaluate, SessionID: "s-1", ToolName: "Bash"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Decode(tt.event, []byte(tt.stdin), Options{NativeCursor: tt.native})
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			tt.want.Event, got.doc = tt.event, nil
			if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", tt.want) {
				t.Errorf("Decode:\n got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

// TestDecodeFailsClosed: what cannot be read gives an error and no payload, so that the hook
// takes the failure rule of guard-runtime §9 and never treats the call as decided.
func TestDecodeFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, event, stdin string }{
		{"empty", EventPreToolUse, ``},
		{"not JSON", EventPreToolUse, `{"tool_name":`},
		{"an array", EventPreToolUse, `[{"tool_name":"Bash"}]`},
		{"null", EventPreToolUse, `null`},
		{"trailing data", EventPreToolUse, `{"tool_name":"Bash","tool_input":{}} {}`},
		{"unknown event", "Stop", `{"tool_name":"Bash","tool_input":{}}`},
		{"no event", "", `{"tool_name":"Bash","tool_input":{}}`},
		{"no tool name", EventPreToolUse, `{"tool_input":{"command":"ls"}}`},
		{"tool name of another type", EventPreToolUse, `{"tool_name":["Bash"],"tool_input":{"command":"ls"}}`},
		{"no tool input", EventPreToolUse, `{"tool_name":"Bash"}`},
		{"tool input is null", EventPreToolUse, `{"tool_name":"Bash","tool_input":null}`},
		{"tool input is a string", EventPostToolUse, `{"tool_name":"Bash","tool_input":"{\"command\":\"ls\"}"}`},
		{"another event name in the payload", EventPreToolUse, `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{}}`},
		{"larger than the cap", EventPreToolUse, `{"tool_name":"Bash","tool_input":{"command":"` + strings.Repeat("a", action.MaxInputSize) + `"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Decode(tt.event, []byte(tt.stdin), Options{})
			if !errors.Is(err, ErrPayload) || got.Handling != "" || got.doc != nil {
				t.Errorf("Decode = %+v, %v; want no payload and ErrPayload", got, err)
			}
			if err != nil && len(tt.stdin) > 0 && len(tt.stdin) < 100 && strings.Contains(err.Error(), tt.stdin) {
				t.Errorf("the error echoes the input: %v", err)
			}
		})
	}

	for _, event := range []string{EventSessionStart, EventConfigChange} {
		p, err := Decode(event, []byte(everyMember), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if a, err := p.Action(testEnv(p.CWD)); !errors.Is(err, ErrPayload) || a.Kind != "" {
			t.Errorf("%s: Action = kind %q, %v; want none and ErrPayload", event, a.Kind, err)
		}
	}
}

// TestConfigChangeAlwaysAsksForTheTamperCheck: the tamper check needs nothing from the payload,
// so a ConfigChange gets it whatever the payload is: another client's markers, members of an
// unexpected type, input that is not JSON or too large. Only string members are kept.
func TestConfigChangeAlwaysAsksForTheTamperCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, stdin  string
		native       bool
		source, file string
	}{
		{"cursor markers", `{"conversation_id":"c-1","cursor_version":"3.21.18","source":"user_settings","file_path":"/x"}`, false, "user_settings", "/x"},
		{"cursor markers beside a native install", `{"cursor_version":"3.21.18"}`, true, "", ""},
		{"copilot markers", `{"timestamp":"2026-11-22T14:31:05Z","source":"user_settings"}`, false, "user_settings", ""},
		{"source of another type", `{"source":42,"file_path":"/home/alice/.claude/settings.json"}`, false, "", "/home/alice/.claude/settings.json"},
		{"file_path of another type", `{"source":"user_settings","file_path":["/x"]}`, false, "user_settings", ""},
		{"not JSON", `{"source":`, false, "", ""},
		{"empty", ``, false, "", ""},
		{"null", `null`, false, "", ""},
		{"larger than the cap", `{"source":"` + strings.Repeat("a", action.MaxInputSize) + `"}`, false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Decode(EventConfigChange, []byte(tt.stdin), Options{NativeCursor: tt.native})
			want := Payload{Event: EventConfigChange, Handling: TamperCheck, Source: tt.source, FilePath: tt.file}
			if err != nil || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
				t.Errorf("Decode = %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

// TestActionErrorCarriesNoContent: an error of Action never repeats a message of pkg/action or
// of a probe, which could hold a path, a command or a host of the payload.
func TestActionErrorCarriesNoContent(t *testing.T) {
	t.Parallel()

	const marker = "MARKERacmeSECRET"
	for _, tt := range []struct{ tool, input string }{
		{"Agent", `{"subagent_type":["` + marker + `"]}`},
		{"Monitor", `{"command":["` + marker + `"]}`},
		{"WebSearch", `{"query":"` + marker + `","allowed_domains":["` + marker + `.example.com/x"]}`},
		{"Bash", `{"command":{"` + marker + `":1}}`},
	} {
		p, err := Decode(EventPreToolUse, []byte(`{"cwd":"/work/`+marker+`","tool_name":"`+tt.tool+`","tool_input":`+tt.input+`}`), Options{})
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.Action(testEnv(p.CWD))
		if err == nil {
			t.Errorf("%s: Action = kind %q, want an error", tt.tool, a.Kind)
			continue
		}
		if !errors.Is(err, ErrPayload) || err.Error() != ErrPayload.Error()+": the tool input cannot be normalised" {
			t.Errorf("%s: error %q, want only the fixed text", tt.tool, err)
		}
	}
}

// TestMCPServerName: the server-name rule of guard-classification §3.4.
func TestMCPServerName(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, tool, member, server, source, mcpTool string }{
		{"mcp_server.name wins over the split", "mcp__acme__tracker__create_issue", `,"mcp_server":{"name":"acme__tracker","source":"user"}`, "acme__tracker", "user", "create_issue"},
		{"first-__ split without the member", "mcp__acme-files__write__file", ``, "acme-files", "", "write__file"},
		{"plugin server by the member", "mcp__plugin_acme_docs__search", `,"mcp_server":{"name":"plugin_acme_docs","source":"plugin"}`, "plugin_acme_docs", "plugin", "search"},
		{"plugin-like name by the split", "mcp__plugin_acme_docs__search", ``, "plugin_acme_docs", "", "search"},
		{"plugin-like name by the member without source", "mcp__plugin_acme_docs__search", `,"mcp_server":{"name":"plugin_acme_docs"}`, "plugin_acme_docs", "", "search"},
		{"plugin-like project name", "mcp__plugin_acme_docs__search", `,"mcp_server":{"name":"plugin_acme_docs","source":"project"}`, "plugin_acme_docs", "project", "search"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdin := `{"session_id":"s","cwd":"/home/alice/src/acme-app","tool_name":"` + tt.tool + `","tool_input":{"q":"x"}` + tt.member + `}`
			p, err := Decode(EventPreToolUse, []byte(stdin), Options{})
			if err != nil {
				t.Fatal(err)
			}
			a, err := p.Action(testEnv(p.CWD))
			if err != nil || a.MCP == nil {
				t.Fatalf("Action: mcp %v, error %v", a.MCP, err)
			}
			if a.Kind != "mcp_call" || a.MCP.Server != tt.server || a.MCP.ServerSource != tt.source || a.MCP.Tool != tt.mcpTool {
				t.Errorf("kind %q, server %q, source %q, tool %q; want mcp_call, %q, %q, %q",
					a.Kind, a.MCP.Server, a.MCP.ServerSource, a.MCP.Tool, tt.server, tt.source, tt.mcpTool)
			}
		})
	}
}

// TestMCPServerSourceFromConfiguration: without mcp_server the source is the one of the server's
// definition in the client configuration, also for a name that looks like a plugin server.
func TestMCPServerSourceFromConfiguration(t *testing.T) {
	t.Parallel()

	for _, source := range []string{"project", "plugin"} {
		p, err := Decode(EventPreToolUse, []byte(`{"cwd":"/work/acme","tool_name":"mcp__plugin_acme_docs__search","tool_input":{"q":"x"}}`), Options{})
		if err != nil {
			t.Fatal(err)
		}
		env := testEnv(p.CWD)
		env.MCPServers = map[string]action.MCPServer{
			"plugin_acme_docs": {Source: source, Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "docs-server@1.0.0"}}},
		}
		a, err := p.Action(env)
		if err != nil || a.MCP == nil {
			t.Fatalf("Action: mcp %v, error %v", a.MCP, err)
		}
		if a.MCP.ServerSource != source || a.MCP.IdentitySource != "client_config" {
			t.Errorf("source %q, identity source %q; want %q, client_config", a.MCP.ServerSource, a.MCP.IdentitySource, source)
		}
	}
}

// TestRender covers the rows of guard-runtime §4.1 that the golden set does not pin: the
// text is written as it is (no HTML escaping), and an outcome or an event that is not known
// never gives an allowing answer.
func TestRender(t *testing.T) {
	t.Parallel()

	closed := Output{Stderr: []byte(FailClosedMessage + "\n"), ExitCode: 2}
	deny := func(decision, reason string) Output {
		return Output{Stdout: []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"` + decision +
			`","permissionDecisionReason":"` + reason + `"}}` + "\n")}
	}
	tests := []struct {
		name, event string
		outcome     Outcome
		message     string
		want        Output
	}{
		{"deny keeps <, > and &", EventPreToolUse, Deny, `a <b> & "c"`, deny("deny", `a <b> & \"c\"`)},
		{"deny_grant_needed is a deny", EventPreToolUse, DenyGrantNeeded, "m", deny("deny", "m")},
		{"deny_waiting is a deny", EventPreToolUse, DenyWaiting, "m", deny("deny", "m")},
		{"ask", EventPreToolUse, AskNative, "m", deny("ask", "m")},
		{"pre-approve", EventPreToolUse, PreApprove, "m", deny("allow", "m")},
		{"no objection", EventPreToolUse, NoObjection, "m", Output{}},
		{"allow by grant", EventPreToolUse, AllowByGrant, "m", Output{}},
		{"fail open", EventPreToolUse, FailOpen, "m", Output{}},
		{"fail closed ignores the message", EventPreToolUse, FailClosed, "m", closed},
		{"unknown outcome", EventPreToolUse, "allow", "m", closed},
		{"no outcome", EventPreToolUse, "", "", closed},
		{"unknown event", "Stop", NoObjection, "", closed},
		{"unknown event, deny", "Stop", Deny, "m", closed},
		{"unknown event, fail open", "Stop", FailOpen, "", Output{}},
		{"post-execution event, fail closed", EventPostToolUse, FailClosed, "", Output{}},
		{"post-execution failure, deny", EventPostToolUseFailure, Deny, "m", Output{}},
		{"session start, unknown outcome", EventSessionStart, "x", "m", Output{}},
		{"config change, fail closed", EventConfigChange, FailClosed, "", Output{}},
		{"deny without a message", EventPreToolUse, Deny, "", closed},
		{"ask without a message", EventPreToolUse, AskNative, "", closed},
		{"pre-approve without a message", EventPreToolUse, PreApprove, "", closed},
		{"deny_waiting without a message", EventPreToolUse, DenyWaiting, "", closed},
		{"a message of 1,000 characters", EventPreToolUse, Deny, strings.Repeat("é", 1000), deny("deny", strings.Repeat("é", 1000))},
		{"a message over 1,000 characters", EventPreToolUse, Deny, strings.Repeat("é", 1001), closed},
		{"pre-approve over 1,000 characters", EventPreToolUse, PreApprove, strings.Repeat("a", 1001), closed},
		{"no objection needs no message", EventPreToolUse, NoObjection, "", Output{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Render(tt.event, tt.outcome, tt.message)
			if !bytes.Equal(got.Stdout, tt.want.Stdout) || !bytes.Equal(got.Stderr, tt.want.Stderr) || got.ExitCode != tt.want.ExitCode {
				t.Errorf("Render:\n got %q %q %d\nwant %q %q %d", got.Stdout, got.Stderr, got.ExitCode, tt.want.Stdout, tt.want.Stderr, tt.want.ExitCode)
			}
		})
	}
}
