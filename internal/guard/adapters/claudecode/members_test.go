// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// TestRepeatedMembersAreRefused: a payload that names a member twice is ambiguous, because its
// readers may disagree on which one counts, so it gives no payload. This holds for a member the
// adapter reads, for one it drops, for an escaped spelling and for the members of mcp_server.
func TestRepeatedMembersAreRefused(t *testing.T) {
	t.Parallel()

	const call = `"tool_name":"mcp__acme__search","tool_input":{"q":"x"}`
	tests := []struct{ name, event, stdin string }{
		{"tool_input", EventPreToolUse, `{` + call + `,"tool_input":{"q":"y"}}`},
		{"tool_name, same value", EventPreToolUse, `{` + call + `,"tool_name":"mcp__acme__search"}`},
		{"tool_name, escaped", EventPreToolUse, `{` + call + `,"tool\u005fname":"Read"}`},
		{"permission_mode", EventPreToolUse, `{"permission_mode":"dontAsk",` + call + `,"permission_mode":"default"}`},
		{"a dropped member", EventPreToolUse, `{"transcript_path":"/a",` + call + `,"transcript_path":"/b"}`},
		{"cursor marker", EventPreToolUse, `{"conversation_id":"a","conversation_id":"b",` + call + `}`},
		{"mcp_server.name", EventPreToolUse, `{` + call + `,"mcp_server":{"name":"acme","name":"other"}}`},
		{"tool_response", EventPostToolUse, `{` + call + `,"tool_response":1,"tool_response":2}`},
		{"source", EventSessionStart, `{"source":"startup","source":"resume"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := Decode(tt.event, []byte(tt.stdin), Options{})
			if !errors.Is(err, ErrPayload) || p.Handling != "" || p.doc != nil {
				t.Errorf("Decode = %+v, %v; want no payload and ErrPayload", p, err)
			}
		})
	}

	// The tamper check runs whatever the payload is, without a value that is ambiguous.
	p, err := Decode(EventConfigChange, []byte(`{"source":"user_settings","source":"skills","file_path":"/x"}`), Options{})
	if err != nil || p.Handling != TamperCheck || p.Source != "" || p.FilePath != "" {
		t.Errorf("ConfigChange: %+v, %v; want the tamper check without source and file path", p, err)
	}
}

// TestMCPServerMembersAreExact: only the exact names name and source are read from mcp_server.
// Another spelling does not replace the server, and a value of another type gives no payload.
func TestMCPServerMembersAreExact(t *testing.T) {
	t.Parallel()

	decode := func(server string) (Payload, error) {
		return Decode(EventPreToolUse, []byte(`{"cwd":"/work/acme","tool_name":"mcp__acme__search","tool_input":{},"mcp_server":`+server+`}`), Options{})
	}
	for server, want := range map[string][2]string{
		`{"name":"acme","Name":"other","source":"project","SOURCE":"user"}`: {"acme", "project"},
		`{"NAME":"other"}`: {"acme", ""}, // by the split of the tool name
		`{}`:               {"acme", ""},
		`null`:             {"acme", ""},
	} {
		p, err := decode(server)
		if err != nil {
			t.Errorf("%s: %v", server, err)
			continue
		}
		a, err := p.Action(testEnv(p.CWD))
		if err != nil || a.MCP == nil || a.MCP.Server != want[0] || a.MCP.ServerSource != want[1] {
			t.Errorf("%s: mcp %+v, %v; want server %q, source %q", server, a.MCP, err, want[0], want[1])
		}
	}
	for _, server := range []string{`"acme"`, `["acme"]`, `42`, `{"name":42}`, `{"name":"acme","source":[]}`} {
		if p, err := decode(server); !errors.Is(err, ErrPayload) || p.Handling != "" {
			t.Errorf("%s: %+v, %v; want no payload and ErrPayload", server, p, err)
		}
	}
}

// TestCopilotSession: the session of the one log record is read from both spellings that GitHub
// Copilot uses, session_id first, and only from a string.
func TestCopilotSession(t *testing.T) {
	t.Parallel()

	for members, want := range map[string]string{
		`"session_id":"s-1"`:                    "s-1",
		`"sessionId":"s-2"`:                     "s-2",
		`"sessionId":"s-2","session_id":"s-1"`:  "s-1",
		`"session_id":null,"sessionId":"s-2"`:   "s-2",
		`"session_id":["x"],"sessionId":"s-2"`:  "s-2",
		`"sessionId":42`:                        "",
		`"toolName":"bash","SessionID":"other"`: "",
	} {
		p, err := Decode(EventPreToolUse, []byte(`{"timestamp":1763822465000,`+members+`}`), Options{})
		if err != nil || p.Handling != Unsupported || p.SessionID != want {
			t.Errorf("%s: handling %q, session %q, %v; want unsupported, %q", members, p.Handling, p.SessionID, err, want)
		}
	}
}

// TestMemberBorders: white space, escapes and brackets inside strings do not move the border
// between two members, and dropped members of every type are skipped.
func TestMemberBorders(t *testing.T) {
	t.Parallel()

	const stdin = " {\r\n\t" + `"error" : "}\"]\\" , "a":-1.5e3,"b":[{"c":"]"},[ ]],"d":true ,"e":null,"":{}` + "\n," +
		`"tool\u005fname"` + "\t:\t" + `"Bash","tool_input" : { "command" : "echo \"}\"" } ,"duration_ms":7}` + " \n"
	p, err := Decode(EventPostToolUse, []byte(stdin), Options{})
	if err != nil || p.ToolName != "Bash" || p.DurationMS != 7 {
		t.Fatalf("Decode = %+v, %v; want Bash and 7 ms", p, err)
	}
	const want = `{"tool_name":"Bash","tool_input":{ "command" : "echo \"}\"" },"duration_ms":7}`
	if string(p.doc) != want {
		t.Errorf("kept %s, want %s", p.doc, want)
	}
	if p, err := Decode(EventSessionStart, []byte("{ }"), Options{}); err != nil || p.Handling != SessionRecord {
		t.Errorf("an empty object: %+v, %v; want an empty session record", p, err)
	}
}

// TestToolOutputIsNotCopied: Decode allocates far less than the size of a tool output, which it
// checks for its structure and drops. The test is not parallel, because it reads the allocations
// of the whole process.
func TestToolOutputIsNotCopied(t *testing.T) {
	const size, limit = 4 << 20, 256 << 10
	for event, member := range map[string]string{EventPostToolUse: "tool_response", EventPostToolUseFailure: "error"} {
		stdin := []byte(`{"tool_name":"Bash","tool_input":{"command":"ls"},"` + member + `":"` + strings.Repeat("a", size) + `"}`)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		p, err := Decode(event, stdin, Options{})
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		if got := after.TotalAlloc - before.TotalAlloc; got > limit {
			t.Errorf("%s: Decode allocates %d bytes beside a %s of %d, want at most %d", event, got, member, size, limit)
		}
		if kept := fmt.Sprintf("%+v %s", p, p.doc); strings.Contains(kept, "aaaa") {
			t.Errorf("%s: the %s was kept", event, member)
		}
	}
}
