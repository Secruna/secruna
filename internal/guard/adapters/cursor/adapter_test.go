// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/mcpid"
)

// wantKind is the kind of every preToolUse tool of guard-classification §3.2.
func wantKind(tool string) string {
	kinds := map[string]string{
		"Shell": "shell", "Read": "file_read", "Grep": "file_read", "Write": "file_write", "Delete": "file_write",
		"Task": "subagent", "WebFetch": "net_fetch", "WebSearch": "net_fetch",
	}
	if k, ok := kinds[tool]; ok {
		return k
	}
	if strings.HasPrefix(tool, "MCP:") && tool != "MCP:" { // a bare prefix names no tool: unknown, kind other

		return "mcp_call"
	}
	return "other"
}

// refusedPayloads returns the corpus payloads that Decode refuses: a tool_input string of
// beforeMCPExecution that is not a JSON object (§3.2, input_invalid).
func refusedPayloads() map[string]bool {
	return map[string]bool{
		"beforeMCPExecution/021-tool-input-invalid-json.json": true, "beforeMCPExecution/022-tool-input-empty-string.json": true,
		"beforeMCPExecution/023-tool-input-array.json": true, "beforeMCPExecution/024-tool-input-null.json": true,
	}
}

// unnormalisedPayloads returns the corpus payloads that decode but that pkg/action refuses to
// normalise; the hook fails closed on them. Any other failure is a regression.
func unnormalisedPayloads() map[string]bool {
	return map[string]bool{
		"beforeMCPExecution/019-many-args.json":      true, // a member longer than action-v1 allows
		"beforeReadFile/030-no-workspace-roots.json": true, // no usable working directory
	}
}

// TestCorpusMapping: every corpus payload decodes; the usable ones normalise to a valid Action
// of the kind of §3.2, those §3.2 refuses are refused with ErrPayload, and exactly the payloads
// of unnormalisedPayloads fail normalisation.
func TestCorpusMapping(t *testing.T) {
	t.Parallel()

	refused, unnormalised := refusedPayloads(), unnormalisedPayloads()
	payloads := corpus(t)
	for _, name := range sortedKeys(payloads) {
		event := eventOf(name)
		p, err := Decode(event, bytes.NewReader(payloads[name]))
		if refused[name] {
			if !errors.Is(err, ErrPayload) {
				t.Errorf("%s: error %v, want ErrPayload (input_invalid)", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: Decode: %v", name, err)
			continue
		}
		a, err := p.Action(testEnv())
		if (err != nil) != unnormalised[name] {
			t.Errorf("%s: Action error %v; expected to fail: %v", name, err, unnormalised[name])
		}
		if err != nil {
			continue
		}
		if err := action.Validate(a); err != nil {
			t.Errorf("%s: not a valid secruna.action/v1: %v", name, err)
		}
		want := map[string]string{EventBeforeShell: "shell", EventBeforeMCP: "mcp_call", EventBeforeReadFile: "file_read"}[event]
		if event == EventPreToolUse {
			want = wantKind(p.ToolName)
		}
		if a.Kind != want || a.Client != Client || a.NativeEvent != event {
			t.Errorf("%s: kind %q client %q event %q, want kind %q", name, a.Kind, a.Client, a.NativeEvent, want)
		}
	}
}

func preToolUse(tool, input string) string {
	return `{"conversation_id":"c","generation_id":"g","cursor_version":"3.21.18","hook_event_name":"preToolUse",` +
		`"workspace_roots":["/home/alice/src/acme-app"],"cwd":"/home/alice/src/acme-app","tool_use_id":"t",` +
		`"tool_name":"` + tool + `","tool_input":` + input + `}`
}

// TestFileToolKeys: file tools take file_path, target_file, path in that order; a file tool
// without any of them has paths_unresolved; Grep without path reads cwd; Shell runs in
// working_directory when present (§3.2).
func TestFileToolKeys(t *testing.T) {
	t.Parallel()

	const root = "/home/alice/src/acme-app"
	tests := []struct {
		tool, input, path, op string
		unresolved            bool
	}{
		{"Read", `{"path":"c","target_file":"b","file_path":"a"}`, root + "/a", "read", false},
		{"Write", `{"path":"c","target_file":"b"}`, root + "/b", "write", false},
		{"Delete", `{"path":"c"}`, root + "/c", "write", false},
		{"Read", `{"contents":"x"}`, "", "", true},
		{"Write", `{"file_path":7}`, "", "", true},
		{"Grep", `{"pattern":"x"}`, root, "read", false},
		{"Grep", `{"pattern":"x","path":"src"}`, root + "/src", "read", false},
	}
	for _, tt := range tests {
		p, err := Decode(EventPreToolUse, strings.NewReader(preToolUse(tt.tool, tt.input)))
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.Action(testEnv())
		if err != nil {
			t.Fatalf("%s %s: %v", tt.tool, tt.input, err)
		}
		if tt.unresolved {
			if !a.PathsUnresolved || len(a.Paths) != 0 {
				t.Errorf("%s %s: paths %+v unresolved %v, want unresolved", tt.tool, tt.input, a.Paths, a.PathsUnresolved)
			}
			continue
		}
		if len(a.Paths) != 1 || a.Paths[0].Path != tt.path || a.Paths[0].Op != tt.op || a.PathsUnresolved {
			t.Errorf("%s %s: paths %+v, want %s (%s)", tt.tool, tt.input, a.Paths, tt.path, tt.op)
		}
	}

	// A post-execution Grep may come without tool_input: no panic, the cwd default still applies.
	post := `{"conversation_id":"c","generation_id":"g","hook_event_name":"postToolUse","cwd":"` + root + `","tool_name":"Grep","tool_use_id":"t"}`
	if p, err := Decode(EventPostToolUse, strings.NewReader(post)); err != nil {
		t.Errorf("postToolUse Grep without tool_input: %v", err)
	} else if a, err := p.Action(testEnv()); err != nil || len(a.Paths) != 1 || a.Paths[0].Path != root {
		t.Errorf("postToolUse Grep without tool_input: paths %+v (%v), want cwd", a.Paths, err)
	}

	p, _ := Decode(EventPreToolUse, strings.NewReader(preToolUse("Shell", `{"command":"ls","working_directory":"/home/alice/other"}`)))
	if a, err := p.Action(testEnv()); err != nil || a.CWD != "/home/alice/other" {
		t.Errorf("Shell cwd %q (%v), want working_directory", a.CWD, err)
	}
}

// TestMCPIdentity: the server identity rule of §3.4 for Cursor: the configured definition when
// its URL or command is the payload's (client_config), otherwise the payload's URL
// (payload_url) or launch command (payload_command); preToolUse names no server.
func TestMCPIdentity(t *testing.T) {
	t.Parallel()

	head := `{"conversation_id":"c","generation_id":"g","hook_event_name":"beforeMCPExecution","workspace_roots":["/home/alice/src/acme-app"],` +
		`"tool_name":"create_issue","tool_input":"{\"title\":\"x\"}","mcp_server_name":"tracker",`
	configured := map[string]action.MCPServer{"tracker": {Entry: mcpid.Entry{Transport: "http", URL: "https://mcp.example.com/mcp"}, Source: "user"}}
	tests := []struct {
		name, members, source string
		servers               map[string]action.MCPServer
	}{
		{"configured", `"url":"https://mcp.example.com/mcp"}`, "client_config", configured},
		{"url mismatch", `"url":"https://other.example.com/mcp"}`, "payload_url", configured},
		{"server url", `"mcp_server_url":"https://mcp.example.com/mcp"}`, "payload_url", nil},
		{"command", `"command":"npx -y acme-mcp"}`, "payload_command", nil},
		{"nothing", `"sandbox":false}`, "unavailable", nil},
	}
	for _, tt := range tests {
		p, err := Decode(EventBeforeMCP, strings.NewReader(head+tt.members))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		env := testEnv()
		env.MCPServers = tt.servers
		a, err := p.Action(env)
		if err != nil || a.MCP == nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if a.MCP.IdentitySource != tt.source || a.MCP.Server != "tracker" || a.MCP.Tool != "create_issue" {
			t.Errorf("%s: %+v, want identity_source %s", tt.name, a.MCP, tt.source)
		}
	}

	p, _ := Decode(EventPreToolUse, strings.NewReader(preToolUse("MCP:create_issue", `{"title":"x"}`)))
	if a, err := p.Action(testEnv()); err != nil || a.MCP == nil || a.MCP.Server != "<unknown>" || a.MCP.Tool != "create_issue" {
		t.Errorf("preToolUse MCP: %+v (%v), want server <unknown>, tool create_issue", a.MCP, err)
	}
}

// TestCallKeyFormula: the MCP subject is the tool and the JCS form of the arguments
// (guard-runtime §4.2 rule 1), the same for the object of preToolUse and the string of
// beforeMCPExecution; a read keys on its path only for Read and beforeReadFile, so a Grep of
// the same path neither shares the key of a read nor replays its decision.
func TestCallKeyFormula(t *testing.T) {
	t.Parallel()

	keyOf := func(event, stdin string) string {
		t.Helper()
		p, a := decodeAction(t, event, []byte(stdin))
		return CallKey(p, a)
	}
	jcs, err := canon.Transform([]byte(`{"title":"x","b":1}`))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("c\ng\nmcp_call\ncreate_issue\n" + string(jcs)))
	want := hex.EncodeToString(sum[:])[:32]
	if got := keyOf(EventPreToolUse, preToolUse("MCP:create_issue", `{"title":"x","b":1}`)); got != want {
		t.Errorf("preToolUse MCP key %q, want %q", got, want)
	}
	mcp := `{"conversation_id":"c","generation_id":"g","hook_event_name":"beforeMCPExecution","workspace_roots":["/home/alice/src/acme-app"],` +
		`"tool_name":"create_issue","tool_input":"{\"b\": 1, \"title\": \"x\"}","mcp_server_name":"tracker","url":"https://mcp.example.com/mcp"}`
	if got := keyOf(EventBeforeMCP, mcp); got != want {
		t.Errorf("beforeMCPExecution key %q, want %q", got, want)
	}

	read := keyOf(EventPreToolUse, preToolUse("Read", `{"file_path":"src/a.go"}`))
	file := keyOf(EventBeforeReadFile, `{"conversation_id":"c","generation_id":"g","hook_event_name":"beforeReadFile",`+
		`"workspace_roots":["/home/alice/src/acme-app"],"file_path":"/home/alice/src/acme-app/src/a.go","content":"x"}`)
	if read == "" || read != file {
		t.Errorf("Read key %q, beforeReadFile key %q; want one non-empty key", read, file)
	}
	if grep := keyOf(EventPreToolUse, preToolUse("Grep", `{"pattern":"x","path":"src/a.go"}`)); grep != "" {
		t.Errorf("Grep key %q, want none (Grep has no later event; it never replays a read's decision)", grep)
	}
}

// TestDecodeRefuses: what Decode refuses with ErrPayload (the hook answers fail_closed).
func TestDecodeRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, event, stdin string }{
		{"unregistered event", "beforeSubmitPrompt", `{}`},
		{"not an object", EventBeforeShell, `[]`},
		{"other event name", EventBeforeShell, `{"hook_event_name":"preToolUse","command":"ls"}`},
		{"preToolUse without tool", EventPreToolUse, `{"tool_input":{}}`},
		{"preToolUse string input", EventPreToolUse, `{"tool_name":"Shell","tool_input":"{}"}`},
		{"MCP object input", EventBeforeMCP, `{"tool_name":"t","tool_input":{}}`},
		{"MCP string not object", EventBeforeMCP, `{"tool_name":"t","tool_input":"[1]"}`},
		{"shell without command", EventBeforeShell, `{"cwd":"/w"}`},
		{"member of the wrong type", EventBeforeShell, `{"command":["ls"]}`},
		{"larger than the cap", EventBeforeShell, `{"command":"` + strings.Repeat("a", 8<<20) + `"}`},
	}
	for _, tt := range tests {
		if _, err := Decode(tt.event, strings.NewReader(tt.stdin)); !errors.Is(err, ErrPayload) {
			t.Errorf("%s: error %v, want ErrPayload", tt.name, err)
		}
	}
}

// TestSessionStart: sessionStart gives the session record of session-mode signal 4; a
// background flag that is not a boolean counts as a background agent (fail closed).
func TestSessionStart(t *testing.T) {
	t.Parallel()

	tests := []struct {
		flag string
		want bool
	}{{`true`, true}, {`false`, false}, {`"no"`, true}, {`null`, true}}
	for _, tt := range tests {
		stdin := `{"conversation_id":"c0nv","session_id":"s-1","hook_event_name":"sessionStart","composer_mode":"agent","is_background_agent":` + tt.flag + `}`
		p, err := Decode(EventSessionStart, strings.NewReader(stdin))
		if err != nil {
			t.Fatalf("%s: %v", tt.flag, err)
		}
		if p.Handling != SessionRecord || p.ConversationID != "c0nv" || p.SessionID != "s-1" || p.ComposerMode != "agent" || p.IsBackgroundAgent != tt.want {
			t.Errorf("%s: %+v, want background %v", tt.flag, p, tt.want)
		}
	}
	p, err := Decode(EventSessionStart, strings.NewReader(`{"conversation_id":"c0nv"}`))
	if err != nil || p.IsBackgroundAgent {
		t.Errorf("absent flag: %+v (%v), want interactive", p, err)
	}
}

// FuzzCursorAdapter: no input makes Decode, Action, CallKey or Render panic, and every
// output keeps the answer rules of checkSchema (acceptance criterion 4).
func FuzzCursorAdapter(f *testing.F) {
	for _, raw := range corpus(f) {
		if len(raw) < 4<<10 {
			f.Add(raw, uint8(0))
		}
	}
	f.Add([]byte(readFileHead+`x"}`), uint8(3))
	f.Add([]byte(`{"file_path":"/w","content":"é\\\"","attachments":[{"file_path":"/w/b"}]}`), uint8(3))
	f.Add([]byte(`{"tool_name":"t","tool_input":"{\"a\":[[\"~/x\"]]}","command":"npx -y s","workspace_roots":["/w"]}`), uint8(2))
	f.Add([]byte(`{"session_id":"s","is_background_agent":1}`), uint8(6))
	f.Add([]byte(`[1,2`), uint8(0))
	f.Add([]byte(`{"tool_name":"Grep","cwd":"/w"}`), uint8(4))

	events := []string{EventPreToolUse, EventBeforeShell, EventBeforeMCP, EventBeforeReadFile, EventPostToolUse, EventPostToolUseFailure, EventSessionStart, "stop"}
	f.Fuzz(func(t *testing.T, raw []byte, which uint8) {
		event := events[int(which)%len(events)]
		p, err := Decode(event, bytes.NewReader(raw))
		if err != nil && p.Handling != "" {
			t.Fatalf("an error with handling %q", p.Handling)
		}
		if err == nil && (p.Handling == Evaluate || p.Handling == LogOutcome) {
			if a, err := p.Action(testEnv()); err == nil {
				if a.Client != Client || a.Kind == "" {
					t.Fatalf("an Action without client or kind: %q %q", a.Client, a.Kind)
				}
				_ = CallKey(p, a)
			}
		}
		for _, outcome := range allOutcomes() {
			checkSchema(t, event, Render(event, outcome, string(raw)))
		}
	})
}
