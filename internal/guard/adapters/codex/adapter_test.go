// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
)

// TestMain caps the fuzz minimisation of one input at 200 runs, the value of the CI jobs, unless
// -fuzzminimizetime is given. With the default of 60 s a worker can spend a whole 60 s run
// minimising one new input, and the run finds far fewer new inputs. Minimisation only shrinks an
// input that was already run, so the cap loses no checking.
func TestMain(m *testing.M) {
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.fuzzminimizetime" })
	if !given {
		if err := flag.Set("test.fuzzminimizetime", "200x"); err != nil {
			fmt.Fprintln(os.Stderr, "set the fuzz minimisation limit:", err)
			os.Exit(2)
		}
	}
	os.Exit(m.Run())
}

// payload returns a PreToolUse payload of Codex for a tool and its input.
func payload(t testing.TB, event, tool string, input any) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]any{
		"session_id": "019a90aa-0c11-7e00-8a1b-6f5d2c3b4a10", "transcript_path": nil, "cwd": "/home/alice/src/acme-app",
		"hook_event_name": event, "model": "gpt-5.5-codex", "permission_mode": "default", "turn_id": "turn-1",
		"tool_name": tool, "tool_use_id": "call_1", "tool_input": input,
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// normalised decodes a PreToolUse payload and normalises it.
func normalised(t *testing.T, tool string, input any, env action.Env) action.Action {
	t.Helper()
	p, err := Decode(EventPreToolUse, payload(t, EventPreToolUse, tool, input))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	a, err := p.Action(env)
	if err != nil {
		t.Fatalf("Action: %v", err)
	}
	if err := action.Validate(a); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return a
}

type pathOp struct{ Path, Op string }

func pathOps(a action.Action) []pathOp {
	var out []pathOp
	for _, p := range a.Paths {
		out = append(out, pathOp{p.Path, p.Op})
	}
	return out
}

// TestApplyPatchAddAndMove: a patch that adds one file and moves another yields both paths
// with op write, resolved against cwd.
func TestApplyPatchAddAndMove(t *testing.T) {
	t.Parallel()
	patch := "*** Begin Patch\n*** Add File: src/new.rs\n+fn main() {}\n*** Update File: src/a.rs\n*** Move to: src/b.rs\n@@\n-x\n+y\n*** End Patch\n"
	a := normalised(t, "apply_patch", map[string]string{"command": patch}, testEnv())
	want := []pathOp{
		{"/home/alice/src/acme-app/src/new.rs", "write"},
		{"/home/alice/src/acme-app/src/a.rs", "write"},
		{"/home/alice/src/acme-app/src/b.rs", "write"},
	}
	if a.Kind != "file_write" || a.PathsUnresolved {
		t.Errorf("kind %q, paths_unresolved %v", a.Kind, a.PathsUnresolved)
	}
	if d := cmp.Diff(want, pathOps(a)); d != "" {
		t.Errorf("paths (-want +got):\n%s", d)
	}
}

// TestApplyPatchPaths: every marker of assumption CA1, trailing white space, absolute and
// relative paths, and a patch without a readable path (paths_unresolved).
func TestApplyPatchPaths(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, patch string
		want        []pathOp
		unresolved  bool
	}{
		{
			"delete", "*** Begin Patch\n*** Delete File: docs/c.md\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/docs/c.md", "write"}},
			false,
		},
		{
			"trailing white space and CRLF", "*** Begin Patch\r\n*** Update File: docs/b.md  \t\r\n*** End Patch\r\n",
			[]pathOp{{"/home/alice/src/acme-app/docs/b.md", "write"}},
			false,
		},
		{
			"absolute", "*** Begin Patch\n*** Update File: /home/alice/.codex/config.toml\n*** End Patch\n",
			[]pathOp{{"/home/alice/.codex/config.toml", "write"}},
			false,
		},
		{
			"parent", "*** Begin Patch\n*** Add File: ../other/x\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/other/x", "write"}},
			false,
		},
		{"no path", "*** Begin Patch\n@@\n-x\n+y\n*** End Patch\n", nil, true},
		{"empty path", "*** Begin Patch\n*** Add File: \n*** End Patch\n", nil, true},
		// A marker the parser cannot read next to one it can: the read path stays, and the
		// Action says that a path is missing. Behind leading spaces or tabs pkg/action reads the
		// path as well; the Action stays unresolved, because the grammar is not verified.
		{
			"leading white space next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n+x\n  *** Update File: /home/alice/.codex/config.toml\n*** End Patch",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}, {"/home/alice/.codex/config.toml", "write"}},
			true,
		},
		{
			"no space after the colon next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n*** Delete File:/etc/x\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}},
			true,
		},
		{
			"other case next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n*** move to: /etc/x\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}},
			true,
		},
		{
			"empty path next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n*** Update File:   \n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}},
			true,
		},
		{
			"leading no-break space next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n\u00a0*** Update File: /etc/x\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}},
			true,
		},
		{
			"leading carriage return next to a readable path",
			"*** Begin Patch\n*** Add File: src/ok.rs\n\r*** Update File: /etc/x\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/src/ok.rs", "write"}},
			true,
		},
		{
			"asterisks in hunk text are no marker",
			"*** Begin Patch\n*** Update File: docs/b.md\n@@\n- ***bold***\n+ *** End of File\n*** End of File\n*** End Patch\n",
			[]pathOp{{"/home/alice/src/acme-app/docs/b.md", "write"}},
			false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := normalised(t, "apply_patch", map[string]string{"command": tc.patch}, testEnv())
			if d := cmp.Diff(tc.want, pathOps(a)); d != "" {
				t.Errorf("paths (-want +got):\n%s", d)
			}
			if a.PathsUnresolved != tc.unresolved {
				t.Errorf("paths_unresolved = %v, want %v", a.PathsUnresolved, tc.unresolved)
			}
		})
	}
}

// TestToolKinds: the rows of guard-classification §3.3.
func TestToolKinds(t *testing.T) {
	t.Parallel()
	for tool, want := range map[string]string{
		"Bash": "shell", "apply_patch": "file_write", "mcp__acme__search": "mcp_call", "spawn_agent": "subagent",
		"Agent": "subagent", "view_image": "other", "update_plan": "other", "write_stdin": "other", "acme_custom_tool": "other",
	} {
		a := normalised(t, tool, map[string]string{"command": "ls"}, testEnv())
		if a.Kind != want || a.NativeTool != tool || a.Client != Client {
			t.Errorf("%s: kind %q native %q client %q, want kind %q", tool, a.Kind, a.NativeTool, a.Client, want)
		}
	}
}

// TestWriteStdin: a write_stdin payload, if Codex sends one, gives an Action whose text is
// searched for secrets and is not classified as a command.
func TestWriteStdin(t *testing.T) {
	t.Parallel()
	secret := "ghp_" + strings.Repeat("a1B2", 9)
	a := normalised(t, "write_stdin", map[string]any{"session_id": 3, "chars": "export T=" + secret + "\n"}, testEnv())
	if a.Kind != "other" || a.Shell != nil || len(a.Paths) != 0 {
		t.Errorf("kind %q, shell %v, %d paths; want other and neither", a.Kind, a.Shell != nil, len(a.Paths))
	}
	if len(a.Secrets) != 1 || a.Secrets[0].Where != "tool_input.chars" {
		t.Errorf("%d secret findings, want one at tool_input.chars", len(a.Secrets))
	}
}

// TestSubagentType: tool_input.agent_type is the type of a subagent start, for both names of
// the tool and both tool events; an absent or null member leaves the type out.
func TestSubagentType(t *testing.T) {
	t.Parallel()
	for _, event := range []string{EventPreToolUse, EventPostToolUse} {
		for _, tool := range []string{"spawn_agent", "Agent"} {
			for input, want := range map[string]string{
				`{"prompt":"x","agent_type":"reviewer"}`:            "reviewer",
				`{"agent_type":"` + strings.Repeat("x", 128) + `"}`: strings.Repeat("x", 128),
				`{"prompt":"x"}`:      "",
				`{"agent_type":null}`: "",
				`{"Agent_Type":"reviewer","subagent_type":"code-reviewer"}`: "",
			} {
				p, err := Decode(event, payload(t, event, tool, json.RawMessage(input)))
				if err != nil {
					t.Fatal(err)
				}
				a, err := p.Action(testEnv())
				if err != nil {
					t.Errorf("%s %s %s: %v", event, tool, input, err)
					continue
				}
				if err := action.Validate(a); err != nil {
					t.Errorf("%s %s %s: Validate: %v", event, tool, input, err)
				}
				got := ""
				if a.Subagent != nil {
					got = a.Subagent.Type
				}
				if got != want || (a.Subagent != nil) != (want != "") {
					t.Errorf("%s %s %s: subagent %+v, want type %q", event, tool, input, a.Subagent, want)
				}
			}
		}
	}

	if a := normalised(t, "acme_custom_tool", map[string]string{"agent_type": "reviewer"}, testEnv()); a.Subagent != nil {
		t.Errorf("a tool that starts no subagent has subagent %+v", a.Subagent)
	}
}

// TestSubagentTypeRefused: an agent_type that is no string, or longer than action-v1 allows,
// gives no Action, and the error does not repeat it.
func TestSubagentTypeRefused(t *testing.T) {
	t.Parallel()
	const marker = "MARKERacme"
	for _, value := range []string{
		`false`, `42`, `["` + marker + `"]`, `{"type":"` + marker + `"}`, `"` + marker + strings.Repeat("x", 119) + `"`,
	} {
		p, err := Decode(EventPreToolUse, payload(t, EventPreToolUse, "spawn_agent", json.RawMessage(`{"agent_type":`+value+`}`)))
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.Action(testEnv())
		if !errors.Is(err, ErrPayload) || !reflect.DeepEqual(a, action.Action{}) {
			t.Errorf("%s: kind %q, error %v; want the zero Action and ErrPayload", value, a.Kind, err)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error repeats the input: %v", value, err)
		}
	}
}

// TestMCPServerName: the configured server names are matched longest-first before the
// first-"__" rule (guard-classification §3.4).
func TestMCPServerName(t *testing.T) {
	t.Parallel()
	configured := testEnv()
	configured.MCPServers = map[string]action.MCPServer{
		"acme":       {Entry: mcpid.Entry{Command: "acme-mcp"}, Source: "user"},
		"acme__docs": {Entry: mcpid.Entry{Command: "acme-docs-mcp"}, Source: "user"},
	}
	for _, tc := range []struct {
		name, tool       string
		env              action.Env
		server, toolName string
	}{
		{"first __ without configuration", "mcp__acme__docs__search", testEnv(), "acme", "docs__search"},
		{"longest configured name", "mcp__acme__docs__search", configured, "acme__docs", "search"},
		{"shorter configured name", "mcp__acme__issues", configured, "acme", "issues"},
	} {
		a := normalised(t, tc.tool, map[string]string{"query": "install"}, tc.env)
		if a.MCP == nil || a.MCP.Server != tc.server || a.MCP.Tool != tc.toolName {
			t.Errorf("%s: mcp = %+v, want server %q tool %q", tc.name, a.MCP, tc.server, tc.toolName)
		}
	}
}

// TestPostToolUseResult: of tool_response only its JSON type, an integer exit_code/exitCode
// or a boolean isError is read; anything else is unknown, never success.
func TestPostToolUseResult(t *testing.T) {
	t.Parallel()
	for response, want := range map[string]string{
		`{"exit_code":0,"output":"x"}`: ResultSuccess,
		`{"exit_code":1}`:              ResultFailure,
		`{"exitCode":0}`:               ResultSuccess,
		`{"exitCode":-1}`:              ResultFailure,
		`{"isError":false}`:            ResultSuccess,
		`{"isError":true}`:             ResultFailure,
		`{"exit_code":"0"}`:            ResultUnknown,
		`{"exit_code":0.5}`:            ResultUnknown,
		`{"exit_code":1e400}`:          ResultUnknown,
		`{"isError":"false"}`:          ResultUnknown,
		`{"exit_code":null}`:           ResultUnknown,
		`{"content":[]}`:               ResultUnknown,
		`"text output"`:                ResultUnknown,
		`[1,2]`:                        ResultUnknown,
		`null`:                         ResultUnknown,
		`0`:                            ResultUnknown,
	} {
		var doc map[string]any
		_ = json.Unmarshal(payload(t, EventPostToolUse, "Bash", map[string]string{"command": "ls"}), &doc)
		doc["tool_response"] = json.RawMessage(response)
		stdin, _ := json.Marshal(doc)
		p, err := Decode(EventPostToolUse, stdin)
		if err != nil {
			t.Errorf("%s: Decode: %v", response, err)
			continue
		}
		if p.Handling != LogOutcome || p.Result != want {
			t.Errorf("%s: handling %q result %q, want %q", response, p.Handling, p.Result, want)
		}
	}

	stdin := payload(t, EventPostToolUse, "Bash", map[string]string{"command": "ls"})
	p, err := Decode(EventPostToolUse, stdin)
	if err != nil || p.Result != ResultUnknown {
		t.Errorf("no tool_response: result %q, error %v; want unknown", p.Result, err)
	}
}

// TestDecodeReadsOnlyTheAllowList: tool_response content, transcript_path and model never
// reach the Action; SessionStart gives a session record.
func TestDecodeReadsOnlyTheAllowList(t *testing.T) {
	t.Parallel()
	var doc map[string]any
	_ = json.Unmarshal(payload(t, EventPostToolUse, "acme_custom_tool", map[string]string{"q": "x"}), &doc)
	doc["tool_response"] = map[string]any{"exit_code": 0, "output": "SECRET-OUTPUT-MARKER"}
	stdin, _ := json.Marshal(doc)
	p, err := Decode(EventPostToolUse, stdin)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Action(testEnv())
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := action.Encode(a)
	for _, s := range []string{"SECRET-OUTPUT-MARKER", "gpt-5.5-codex"} {
		if strings.Contains(string(enc), s) || strings.Contains(string(p.doc), s) {
			t.Errorf("%s reached the Action", s)
		}
	}

	start := []byte(`{"session_id":"s1","cwd":"/w","hook_event_name":"SessionStart","source":"startup","permission_mode":"default","model":"m"}`)
	p, err = Decode(EventSessionStart, start)
	if err != nil || p.Handling != SessionRecord || p.SessionID != "s1" || p.Source != "startup" || p.PermissionMode != "default" {
		t.Errorf("SessionStart: %+v, %v", p, err)
	}
	if _, err := p.Action(testEnv()); !errors.Is(err, ErrPayload) {
		t.Errorf("SessionStart Action error = %v, want ErrPayload", err)
	}
}

// TestDecodeRefuses: what Decode refuses, wrapping ErrPayload and returning the zero Payload.
func TestDecodeRefuses(t *testing.T) {
	t.Parallel()
	good := payload(t, EventPreToolUse, "Bash", map[string]string{"command": "ls"})
	for name, tc := range map[string]struct {
		event string
		stdin []byte
	}{
		"unregistered event": {"Stop", good},
		"other event named":  {EventPostToolUse, good},
		"not JSON":           {EventPreToolUse, []byte("{")},
		"not an object":      {EventPreToolUse, []byte("[]")},
		"null":               {EventPreToolUse, []byte("null")},
		"no tool name":       {EventPreToolUse, payload(t, EventPreToolUse, "", map[string]string{"command": "ls"})},
		"tool input string":  {EventPreToolUse, payload(t, EventPreToolUse, "Bash", "ls")},
		"no tool input":      {EventPreToolUse, payload(t, EventPreToolUse, "Bash", nil)},
		"wrong member type":  {EventPreToolUse, []byte(`{"tool_name":1,"tool_input":{}}`)},
		"too large":          {EventPreToolUse, []byte(`{"x":"` + strings.Repeat("a", action.MaxInputSize) + `"}`)},
	} {
		p, err := Decode(tc.event, tc.stdin)
		if !errors.Is(err, ErrPayload) || !reflect.DeepEqual(p, Payload{}) {
			t.Errorf("%s: %+v, %v; want the zero Payload and ErrPayload", name, p, err)
		}
	}
}

// TestRender: the output table of guard-runtime §4.3 and general rule 1.
func TestRender(t *testing.T) {
	t.Parallel()
	closed := Output{Stderr: []byte(FailClosedMessage + "\n"), ExitCode: 2}
	deny := Output{Stdout: []byte(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"m <&>"}}` + "\n")}
	for _, tc := range []struct {
		event   string
		outcome Outcome
		want    Output
	}{
		{EventPreToolUse, NoObjection, Output{}},
		{EventPreToolUse, PreApprove, Output{}},
		{EventPreToolUse, AllowByGrant, Output{}},
		{EventPreToolUse, FailOpen, Output{}},
		{EventPreToolUse, Deny, deny},
		{EventPreToolUse, DenyGrantNeeded, deny},
		{EventPreToolUse, DenyWaiting, deny},
		{EventPreToolUse, AskNative, deny},
		{EventPreToolUse, FailClosed, closed},
		{EventPreToolUse, "ask", closed},
		{EventPostToolUse, FailClosed, Output{}},
		{EventPostToolUse, Deny, Output{}},
		{EventSessionStart, FailClosed, Output{}},
		{"Stop", Deny, closed},
		{"Stop", FailOpen, Output{}},
	} {
		if d := cmp.Diff(tc.want, Render(tc.event, tc.outcome, "m <&>")); d != "" {
			t.Errorf("Render(%s, %s) (-want +got):\n%s", tc.event, tc.outcome, d)
		}
	}
}

// TestUnreadMarkerMember: the patch text is the member "command", spelled exactly as
// pkg/action reads it; a member in another case does not replace it. The path behind the
// leading space is read, and the Action is unresolved all the same.
func TestUnreadMarkerMember(t *testing.T) {
	t.Parallel()

	stdin := `{"cwd":"/w","hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{` +
		`"command":"*** Add File: a\n *** Add File: /etc/x\n","commanD":"*** Add File: a\n"}}`
	p, err := Decode(EventPreToolUse, []byte(stdin))
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Action(testEnv())
	if err != nil {
		t.Fatal(err)
	}
	if d := cmp.Diff([]pathOp{{"/w/a", "write"}, {"/etc/x", "write"}}, pathOps(a)); d != "" {
		t.Errorf("paths (-want +got):\n%s", d)
	}
	if !a.PathsUnresolved {
		t.Error("paths_unresolved = false, want true")
	}
}

// FuzzApplyPatch: no patch text and no working directory make Decode or Action panic; an
// Action that comes back is valid, every path is op write, and a patch without paths is
// unresolved. TestMain bounds the minimisation of a new input.
func FuzzApplyPatch(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(corpusDir, "*apply-patch*.json"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		var doc struct {
			CWD   string `json:"cwd"`
			Input struct {
				Command string `json:"command"`
			} `json:"tool_input"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			f.Fatal(err)
		}
		f.Add(doc.CWD, doc.Input.Command)
	}
	f.Add("~", "*** Update File: ~ enforce\n")
	f.Add("/w", "*** Add File: \n*** Move to: ../x\n*** Delete File: $HOME/x\n*** Update File: C:\\x\n")
	f.Add("", "*** Add File: a\x00b\n")

	env := testEnv()
	f.Fuzz(func(t *testing.T, cwd, patch string) {
		stdin, err := json.Marshal(map[string]any{
			"cwd": cwd, "hook_event_name": EventPreToolUse, "tool_name": "apply_patch", "tool_input": map[string]string{"command": patch},
		})
		if err != nil {
			return
		}
		p, err := Decode(EventPreToolUse, stdin)
		if err != nil {
			return
		}
		a, err := p.Action(env)
		if err != nil {
			if !reflect.DeepEqual(a, action.Action{}) {
				t.Fatalf("an Action came back with the error %v", err)
			}
			return
		}
		if err := action.Validate(a); err != nil {
			t.Fatalf("invalid Action: %v", err)
		}
		if a.Kind != "file_write" || (len(a.Paths) == 0 && !a.PathsUnresolved) {
			t.Fatalf("kind %q, %d paths, unresolved %v", a.Kind, len(a.Paths), a.PathsUnresolved)
		}
		for _, ref := range a.Paths {
			if ref.Op != "write" {
				t.Fatalf("op %q", ref.Op)
			}
		}
	})
}
