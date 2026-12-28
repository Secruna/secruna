// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// corpusActionsFile holds the expected Action of every corpus payload, one JSON object per line
// in payload order. After a deliberate change of the mapping, rewrite it and review the diff:
// tools/go test ./internal/guard/hook -run TestCorpusActions -update.
const corpusActionsFile = "testdata/corpus-actions.jsonl"

// corpusAction is the part of an Action that FR-3.6 names, without content: no command, no
// argument value and no secret. Refused is a payload that gives no Action (the hook fails closed).
type corpusAction struct {
	Payload    string   `json:"payload"`
	Refused    bool     `json:"refused,omitempty"`
	Kind       string   `json:"kind,omitempty"`
	Tool       string   `json:"native_tool,omitempty"`
	Shell      string   `json:"shell,omitempty"` // dialect and class
	Truncated  bool     `json:"truncated,omitempty"`
	Paths      []string `json:"paths,omitempty"` // operation and path
	Unresolved bool     `json:"paths_unresolved,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	MCPServer  string   `json:"mcp_server,omitempty"`
	MCPTool    string   `json:"mcp_tool,omitempty"`
	Identity   string   `json:"mcp_server_identity,omitempty"` // source and identity
	ArgKeys    []string `json:"mcp_arg_keys,omitempty"`
	Fetch      string   `json:"fetch_url,omitempty"`
	Subagent   string   `json:"subagent,omitempty"`
	Secrets    []string `json:"secrets,omitempty"` // pattern and location
	CWD        string   `json:"cwd,omitempty"`
	Permission string   `json:"client_permission_mode,omitempty"`
}

// corpusKinds is the kind column of guard-classification §3.1-§3.3 for the tool rows that are not
// kind other. It is written by hand, so that a rewritten golden file cannot hide a wrong kind.
func corpusKinds() map[string]string {
	return map[string]string{
		"Bash": "shell", "PowerShell": "shell", "Shell": "shell", "beforeShellExecution": "shell",
		"Read": "file_read", "NotebookRead": "file_read", "Glob": "file_read", "Grep": "file_read", "LS": "file_read", "beforeReadFile": "file_read",
		"Write": "file_write", "Edit": "file_write", "MultiEdit": "file_write", "NotebookEdit": "file_write", "Delete": "file_write", "apply_patch": "file_write",
		"WebFetch": "net_fetch", "WebSearch": "net_fetch",
		"Agent": "subagent", "Task": "subagent", "spawn_agent": "subagent",
		rowMCP: "mcp_call", rowMCPCur: "mcp_call", "beforeMCPExecution": "mcp_call",
	}
}

// corpusEnv is the environment of the hook for a payload. A payload with a drive path as working
// directory has the path rules of Windows, every other one those of Linux.
func corpusEnv(cwd string) action.Env {
	env := action.Env{
		OS: "linux", Home: "/home/alice", Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
	}
	if len(cwd) > 2 && cwd[1] == ':' {
		env.OS, env.Home, env.Vars = "windows", `C:\Users\alice`, map[string]string{"USERPROFILE": `C:\Users\alice`}
	}
	return env
}

// corpusActionOf decodes and normalises one payload as the hook does, and checks what follows
// from the payload itself: the kind of its tool row, the session, the mode and the command.
func corpusActionOf(t *testing.T, p corpusPayload) corpusAction {
	t.Helper()
	out := corpusAction{Payload: p.name}
	var members map[string]any
	if err := json.Unmarshal(p.raw, &members); err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	cwd, _ := members["cwd"].(string)
	if roots, _ := members["workspace_roots"].([]any); cwd == "" && len(roots) > 0 {
		cwd, _ = roots[0].(string)
	}
	var a action.Action
	d, err := decodePayload(t.Context(), Invocation{Client: p.client, Event: p.event, Home: t.TempDir()}, p.raw)
	if err == nil {
		a, err = d.action(corpusEnv(cwd))
	}
	if err != nil {
		out.Refused = true
		return out
	}
	if err := action.Validate(a); err != nil {
		t.Errorf("%s: not a valid Action: %v", p.name, err)
	}
	for _, s := range eventSpecs() {
		if s.key != (corpusKey{p.client, p.event}) {
			continue
		}
		want := corpusKinds()[s.rowOf(members)]
		if want == "" {
			want = "other"
		}
		if a.Kind != want {
			t.Errorf("%s: kind %q, want %q", p.name, a.Kind, want)
		}
	}
	session, _ := members["session_id"].(string)
	if p.client == "cursor" {
		session, _ = members["conversation_id"].(string)
	}
	if a.Client != p.client || a.NativeEvent != p.event || a.Session.ID != session || a.Session.Mode != "interactive" {
		t.Errorf("%s: client, event, session or mode is not that of the call", p.name)
	}

	out.Kind, out.Tool, out.Unresolved = a.Kind, a.NativeTool, a.PathsUnresolved
	out.CWD, out.Permission = a.CWD, a.Session.ClientPermission
	if a.Shell != nil {
		out.Shell, out.Truncated = a.Shell.Dialect+" "+a.Shell.Class, a.Shell.Truncated != nil && *a.Shell.Truncated
		command, ok := members["command"].(string)
		if input, isObject := members["tool_input"].(map[string]any); !ok && isObject {
			command, _ = input["command"].(string)
		}
		if a.Shell.Command != command && (!out.Truncated || !strings.HasPrefix(command, a.Shell.Command)) {
			t.Errorf("%s: the command is not that of the payload", p.name)
		}
	}
	for _, ref := range a.Paths {
		out.Paths = append(out.Paths, ref.Op+" "+ref.Path)
	}
	for _, ref := range a.Hosts {
		out.Hosts = append(out.Hosts, ref.Host)
	}
	if a.MCP != nil {
		out.MCPServer, out.MCPTool, out.ArgKeys = a.MCP.Server, a.MCP.Tool, a.MCP.ArgKeys
		out.Identity = strings.TrimSpace(a.MCP.IdentitySource + " " + a.MCP.ServerIdentity)
	}
	if a.Fetch != nil {
		out.Fetch = a.Fetch.URL
	}
	if a.Subagent != nil {
		out.Subagent = a.Subagent.Type
	}
	for _, s := range a.Secrets {
		out.Secrets = append(out.Secrets, s.Pattern+" "+s.Where)
	}
	return out
}

func encodeCorpusAction(t *testing.T, a corpusAction) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(a); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestCorpusActions compares the Action of every corpus payload with its expected Action
// (FR-3.6): the kind, the paths, the hosts, the MCP call and server identity, the shell class and the secrets found.
func TestCorpusActions(t *testing.T) {
	t.Parallel()

	var got strings.Builder
	for _, p := range loadPayloadCorpus(t) {
		got.WriteString(encodeCorpusAction(t, corpusActionOf(t, p)))
	}
	if credentialShaped(got.String()) {
		t.Fatal("the expected actions would carry a credential-shaped value")
	}
	if flag.Lookup(updateFlag).Value.String() == "true" {
		if err := os.WriteFile(corpusActionsFile, []byte(got.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(corpusActionsFile)
	if err != nil {
		t.Fatalf("read the expected actions: %v", err)
	}
	if diff := cmp.Diff(strings.Split(string(want), "\n"), strings.Split(got.String(), "\n")); diff != "" {
		t.Errorf("%s (-want +got):\n%s", corpusActionsFile, diff)
	}
}

// TestCorpusActionsNegativeControl changes one value of a payload of each client and proves that
// its expected Action no longer matches; the unchanged payload matches.
func TestCorpusActionsNegativeControl(t *testing.T) {
	t.Parallel()

	golden, err := os.ReadFile(corpusActionsFile)
	if err != nil {
		t.Fatal(err)
	}
	corpus := map[string]corpusPayload{}
	for _, p := range loadPayloadCorpus(t) {
		corpus[p.name] = p
	}
	tests := []struct{ payload, old, changed string }{
		{"claude-code/PreToolUse/012-read-source.json", `"file_path": "/home/`, `"file_path": "/srv/`},
		{"claude-code/PreToolUse/028-webfetch.json", `https://`, `https://other.`},
		{"codex/PreToolUse/001-bash-ls.json", `"ls -la"`, `"git push"`},
		{"cursor/beforeMCPExecution/005-stdio-npx.json", `"mcp_server_name": "`, `"mcp_server_name": "other-`},
		{"cursor/beforeMCPExecution/005-stdio-npx.json", `@acme/files-mcp`, `@acme/other-mcp`},
		{"cursor/beforeMCPExecution/001-http-both-urls.json", `/mcp"`, `/other"`},
		{"cursor/preToolUse/012-write-file-path.json", `"file_path"`, `"filename"`},
		{"cursor/beforeMCPExecution/001-http-both-urls.json", `"tool_input": "{`, `"tool_input": "`},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s %s", tt.payload, tt.old), func(t *testing.T) {
			t.Parallel()
			p, ok := corpus[tt.payload]
			if !ok || !bytes.Contains(p.raw, []byte(tt.old)) {
				t.Fatal("the payload or the value to change does not exist")
			}
			if line := encodeCorpusAction(t, corpusActionOf(t, p)); !strings.Contains(string(golden), line) {
				t.Fatalf("the unchanged payload does not match: %s", line)
			}
			p.raw = bytes.Replace(p.raw, []byte(tt.old), []byte(tt.changed), 1)
			if line := encodeCorpusAction(t, corpusActionOf(t, p)); strings.Contains(string(golden), line) {
				t.Errorf("the change was not caught: %s", line)
			}
		})
	}
}
