// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

// TestMCPArgsSameForEveryClient runs the MCP-P vectors (guard-classification §3.4, SEC-27)
// through the payload form of each client: the string tool_input of Cursor beforeMCPExecution,
// the object of Cursor preToolUse, and Codex. Each gives the kind, paths, hosts and
// paths_unresolved that Claude Code gives; TestMCPArgsConformance of claudecode pins those
// against the vectors, with the decision of the rules on them.
func TestMCPArgsSameForEveryClient(t *testing.T) {
	t.Parallel()

	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "src", "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	home = filepath.ToSlash(home)
	cwd := home + "/src/app"
	f, err := conformance.Load(os.DirFS("../../../testdata/conformance"), "action/mcpargs.jsonl", conformance.Placeholders{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	env := action.Env{
		OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-11-28T12:00:00", Weekday: "sat"},
	}

	type refs struct {
		Kind       string
		Paths      []schema.PathRef
		Hosts      []schema.HostRef
		Unresolved bool
	}
	type decoded interface {
		Action(env action.Env) (action.Action, error)
	}

	for _, line := range f.Vectors {
		t.Run(line.ID, func(t *testing.T) {
			t.Parallel()

			var v struct {
				Tool string          `json:"tool"`
				Args json.RawMessage `json:"args"`
			}
			if err := line.Decode(&v); err != nil {
				t.Fatal(err)
			}
			server, tool, ok := strings.Cut(strings.TrimPrefix(v.Tool, "mcp__"), "__")
			if !ok {
				t.Fatalf("tool %q names no server", v.Tool)
			}
			payload := func(members map[string]any) []byte {
				doc, err := json.Marshal(members)
				if err != nil {
					t.Fatal(err)
				}
				return doc
			}
			refsOf := func(name string, p decoded, err error) refs {
				if err != nil {
					t.Fatalf("%s: Decode: %v", name, err)
				}
				a, err := p.Action(env)
				if err != nil {
					t.Fatalf("%s: Action: %v", name, err)
				}
				return refs{a.Kind, a.Paths, a.Hosts, a.PathsUnresolved}
			}

			claudePayload, err := claudecode.Decode(claudecode.EventPreToolUse, payload(map[string]any{
				"session_id": "s-1", "cwd": cwd, "permission_mode": "default", "hook_event_name": claudecode.EventPreToolUse,
				"tool_name": v.Tool, "tool_use_id": "toolu_1", "tool_input": v.Args,
			}), claudecode.Options{})
			want := refsOf("claude-code", claudePayload, err)
			if want.Kind != "mcp_call" {
				t.Fatalf("kind = %q, want mcp_call", want.Kind)
			}

			codexPayload, err := codex.Decode(codex.EventPreToolUse, payload(map[string]any{
				"session_id": "s-1", "turn_id": "t-1", "cwd": cwd, "permission_mode": "default",
				"hook_event_name": codex.EventPreToolUse, "tool_name": v.Tool, "tool_use_id": "call_1", "tool_input": v.Args,
			}))
			if diff := cmp.Diff(want, refsOf("codex", codexPayload, err)); diff != "" {
				t.Errorf("codex (-claude-code +codex):\n%s", diff)
			}

			for event, members := range map[string]map[string]any{
				cursor.EventBeforeMCP: {
					"tool_name": tool, "tool_input": string(v.Args), "mcp_server_name": server, "command": "npx -y acme-mcp",
				},
				cursor.EventPreToolUse: {"tool_name": "MCP:" + tool, "tool_input": v.Args, "tool_use_id": "tool_1", "cwd": cwd},
			} {
				members["conversation_id"], members["generation_id"] = "c", "g"
				members["hook_event_name"], members["workspace_roots"] = event, []string{cwd}
				p, err := cursor.Decode(event, bytes.NewReader(payload(members)))
				if diff := cmp.Diff(want, refsOf(event, p, err)); diff != "" {
					t.Errorf("cursor %s (-claude-code +cursor):\n%s", event, diff)
				}
			}
		})
	}
}
