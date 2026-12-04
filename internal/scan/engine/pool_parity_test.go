// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

// Compare against the whole-unit serial producer sequence, not against
// another invocation of the pool. Compare private model values too: their JSON
// representation alone cannot establish preservation of all model facts.
func TestPoolMatchesSerialProducers(t *testing.T) {
	settings := parityFile(".claude/settings.json", "claude-code", "json", `{"permissions":{"allow":["Read"]},"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"echo example"}]}]}}`, parse.KindSettings, parse.KindPermissionRule)
	managed := parityFile("managed.json", "claude-code", "json", `{}`, parse.KindSettings)
	managed.Pattern.Scope = "managed"
	bad := managed
	bad.Path, bad.Content = "broken.json", []byte(`{`)
	disabled := managed
	disabled.Path, disabled.Content = "disabled.json", []byte(`{"permissions":{"disableBypassPermissionsMode":"disable"}}`)
	restricted := parityFile("~/.claude.json", "claude-code", "json", `{"projects":{"/acme/one":{"hasTrustDialogAccepted":true},"/acme/two":{"hasTrustDialogAccepted":false}}}`, parse.KindSettings, parse.KindTrustEntry)
	restricted.Pattern.Scope, restricted.row.Keys = "user", []string{"projects"}
	codex := parityFile("~/.codex/config.toml", "codex", "toml", "[projects.\"/acme/three\"]\ntrust_level = \"trusted\"\n", parse.KindSettings, parse.KindTrustEntry)
	codex.Pattern.Scope = "user"
	requirements := parityFile("requirements.toml", "codex", "toml", "approval_policy = \"never\"\n", parse.KindSettings)
	unread := settings
	unread.Path, unread.Content, unread.Unread = ".claude/settings.local.json", nil, true
	files := []walked{
		settings, managed, bad, disabled, restricted, codex, requirements, unread,
		parityFile(".cursor/settings.json", "cursor", "json", `{}`, parse.KindSettings),
		parityFile("remote-settings.json", "claude-code", "json", `{}`, parse.KindSettings),
		parityFile(".mcp.json", "claude-code", "json", `{"mcpServers":{"example":{"command":"echo","args":["example"]}}}`, parse.KindMCPServer),
		parityFile(".claude/agents/example.md", "claude-code", "markdown", "---\nname: example\n---\nSee [related](../../AGENTS.md).\n", parse.KindAgentDoc),
		parityFile(".github/copilot/agents/example.agent.md", "copilot", "markdown", "# Example\n", parse.KindAgentDoc),
		parityFile("AGENTS.md", "generic", "markdown", "# Example\n", parse.KindInstructionFile),
		parityFile(".env.example", "generic", "lines", "EXAMPLE=example\n", parse.KindEnvEntry),
		parityFile(".github/workflows/example.yml", "github-actions", "yaml", "on: push\njobs:\n  example:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo example\n", parse.KindWorkflow),
	}
	files[0].Symlink = true
	files[0].Pattern.AlsoReadBy = []string{"copilot"}
	owners, _ := parse.ReadCodeowners([]byte("* @acme/example\n"))
	for _, workers := range []int{1, 8} {
		previous := runtime.GOMAXPROCS(workers)
		t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
		for _, tc := range []struct {
			name, kind string
			files      []walked
		}{
			{"empty-repository", "repository", nil},
			{"empty-user", "user", nil},
			{"repository", "repository", files},
			{"user", "user", files},
			{"managed-false", "user", []walked{managed, requirements}},
			{"managed-unknown", "user", []walked{bad, managed}},
			{"managed-true", "user", []walked{bad, disabled}},
			{"managed-true-first", "user", []walked{disabled, bad}},
		} {
			t.Run(fmt.Sprintf("%d/%s", workers, tc.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ui := parse.UnitInput{
						ID: "local/acme", Kind: tc.kind, OS: "linux", Mode: "local", Environment: "workstation", CodeownersFile: "CODEOWNERS", Codeowners: owners,
						Tracked: func(string) gitindex.Tracked { return gitindex.TrackedTrue },
					}
					var mu sync.Mutex
					var probes []string
					trust := parse.TrustEnv{Home: "/acme", Probe: func(_ context.Context, path string) parse.TrustProbe {
						mu.Lock()
						defer mu.Unlock()
						probes = append(probes, path)
						return parse.TrustProbe{Self: true, WorkTrees: 1}
					}}
					want := serialProducerModel(t.Context(), ui, tc.files, trust)
					if tc.name == "repository" || tc.name == "user" {
						index := model.NewIndex(want.Nodes...)
						for _, kind := range []string{parse.KindUnit, parse.KindClient, parse.KindFile, parse.KindSettings, parse.KindPermissionRule, parse.KindMCPServer, parse.KindHook, parse.KindAgentDoc, parse.KindInstructionFile, parse.KindEnvEntry, parse.KindTrustEntry, parse.KindWorkflow, parse.KindCommand} {
							if len(index.ByKind(kind)) == 0 {
								t.Fatalf("reference fixture did not exercise %s", kind)
							}
						}
						if tc.kind == "user" && len(probes) != 2 {
							t.Fatalf("reference trust probes = %d, want 2", len(probes))
						}
					}
					wantProbes := slices.Clone(probes)
					probes = nil
					p := newPool()
					defer p.close()
					var result Result
					ru, err := modelUnit(t.Context(), ui, tc.files, mcpid.Context{}, trust, nil, &result, p)
					if err != nil {
						t.Fatal(err)
					}
					got := producerSnapshot{ru.Nodes, result.Diagnostics, ru.Unparsed}
					if diff := cmp.Diff(want, got, cmp.Exporter(func(reflect.Type) bool { return true }),
						cmpopts.SortSlices(parityLess[model.Node]), cmpopts.SortSlices(parityLess[schema.Diagnostic]), cmpopts.SortSlices(parityLess[rules.UnparsedFile])); diff != "" {
						t.Errorf("producer model (-serial +pool):\n%s", diff)
					}
					if diff := cmp.Diff(wantProbes, probes, cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
						t.Errorf("trust probes (-serial +pool):\n%s", diff)
					}
				})
			})
		}
	}
}

type producerSnapshot struct {
	Nodes       []model.Node
	Diagnostics []schema.Diagnostic
	Unparsed    []rules.UnparsedFile
}

// Sort only the output collections whose order the engine does not promise;
// preserve ordering inside node fields, documents, diagnostics and kinds.
func parityLess[T any](a, b T) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) < string(y)
}

func parityFile(path, client, format, content string, kinds ...string) walked {
	return walked{File: discover.File{
		Path: path, Size: int64(len(content)), Content: []byte(content),
		Pattern: discover.Pattern{Client: client, Format: format, Scope: "project"},
	}, row: discover.Row{Nodes: kinds}}
}

// This reference preserves the pre-pool modelUnit producer calls from
// 98d1f7f^:internal/scan/engine/pipeline.go, including whole-unit inputs.
// It intentionally does not call candidateModels or unitHeaders.
func serialProducerModel(ctx context.Context, ui parse.UnitInput, files []walked, trust parse.TrustEnv) producerSnapshot {
	var out producerSnapshot
	for _, f := range files {
		fi := parse.FileInput{
			Path: f.Path, Client: f.Pattern.Client, Scope: model.Scope(f.Pattern.Scope), Format: f.Pattern.Format,
			Size: f.Size, AlsoReadBy: f.Pattern.AlsoReadBy, Keys: f.row.Keys,
		}
		if f.Symlink {
			fi.Symlink = "inside"
		}
		if f.Refused != "" || f.Unread || f.Content == nil {
			kinds := slices.DeleteFunc(slices.Clone(f.row.Nodes), func(k string) bool { return k == parse.KindFile })
			out.Unparsed = append(out.Unparsed, rules.UnparsedFile{Path: f.Path, Kinds: kinds})
		} else {
			fi.Parsed, fi.Settings, fi.Data = true, slices.Contains(f.row.Nodes, parse.KindSettings), f.Content
		}
		ui.Files = append(ui.Files, fi)
	}
	add := func(p parse.Produced) {
		out.Nodes = append(out.Nodes, p.Nodes...)
		for _, d := range p.Diagnostics {
			out.Diagnostics = append(out.Diagnostics, schemaDiagnostic(d))
		}
		for _, u := range p.Unparsed {
			out.Unparsed = append(out.Unparsed, rules.UnparsedFile{Path: u.Path, Kinds: u.Kinds})
		}
	}
	add(parse.ModelUnit(ctx, ui))
	for _, n := range slices.Clone(out.Nodes) {
		i := slices.IndexFunc(ui.Files, func(f parse.FileInput) bool { return f.Path == n.File })
		if n.Kind == parse.KindSettings && i >= 0 && slices.Contains(files[i].row.Nodes, parse.KindPermissionRule) {
			doc, _ := n.Root().Get("doc")
			out.Nodes = append(out.Nodes, parse.ModelPermissions(ui, ui.Files[i], doc)...)
		}
	}
	for i, fi := range ui.Files {
		if fi.Parsed && slices.Contains(files[i].row.Nodes, parse.KindMCPServer) {
			add(parse.ModelMCPServers(ctx, ui, fi, mcpid.Context{}))
		}
	}
	add(parse.ModelHooks(ctx, ui))
	add(parse.ModelDocs(ctx, ui))
	add(parse.ModelEnv(ctx, ui))
	add(parse.ModelTrust(ctx, ui, trust))
	for i, fi := range ui.Files {
		if fi.Parsed && slices.Contains(files[i].row.Nodes, parse.KindWorkflow) {
			add(parse.ModelWorkflowSteps(ctx, ui, fi, parse.StepInput{}))
		}
	}
	cmds := parse.ModelCommands(ctx, ui, parse.CommandInput{Nodes: slices.Clone(out.Nodes)})
	cmds.Nodes = (&rules.Patterns{}).Annotate(cmds.Nodes)
	add(cmds)
	return out
}
