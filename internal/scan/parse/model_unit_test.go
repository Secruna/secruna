// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/scan/model"
	builtin "github.com/secruna/secruna/rules"
)

// ruleNames returns the names that the description of a built-in rule lists
// between the texts from and to.
func ruleNames(t *testing.T, file, from, to string) []string {
	t.Helper()
	data, err := builtin.Files.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rule struct {
		Description struct {
			Checks string `yaml:"checks"`
		} `yaml:"description"`
	}
	if err := yaml.Unmarshal(data, &rule); err != nil {
		t.Fatal(err)
	}
	_, rest, okFrom := strings.Cut(rule.Description.Checks, from)
	list, _, okTo := strings.Cut(rest, to)
	if !okFrom || !okTo {
		t.Fatalf("%s: no list between %q and %q in %q", file, from, to, rule.Description.Checks)
	}
	under := regexp.MustCompile(`^(\S+) under a (\S+) directory$`)
	var out []string
	for item := range strings.SplitSeq(list, ",") {
		item = strings.TrimSpace(item)
		item = strings.TrimPrefix(strings.TrimPrefix(item, "and "), "or ")
		if m := under.FindStringSubmatch(item); m != nil {
			item = m[2] + "/" + m[1]
		}
		if item != "" {
			out = append(out, item)
		}
	}
	slices.Sort(out)
	return out
}

// TestModelListsMatchRules: the lists behind agent_config and
// credential_store hold exactly the names the rules SCN-704 and SCN-706
// describe, so neither side changes alone.
func TestModelListsMatchRules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file, from, to string
		list           []string
	}{
		{"SCN-704.yaml", "Repository files in ", ", and workflows with an agent step", agentConfigPaths},
		{"SCN-706.yaml", "Git-tracked files named ", " (matched by name", credentialStoreNames},
	} {
		got := slices.Sorted(slices.Values(tc.list))
		if diff := cmp.Diff(ruleNames(t, tc.file, tc.from, tc.to), got); diff != "" {
			t.Errorf("%s (-rule +code):\n%s", tc.file, diff)
		}
	}
}

// TestModelAgentConfig: agent_config is true for the listed paths and for
// AGENTS.md and CLAUDE.md in every directory of the repository, never for a
// user or managed file; agent_config_paths names each of them once.
func TestModelAgentConfig(t *testing.T) {
	t.Parallel()
	files := []struct {
		path  string
		scope model.Scope
		want  bool
	}{
		{"services/api/AGENTS.md", model.ScopeProject, true},
		{".claude/settings.local.json", model.ScopeLocal, true},
		{".claude/settings.json", model.ScopeProject, true},
		{".claude/CLAUDE.md", model.ScopeProject, true},
		{"CLAUDE.md", model.ScopeProject, true},
		{"web/CLAUDE.md", model.ScopeProject, true},
		{".vscode/mcp.json", model.ScopeProject, true},
		{".github/copilot-instructions.md", model.ScopeProject, true},
		{".vscode/settings.json", model.ScopeProject, false},
		{"web/.mcp.json", model.ScopeProject, false},
		{"docs/MY-AGENTS.md", model.ScopeProject, false},
		{"AGENTS.md/notes.txt", model.ScopeProject, false},
		{"~/.claude/CLAUDE.md", model.ScopeUser, false},
		{"/etc/claude-code/CLAUDE.md", model.ScopeManaged, false},
	}
	in := UnitInput{ID: "github.com/acme/app", Kind: "repository"}
	for _, f := range files {
		in.Files = append(in.Files, FileInput{Path: f.path, Scope: f.scope})
	}
	p := ModelUnit(context.Background(), in)
	for _, f := range files {
		v := field(t, nodeFor(t, p, KindFile, f.path), "agent_config")
		if b, ok := v.Bool(); !ok || b != f.want {
			t.Errorf("%s agent_config = %v, want %v", f.path, v, f.want)
		}
	}
	want := []string{
		".claude/", ".vscode/mcp.json", "services/api/AGENTS.md", "CLAUDE.md", "web/CLAUDE.md",
		".github/copilot-instructions.md",
	}
	got := stringItems(t, resolveOne(t, nodesOfKind(p, KindUnit)[0], "/agent_config_paths"))
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("agent_config_paths (-want +got):\n%s", diff)
	}
}

// TestModelCredentialStore: a store is matched by its name and, where the
// rule names one, its parent directory, at any depth.
func TestModelCredentialStore(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{
		".claude.json": true, "config/.claude.json": true, "a/b/claude_desktop_config.json": true,
		".claude/.credentials.json": true, "~/.codex/auth.json": true, "x/.cursor/cli-config.json": true,
		".credentials.json": false, "auth.json": false, "config/auth.json": false, "my.codex/auth.json": false,
		".codex/cli-config.json": false, ".codex/auth.json/x": false, "x.claude.json": false,
	} {
		if got := credentialStore(p); got != want {
			t.Errorf("credentialStore(%q) = %v, want %v", p, got, want)
		}
	}
}
