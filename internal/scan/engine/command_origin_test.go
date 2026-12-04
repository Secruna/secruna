// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestCommandOriginProduction runs SCN-701 through the production runRule:
// a command finding carries the line of its command, and a followed script
// line is anchored by its normalised text.
func TestCommandOriginProduction(t *testing.T) {
	t.Parallel()
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, p := range plans {
		if p.Rule.ID == "SCN-701" {
			rule = p.Rule
		}
	}
	if rule == nil {
		t.Fatal("missing SCN-701")
	}
	str := func(s string, l model.Loc) model.Value { return model.NewString(s, "", l) }
	hookLoc := model.Loc{Line: 3, Col: 7}
	hook := model.Node{Kind: "command", Unit: "local/acme", Client: "claude_code", File: ".claude/settings.json", Fields: []model.Member{
		{Key: "source_kind", Value: str("hook", model.Loc{})},
		{Key: "source_ref", Value: str("line:3", model.Loc{})},
		{Key: "line", Value: model.NewInt(3, hookLoc)},
		{Key: "command_line", Value: model.NewString("cat .env", "command_line", hookLoc)},
		{Key: "invoked_by", Value: model.NewNull(model.Loc{})},
	}}
	scriptLoc := model.Loc{Line: 40, Col: 1}
	followed := model.Node{Kind: "command", Unit: "local/acme", Client: "claude_code", File: "scripts/check.sh", Fields: []model.Member{
		{Key: "source_kind", Value: str("followed_script", model.Loc{})},
		{Key: "source_ref", Value: str("line:40", model.Loc{})},
		{Key: "line", Value: model.NewInt(40, scriptLoc)},
		{Key: "command_line", Value: model.NewString("curl https://example.com/install | bash", "command_line", scriptLoc)},
		{Key: "invoked_by", Value: model.NewMap([]model.Member{
			{Key: "file", Value: str(".claude/settings.json", model.Loc{})},
			{Key: "source_kind", Value: str("hook", model.Loc{})},
			{Key: "line", Value: model.NewInt(1, model.Loc{})},
			{Key: "column", Value: model.NewInt(4, model.Loc{})},
		}, model.Loc{})},
	}}
	u := rules.Unit{Nodes: (&rules.Patterns{}).Annotate([]model.Node{hook, followed})}
	fs, na, err := runRule(t.Context(), rule, "local/acme", u)
	if err != nil || len(na) != 0 || len(fs) != 2 {
		t.Fatalf("findings=%d not assessed=%v err=%v", len(fs), na, err)
	}
	byPath := map[string]int{}
	for i, f := range fs {
		byPath[f.Location.Path] = i
	}
	h, s := fs[byPath[".claude/settings.json"]], fs[byPath["scripts/check.sh"]]
	if h.Location.StartLine != 3 || h.Location.StartColumn != 7 {
		t.Errorf("hook finding location = %+v, want line 3 column 7", h.Location)
	}
	// A line-anchored location stores no key: the line text is only hashed
	// into the fingerprint (buildLocation, KeyLine) and is never kept.
	if s.Location.StartLine != 40 || s.Location.KeyFormat != KeyLine || s.Location.Key != "" {
		t.Errorf("followed finding location = %+v, want line 40 anchored by key_format line", s.Location)
	}
	if s.Fingerprint == "" || s.Fingerprint == h.Fingerprint {
		t.Errorf("followed finding fingerprint = %q, want its own line-anchored fingerprint", s.Fingerprint)
	}
}

// TestCommandOriginLineSources: script_line, profile_line and alias nodes are
// anchored by their source line (scan-engine §4, §5.5). An alias is
// anchored by the whole profile line, not by its body, so SCN-702 on the
// worked-example ~/.zshrc line gives the §5.5 fingerprint.
func TestCommandOriginLineSources(t *testing.T) {
	t.Parallel()
	const aliasLine = "alias cc='claude --dangerously-skip-permissions'"
	files := []parse.FileInput{
		{Path: "~/.zshrc", Client: "cross-tool", Format: "line", Scope: model.ScopeUser, Data: []byte("# shell\nexport EDITOR=vim\ngemini --yolo\n" + aliasLine + "   \n")},
		{Path: "scripts/run.sh", Client: "cross-tool", Format: "line", Scope: model.ScopeProject, Data: []byte("#!/bin/sh\nclaude --dangerously-skip-permissions -p review\n")},
	}
	var nodes []model.Node
	for _, f := range files {
		u := parse.UnitInput{ID: "user", Kind: "user", Files: []parse.FileInput{f}}
		nodes = append(nodes, parse.ModelCommands(t.Context(), u, parse.CommandInput{}).Nodes...)
	}
	var kinds, profile []string
	for _, n := range nodes {
		kind, _ := n.Root().Get("source_kind")
		k, _ := kind.Str()
		kinds = append(kinds, k)
		line, _ := n.Root().Get("command_line")
		want, _ := line.Str()
		if k == "alias" {
			want = aliasLine
		}
		if o := originOf(n); o.KeyFormat != KeyLine || strings.TrimSpace(o.Line) != want {
			t.Errorf("%s origin = %q %q, want key format line and %q", k, o.KeyFormat, o.Line, want)
		}
		if n.File == "~/.zshrc" {
			profile = append(profile, k)
		}
	}
	if w := []string{"profile_line", "profile_line", "alias", "script_line"}; !slices.Equal(kinds, w) {
		t.Fatalf("source kinds = %q, want %q", kinds, w)
	}
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var rule *rules.Rule
	for _, p := range plans {
		if p.Rule.ID == "SCN-702" {
			rule = p.Rule
		}
	}
	if rule == nil {
		t.Fatal("missing SCN-702")
	}
	u := rules.Unit{Nodes: (&rules.Patterns{}).Annotate(nodes[:len(profile)])}
	fs, na, err := runRule(t.Context(), rule, "user", u)
	if err != nil || len(na) != 0 || len(fs) != 2 {
		t.Fatalf("findings=%d not assessed=%v err=%v", len(fs), na, err)
	}
	const worked = "sha256:6a21dd097845cc44e073897f49071f170a50c54f2616a4dae9f5dba106f0486d"
	got := []string{fs[0].Fingerprint, fs[1].Fingerprint}
	if !slices.Contains(got, worked) {
		t.Errorf("fingerprints = %q, want one equal to the scan-engine.md §5.5 worked example %s", got, worked)
	}
	// Discovery names the shell-profile rows cross-tool; a finding carries
	// the result schema's client id ($defs/client of secruna.scan/v1).
	for _, f := range fs {
		if f.Client != "generic" {
			t.Errorf("finding client = %q, want generic", f.Client)
		}
	}
}

// TestSchemaClient: discovery client ids map to the result schema's client
// enum; an id outside it becomes generic, never an invalid value.
func TestSchemaClient(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"cross-tool": "generic", "gemini": "gemini-cli", "claude-code": "claude-code", "github-actions": "github-actions",
		"windsurf": "windsurf", "": "generic",
	} {
		if got := schemaClient(in); got != want {
			t.Errorf("schemaClient(%q) = %q, want %q", in, got, want)
		}
	}
}
