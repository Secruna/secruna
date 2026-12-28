// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// Launch identities of the fixtures: "sl1:" + 26 Crockford base32 characters.
const (
	launchA = "sl1:AAAAAAAAAAAABBBBBBBBBBBBBB"
	launchB = "sl1:CCCCCCCCCCCCDDDDDDDDDDDDDD"
	launchC = "sl1:EEEEEEEEEEEEFFFFFFFFFFFFFF"
)

// def is one MCP server definition of a fixture; launch "" is Unknown.
type def struct {
	client string
	scope  model.Scope
	file   string
	name   string
	launch string
	line   int
}

func (d def) node() model.Node {
	var none model.Loc
	launch := model.NewUnknown("input_unparsed", none)
	if d.launch != "" {
		launch = model.NewString(d.launch, "launch_id", none)
	}
	return model.Node{
		Kind: "mcp_server", Unit: "u1", File: d.file, Scope: d.scope, Client: d.client,
		Fields: []model.Member{
			{Key: "name", Value: model.NewString(d.name, "name", model.Loc{Line: d.line, Col: 5})},
			{Key: "key", Value: model.NewString("/mcpServers/"+d.name, "", none)},
			{Key: "command_base", Value: model.NewString("npx", "command", none)},
			{Key: "url_host", Value: model.NewNull(none)},
			{Key: "launch_id", Value: launch},
		},
	}
}

func shadowInput(scope string, defs ...def) rules.DetectInput {
	ix := model.NewIndex()
	for _, d := range defs {
		ix.Add(d.node())
	}
	facts := model.NewMap([]model.Member{{Key: "scope", Value: model.NewString(scope, "", model.Loc{})}}, model.Loc{})
	var users *model.Index
	if scope == "all" {
		users = model.NewIndex()
	}
	return rules.DetectInput{UserNodes: users, Rule: rules.RuleRef{ID: "SCN-507", Version: 1}, Unit: "u1", Nodes: ix, Facts: facts}
}

// shadowHit is what a test checks of a hit.
type shadowHit struct {
	Subject         int
	Path            string
	Line            int
	Related         []string
	WinningScope    string
	ProjectOverUser bool
	Launches        []string // short launch_id forms of the definitions, in definition order
}

func summarise(t *testing.T, out rules.DetectOutput) []shadowHit {
	t.Helper()
	var got []shadowHit
	for _, h := range out.Hits {
		s := shadowHit{Subject: h.Subject, Path: h.Location.Path, Line: h.Location.Line}
		for _, r := range h.Related {
			s.Related = append(s.Related, r.Path)
		}
		if v, ok := h.Evidence["winning_scope"].Str(); ok {
			s.WinningScope = v
		}
		if b, ok := h.Evidence["project_over_user"].Bool(); ok {
			s.ProjectOverUser = b
		}
		for _, d := range h.Evidence["definitions"].Items() {
			l, _ := d.Get("launch_id")
			v, _ := l.Str()
			s.Launches = append(s.Launches, v)
		}
		got = append(got, s)
	}
	return got
}

// TestMCPShadowingPrecedence covers the grouping by client and name and the
// precedence of SCN-507 (local > project > user): the hit is at the winning
// definition, every other definition is related, and project over user is
// flagged for the high severity case.
func TestMCPShadowingPrecedence(t *testing.T) {
	t.Parallel()
	user := def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 3}
	project := def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4}
	local := def{"claude-code", model.ScopeLocal, "~/.claude.json", "github", launchC, 12}
	tests := []struct {
		name string
		defs []def
		want []shadowHit
	}{
		{
			name: "project overrides user",
			defs: []def{user, project},
			want: []shadowHit{{
				Subject: 1, Path: ".mcp.json", Line: 4, Related: []string{"~/.claude.json"},
				WinningScope: "project", ProjectOverUser: true,
				Launches: []string{"sl1:CCCCCCCCCCCC", "sl1:AAAAAAAAAAAA"},
			}},
		},
		{
			name: "identical definitions in two scopes",
			defs: []def{user, {"claude-code", model.ScopeProject, ".mcp.json", "github", launchA, 4}},
		},
		{
			name: "same name in two clients",
			defs: []def{user, {"cursor", model.ScopeProject, ".cursor/mcp.json", "github", launchB, 4}},
		},
		{
			name: "local wins over project and user",
			defs: []def{user, project, local},
			want: []shadowHit{{
				Subject: 2, Path: "~/.claude.json", Line: 12, Related: []string{".mcp.json", "~/.claude.json"},
				WinningScope: "local",
				Launches:     []string{"sl1:EEEEEEEEEEEE", "sl1:CCCCCCCCCCCC", "sl1:AAAAAAAAAAAA"},
			}},
		},
		{
			name: "local overrides user",
			defs: []def{user, local},
			want: []shadowHit{{
				Subject: 1, Path: "~/.claude.json", Line: 12, Related: []string{"~/.claude.json"},
				WinningScope: "local",
				Launches:     []string{"sl1:EEEEEEEEEEEE", "sl1:AAAAAAAAAAAA"},
			}},
		},
		{
			name: "local overrides project",
			defs: []def{project, local},
			want: []shadowHit{{
				Subject: 1, Path: "~/.claude.json", Line: 12, Related: []string{".mcp.json"},
				WinningScope: "local",
				Launches:     []string{"sl1:EEEEEEEEEEEE", "sl1:CCCCCCCCCCCC"},
			}},
		},
		{
			name: "cursor project overrides cursor user",
			defs: []def{
				{"cursor", model.ScopeUser, "~/.cursor/mcp.json", "github", launchA, 2},
				{"cursor", model.ScopeProject, ".cursor/mcp.json", "github", launchB, 2},
			},
			want: []shadowHit{{
				Subject: 1, Path: ".cursor/mcp.json", Line: 2, Related: []string{"~/.cursor/mcp.json"},
				WinningScope: "project", ProjectOverUser: true,
				Launches: []string{"sl1:CCCCCCCCCCCC", "sl1:AAAAAAAAAAAA"},
			}},
		},
		{
			name: "different names",
			defs: []def{user, {"claude-code", model.ScopeProject, ".mcp.json", "gitlab", launchB, 4}},
		},
		{
			name: "single definition",
			defs: []def{project},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", tc.defs...))
			if d := cmp.Diff(tc.want, summarise(t, out)); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// TestMCPShadowingEvidence pins the evidence of the hit of acceptance
// criterion 2: client, name, winning scope and each definition with its
// scope, file, short launch_id and launcher.
func TestMCPShadowingEvidence(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all",
		def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 3},
		def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4},
	))
	if len(out.Hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(out.Hits))
	}
	h := out.Hits[0]
	got, err := json.Marshal(h.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"client":"claude-code","definitions":[` +
		`{"command_or_host":"npx","config_path":".mcp.json","launch_id":"sl1:CCCCCCCCCCCC","scope":"project"},` +
		`{"command_or_host":"npx","config_path":"~/.claude.json","launch_id":"sl1:AAAAAAAAAAAA","scope":"user"}],` +
		`"name":"github","project_over_user":true,"winning_scope":"project"}`
	if d := cmp.Diff(want, string(got)); d != "" {
		t.Errorf("evidence (-want +got):\n%s", d)
	}
	wantLoc := rules.Location{Path: ".mcp.json", Line: 4, Pointer: "/mcpServers/github"}
	if d := cmp.Diff(wantLoc, h.Location); d != "" {
		t.Errorf("location (-want +got):\n%s", d)
	}
	wantRel := []rules.Location{{Path: "~/.claude.json", Line: 3, Pointer: "/mcpServers/github"}}
	if d := cmp.Diff(wantRel, h.Related); d != "" {
		t.Errorf("related (-want +got):\n%s", d)
	}
}

// TestMCPShadowingFailClosed: an unknown launch_id in a group with more than
// one definition is not "no finding" but an unassessed record; a scan that
// did not read both scopes records scope_not_scanned for the missing side.
func TestMCPShadowingFailClosed(t *testing.T) {
	t.Parallel()
	user := def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 3}
	unknownProject := def{"claude-code", model.ScopeProject, ".mcp.json", "github", "", 4}
	tests := []struct {
		name  string
		scope string
		defs  []def
		want  []rules.Unassessed
	}{
		{
			name: "unknown launch_id", scope: "all", defs: []def{user, unknownProject},
			want: []rules.Unassessed{{Path: ".mcp.json", Reason: "input_unparsed", Detail: "launch_id unknown"}},
		},
		{
			name: "unknown launch_id alone", scope: "all", defs: []def{unknownProject},
			want: []rules.Unassessed{{Path: ".mcp.json", Reason: "input_unparsed", Detail: "launch_id unknown"}},
		},
		{
			name: "scope repo", scope: "repo", defs: []def{unknownProject},
			want: []rules.Unassessed{{Path: "", Reason: "scope_not_scanned", Detail: "user"}},
		},
		{
			name: "scope user", scope: "user", defs: []def{user},
		},
		{
			name: "scope unknown", scope: "", defs: []def{user},
			want: []rules.Unassessed{{Path: "", Reason: "scope_not_scanned", Detail: "scope unknown"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.MCPShadowing{}, shadowInput(tc.scope, tc.defs...))
			if len(out.Hits) != 0 {
				t.Errorf("hits = %+v, want none", out.Hits)
			}
			if d := cmp.Diff(tc.want, out.Unassessed); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestMCPShadowingDeterminism runs the detector through the determinism
// harness (twice and shuffled) over many groups of several clients.
func TestMCPShadowingDeterminism(t *testing.T) {
	t.Parallel()
	scopes := []model.Scope{model.ScopeUser, model.ScopeProject, model.ScopeLocal}
	launches := []string{launchA, launchB, launchC, ""}
	var defs []def
	for i := range 60 {
		client := []string{"claude-code", "cursor", "codex"}[i%3]
		scope := scopes[(i/3)%3]
		defs = append(defs, def{
			client: client, scope: scope, file: fmt.Sprintf("%s-%s.json", client, scope),
			name: fmt.Sprintf("srv%d", i%7), launch: launches[i%4], line: i + 1,
		})
	}
	in := shadowInput("all", defs...)
	out := dettest.Run(t, rules.MCPShadowing{}, in)
	if len(out.Hits) == 0 || len(out.Unassessed) == 0 {
		t.Errorf("fixture too weak: %d hits, %d unassessed", len(out.Hits), len(out.Unassessed))
	}
	for _, h := range out.Hits {
		if len(h.Related) > 10 {
			t.Errorf("hit at %s has %d related locations, want at most 10", h.Location.Path, len(h.Related))
		}
	}
}

// TestMCPShadowingContract: name, kinds, and params (none are accepted).
func TestMCPShadowingContract(t *testing.T) {
	t.Parallel()
	d := rules.MCPShadowing{}
	if d.Name() != "mcp_shadowing" || d.Version() < 1 || strings.Join(d.Kinds(), ",") != "mcp_server" {
		t.Errorf("contract = %q %d %v", d.Name(), d.Version(), d.Kinds())
	}
	if err := d.CheckParams(map[string]any{}, rules.DataLists{}); err != nil {
		t.Errorf("CheckParams(empty) = %v", err)
	}
	if err := d.CheckParams(map[string]any{"precedence": "x"}, rules.DataLists{}); err == nil {
		t.Error("CheckParams(unknown key) = nil, want an error")
	}
}

// TestMCPShadowingUserIndex covers the nil marker and cross-unit ownership.
func TestMCPShadowingUserIndex(t *testing.T) {
	user := def{"codex", model.ScopeUser, "~/.codex/config.toml", "github", launchA, 1}.node()
	project := def{"codex", model.ScopeProject, ".codex/config.toml", "github", launchB, 2}.node()
	user.Unit = "user"
	in := shadowInput("all")
	in.Nodes = model.NewIndex(project)
	in.UserNodes = model.NewIndex(user)
	out := dettest.Run(t, rules.MCPShadowing{}, in)
	if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
		t.Fatalf("cross-unit result = %+v", out)
	}
	if got := summarise(t, out)[0]; got.WinningScope != "project" || !got.ProjectOverUser || len(got.Related) != 1 {
		t.Errorf("cross-unit hit = %+v", got)
	}
	in.UserNodes = nil
	out = dettest.Run(t, rules.MCPShadowing{}, in)
	if len(out.Unassessed) != 1 || out.Unassessed[0].Reason != "scope_not_scanned" {
		t.Errorf("missing user index = %+v", out)
	}
}

func TestMCPShadowingMalformed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scope  model.Scope
		launch string
	}{
		{"unknown scope", "", launchA},
		{"invalid launch alphabet", model.ScopeProject, "sl1:" + strings.Repeat("!", 26)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", def{"claude-code", tc.scope, ".mcp.json", "github", tc.launch, 1}))
			if len(out.Hits) != 0 || len(out.Unassessed) != 1 || out.Unassessed[0].Reason != "input_unparsed" {
				t.Fatalf("malformed input: %+v", out)
			}
		})
	}
}

func localShadowNode(project, launch string, line int) model.Node {
	n := def{"claude-code", model.ScopeLocal, "~/.claude.json", "github", launch, line}.node()
	n.Unit, n.PrivacyRestricted = "user", true
	for i := range n.Fields {
		if n.Fields[i].Key == "key" {
			key := "/projects/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(project) + "/mcpServers/github"
			n.Fields[i].Value = model.NewString(key, "", model.Loc{})
		}
	}
	return n
}

func TestMCPShadowingUserLocalScopes(t *testing.T) {
	for _, run := range []struct{ scope, unit string }{{"user", "user"}, {"all", "user"}, {"user", "user:laptop"}, {"all", "user:laptop"}} {
		scope := run.scope
		for _, tc := range []struct {
			name, launch  string
			hits, unknown int
		}{
			{"different", launchB, 1, 0},
			{"identical", launchA, 0, 0},
			{"unknown", "", 0, 1},
		} {
			t.Run(scope+"/"+run.unit+"/"+tc.name, func(t *testing.T) {
				user := def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 3}.node()
				user.Unit = "user"
				in := shadowInput(scope)
				in.Unit, in.UserNodes = run.unit, nil
				// A second project is identical to user and must not be compared
				// against the first project's local definition.
				in.Nodes = model.NewIndex(user, localShadowNode("/work/acme", tc.launch, 12), localShadowNode("/work/example", launchA, 20))
				out := dettest.Run(t, rules.MCPShadowing{}, in)
				if len(out.Hits) != tc.hits || len(out.Unassessed) != tc.unknown {
					t.Fatalf("hits=%d, unassessed=%v; want %d, %d", len(out.Hits), out.Unassessed, tc.hits, tc.unknown)
				}
				if tc.hits > 0 {
					got := summarise(t, out)[0]
					if got.WinningScope != "local" || got.Line != 12 || got.ProjectOverUser || len(got.Related) != 1 {
						t.Errorf("user/local hit = %+v", got)
					}
				}
				if tc.unknown > 0 && out.Unassessed[0].Reason != "input_unparsed" {
					t.Errorf("unknown result = %+v", out.Unassessed)
				}
				if scope == "all" {
					in.Unit, in.Workspace = "u1", "/work/acme"
					in.UserNodes, in.Nodes = in.Nodes, model.NewIndex()
					if repo := dettest.Run(t, rules.MCPShadowing{}, in); len(repo.Hits) != 0 {
						t.Error("repository without a definition duplicated the user/local finding")
					}
				}
			})
		}
	}
}

func TestMCPShadowingPrivateLocations(t *testing.T) {
	in := shadowInput("all", def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchA, 3})
	in.Workspace = "/work/acme"
	// Two local definitions exercise primary and related location pointers.
	in.UserNodes = model.NewIndex(localShadowNode(in.Workspace, launchB, 12), localShadowNode(in.Workspace, launchC, 20))
	out := dettest.Run(t, rules.MCPShadowing{}, in)
	if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
		t.Fatalf("private locations result = %+v", out)
	}
	h := out.Hits[0]
	// The winner first, then the related locations in source order (§4.8).
	want := []rules.Location{
		{Path: "~/.claude.json", Line: 12},
		{Path: ".mcp.json", Line: 3, Pointer: "/mcpServers/github"},
		{Path: "~/.claude.json", Line: 20},
	}
	if diff := cmp.Diff(want, append([]rules.Location{h.Location}, h.Related...)); diff != "" {
		t.Errorf("locations (-want +got):\n%s", diff)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "acme") || strings.Contains(string(encoded), "/projects/") {
		t.Error("output contains a private project path")
	}
}

// TestMCPShadowingWorkspaceMatch: a local entry of ~/.claude.json joins the
// repository's comparison when its project key names the workspace after
// cleaning (trailing slash, dot segments). A key that may name the workspace
// under another spelling (case, symlinked parent, no workspace known) is not
// dropped silently: the group is not judged and records scope_not_scanned.
// A key of an unrelated project is ignored.
func TestMCPShadowingWorkspaceMatch(t *testing.T) {
	unmatched := []rules.Unassessed{{Path: "~/.claude.json", Reason: "scope_not_scanned", Detail: "local project unmatched"}}
	for _, tc := range []struct {
		name, workspace, project string
		hits                     int
		want                     []rules.Unassessed
	}{
		{"exact", "/work/acme", "/work/acme", 1, nil},
		{"trailing slash", "/work/acme", "/work/acme/", 1, nil},
		{"dot segment", "/work/acme/", "/work/./acme", 1, nil},
		{"backslashes", `C:\work\acme`, "C:/work/acme", 1, nil},
		{"case differs", "/work/acme", "/Work/Acme", 0, unmatched},
		{"symlinked parent", "/private/var/work/acme", "/var/work/acme", 0, unmatched},
		{"no workspace", "", "/work/acme", 0, unmatched},
		{"unrelated project", "/work/acme", "/work/example", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Project and user are identical, so only the local entry can
			// make a hit.
			in := shadowInput("all", def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchA, 3})
			user := def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 2}.node()
			user.Unit = "user"
			in.Workspace = tc.workspace
			in.UserNodes = model.NewIndex(user, localShadowNode(tc.project, launchB, 12))
			out := dettest.Run(t, rules.MCPShadowing{}, in)
			if len(out.Hits) != tc.hits {
				t.Errorf("hits = %d, want %d", len(out.Hits), tc.hits)
			}
			if d := cmp.Diff(tc.want, out.Unassessed); d != "" {
				t.Errorf("unassessed (-want +got):\n%s", d)
			}
		})
	}
}

// TestMCPShadowingRelatedCap: a group with more than eleven definitions keeps
// at most ten related locations and as many definitions in the evidence
// (winner plus related), prefers definitions that differ from the winner when
// it must cut, and lists the related locations in source order (§4.8).
func TestMCPShadowingRelatedCap(t *testing.T) {
	defs := []def{{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4}}
	for i := range 12 {
		launch := launchB
		if i == 11 {
			launch = launchA
		}
		defs = append(defs, def{"claude-code", model.ScopeUser, fmt.Sprintf("u%02d.json", i), "github", launch, 1})
	}
	out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", defs...))
	if len(out.Hits) != 1 {
		t.Fatalf("hits = %d, want 1", len(out.Hits))
	}
	h := out.Hits[0]
	var related []string
	for _, r := range h.Related {
		related = append(related, r.Path)
	}
	want := []string{"u00.json", "u01.json", "u02.json", "u03.json", "u04.json", "u05.json", "u06.json", "u07.json", "u08.json", "u11.json"}
	if d := cmp.Diff(want, related); d != "" {
		t.Errorf("related (-want +got):\n%s", d)
	}
	var paths []string
	for _, d := range h.Evidence["definitions"].Items() {
		p, _ := d.Get("config_path")
		s, _ := p.Str()
		paths = append(paths, s)
	}
	if d := cmp.Diff(append([]string{".mcp.json"}, want...), paths); d != "" {
		t.Errorf("evidence definitions (-want +got):\n%s", d)
	}
}

// TestMCPShadowingCapKeepsOverriddenUser: when more than ten project
// definitions that all differ from the winner precede the user definition in
// source order, the cut keeps the user definition and the severity evidence.
func TestMCPShadowingCapKeepsOverriddenUser(t *testing.T) {
	t.Parallel()
	defs := []def{{"codex", model.ScopeUser, "~/.codex/config.toml", "github", launchA, 1}}
	for i := range 13 {
		launch := launchC
		if i == 0 {
			launch = launchB
		}
		defs = append(defs, def{"codex", model.ScopeProject, fmt.Sprintf("p%02d/.codex/config.toml", i), "github", launch, 1})
	}
	got := summarise(t, dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", defs...)))
	if len(got) != 1 {
		t.Fatalf("hits = %d, want 1", len(got))
	}
	if !got[0].ProjectOverUser {
		t.Error("project_over_user = false although the project definition overrides the user definition")
	}
	if n := len(got[0].Related); n != 10 || got[0].Related[n-1] != "~/.codex/config.toml" {
		t.Errorf("related = %v, want ten with the user definition last", got[0].Related)
	}
}

// TestMCPShadowingSameScopeDuplicates: definitions of one scope do not shadow
// each other, and each of them is listed when another scope differs.
func TestMCPShadowingSameScopeDuplicates(t *testing.T) {
	t.Parallel()
	first := def{"codex", model.ScopeProject, ".codex/config.toml", "github", launchB, 1}
	second := def{"codex", model.ScopeProject, "sub/.codex/config.toml", "github", launchC, 1}
	user := def{"codex", model.ScopeUser, "~/.codex/config.toml", "github", launchA, 1}
	for _, tc := range []struct {
		name string
		defs []def
		want []shadowHit
	}{
		{"one scope only", []def{first, second}, nil},
		{"with a user definition", []def{user, second, first}, []shadowHit{{
			Subject: 2, Path: ".codex/config.toml", Line: 1, Related: []string{"sub/.codex/config.toml", "~/.codex/config.toml"},
			WinningScope: "project", ProjectOverUser: true,
			Launches: []string{"sl1:CCCCCCCCCCCC", "sl1:EEEEEEEEEEEE", "sl1:AAAAAAAAAAAA"},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", tc.defs...))
			if d := cmp.Diff(tc.want, summarise(t, out)); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// TestMCPShadowingManagedExcluded: managed definitions take no part in the
// comparison: they neither win, nor are overridden, nor are listed.
func TestMCPShadowingManagedExcluded(t *testing.T) {
	t.Parallel()
	managed := def{"claude-code", model.ScopeManaged, "/etc/claude-code/managed-mcp.json", "github", launchC, 1}
	project := def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4}
	user := def{"claude-code", model.ScopeUser, "~/.claude.json", "github", launchA, 3}
	for _, tc := range []struct {
		name string
		defs []def
		want []shadowHit
	}{
		{"managed and project", []def{managed, project}, nil},
		{"managed and user", []def{managed, user}, nil},
		{"all three", []def{managed, project, user}, []shadowHit{{
			Subject: 1, Path: ".mcp.json", Line: 4, Related: []string{"~/.claude.json"},
			WinningScope: "project", ProjectOverUser: true, Launches: []string{"sl1:CCCCCCCCCCCC", "sl1:AAAAAAAAAAAA"},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.MCPShadowing{}, shadowInput("all", tc.defs...))
			if d := cmp.Diff(tc.want, summarise(t, out)); d != "" {
				t.Errorf("hits (-want +got):\n%s", d)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unassessed = %+v, want none", out.Unassessed)
			}
		})
	}
}

// remoteShadowNode is the node of d as a remote server: it has the host of
// its URL and no launcher.
func remoteShadowNode(d def, unit, host string, private bool) model.Node {
	n := d.node()
	n.Unit, n.PrivacyRestricted = unit, private
	for i := range n.Fields {
		switch n.Fields[i].Key {
		case "command_base":
			n.Fields[i].Value = model.NewNull(model.Loc{})
		case "url_host":
			n.Fields[i].Value = model.NewString(host, "url", model.Loc{})
		}
	}
	return n
}

// TestMCPShadowingRemoteHost: the evidence of a remote server names the host
// of its URL, except for ~/.claude.json and files marked private.
func TestMCPShadowingRemoteHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, userFile string
		private        bool
		want           string // command_or_host of the user definition
	}{
		{"user file", "~/.example/mcp.json", false, "user.example.com"},
		{"claude user file", "~/.claude.json", false, ""},
		{"private file", "$CLAUDE_CONFIG_DIR/.claude.json", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4}
			user := def{"claude-code", model.ScopeUser, tc.userFile, "github", launchA, 3}
			in := shadowInput("all")
			in.Nodes = model.NewIndex(remoteShadowNode(project, "u1", "project.example.com", false))
			in.UserNodes = model.NewIndex(remoteShadowNode(user, "user", "user.example.com", tc.private))
			out := dettest.Run(t, rules.MCPShadowing{}, in)
			if len(out.Hits) != 1 {
				t.Fatalf("hits = %d, want 1", len(out.Hits))
			}
			var got []string
			for _, d := range out.Hits[0].Evidence["definitions"].Items() {
				v, _ := d.Get("command_or_host")
				s, _ := v.Str()
				got = append(got, s)
			}
			if d := cmp.Diff([]string{"project.example.com", tc.want}, got); d != "" {
				t.Errorf("command_or_host (-want +got):\n%s", d)
			}
		})
	}
}

// TestMCPShadowingCancelled: a cancelled run is an error, not an empty result.
func TestMCPShadowingCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	in := shadowInput("all", def{"claude-code", model.ScopeProject, ".mcp.json", "github", launchB, 4})
	if _, err := (rules.MCPShadowing{}).Detect(ctx, in); !errors.Is(err, context.Canceled) {
		t.Errorf("Detect after cancel = %v, want context.Canceled", err)
	}
}

func TestMCPShadowingRuleFixtures(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range set {
		if rule.ID != "SCN-507" {
			continue
		}
		if len(rule.Tests) < 6 {
			t.Fatal("SCN-507 requires at least six fixture cases")
		}
		for _, tc := range rule.Tests {
			t.Run(tc.Case, func(t *testing.T) {
				c := ruletest.NewCase("../../../rules", rule, tc)
				if _, err := ruletest.Verify(t.Context(), set, c, t.TempDir()); err != nil {
					t.Fatal(err)
				}
			})
		}
		return
	}
	t.Fatal("SCN-507 missing from catalogue")
}
