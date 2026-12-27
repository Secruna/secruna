// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

func TestBuildScanEvidence(t *testing.T) {
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	for _, tc := range []struct {
		name, pointer string
		scan          model.Value
		want          any
		bad           bool
	}{
		{name: "environment", pointer: "/environment", scan: model.NewMap([]model.Member{{Key: "environment", Value: str("container")}}, model.Loc{}), want: "container"},
		{name: "absent", pointer: "/environment", scan: model.NewMap(nil, model.Loc{})},
		{name: "unknown", pointer: "/environment"},
		{name: "redacted", pointer: "/environment", scan: model.NewMap([]model.Member{{Key: "environment", Value: str(token(0))}}, model.Loc{}), want: "<secret:github_token>"},
		{name: "wildcard", pointer: "/*", scan: model.NewList([]model.Value{str("container"), str("workstation")}, model.Loc{}), want: []any{"container", "workstation"}},
		{name: "partial unknown", pointer: "/*", scan: model.NewList([]model.Value{str("container"), {}}, model.Loc{})},
		{name: "redacted keys", pointer: "", scan: model.NewMap([]model.Member{{Key: token(0), Value: str("container")}}, model.Loc{}), want: map[string]any{"[REDACTED:github_token ghp_… len=32 sha256:0994df64]": "container"}},
		{name: "invalid pointer", pointer: "environment", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scn501Rule(t)
			r.Report.Evidence = map[string]rules.Evidence{"environment": {From: "scan:" + tc.pointer}}
			r.Report.Message = "Environment {{environment}}"
			raws := mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(1)), "", "\n"))
			if len(raws) != 1 {
				t.Fatalf("hits=%d", len(raws))
			}
			// Pass the scan facts through the same entry point used by the CLI.
			fs, na, err := runRule(t.Context(), r, acme, rules.Unit{Nodes: []model.Node{raws[0].Hit.Node}, Scan: tc.scan})
			if err != nil {
				t.Fatal(err)
			}
			if tc.bad {
				if len(fs) != 0 || len(na) != 1 || na[0].Detail != detailBuild {
					t.Fatalf("findings=%d not assessed=%v", len(fs), na)
				}
				return
			}
			if len(fs) != 1 || len(na) != 0 {
				t.Fatalf("findings=%d not assessed=%v", len(fs), na)
			}
			var got map[string]any
			if err := json.Unmarshal(fs[0].Evidence, &got); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got["environment"]); diff != "" {
				t.Errorf("environment (-want +got): %s", diff)
			}
			plan := &rules.Plan{Rule: r}
			groups := plan.Aggregate([]rules.PlanHit{{Hit: raws[0].Hit}}, rules.Env{Scan: tc.scan})
			if diff := cmp.Diff(plan.Fields(groups[0], nil)["environment"], got["environment"]); diff != "" {
				t.Errorf("Plan.Fields parity (-want +got): %s", diff)
			}
		})
	}
}

func TestScanContextFromUnit(t *testing.T) {
	rs, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	var selected []*rules.Rule
	for _, r := range rs {
		if r.ID == "SCN-401" {
			selected = append(selected, r)
		}
	}
	if len(selected) != 1 {
		t.Fatal("missing SCN-401")
	}
	for _, env := range []string{"container", "workstation"} {
		t.Run(env, func(t *testing.T) {
			p := newPool()
			defer p.close()
			ui := parse.UnitInput{ID: acme, Kind: "repository", OS: "linux", Mode: "local", Environment: env}
			files := []walked{{File: discover.File{Path: ".vscode/settings.json", Content: []byte(`{"chat.tools.global.autoApprove":true}`), Pattern: discover.Pattern{Client: "vscode", Scope: "project", Format: "jsonc"}}, row: discover.Row{Nodes: []string{parse.KindSettings}}}}
			res := Result{}
			ru, err := modelUnit(t.Context(), ui, files, mcpid.Context{}, parse.TrustEnv{}, nil, &res, p)
			if err != nil {
				t.Fatal(err)
			}
			if err := runRules(t.Context(), selected, ru, "repo", &res, map[string]bool{}, p); err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 1 || len(res.NotAssessed) != 0 {
				t.Fatalf("findings=%d not assessed=%v", len(res.Findings), res.NotAssessed)
			}
			want := "medium"
			if env == "container" {
				want = "low"
			}
			if diff := cmp.Diff(want, res.Findings[0].Severity); diff != "" {
				t.Errorf("severity (-want +got): %s", diff)
			}
			var evidence map[string]any
			if err := json.Unmarshal(res.Findings[0].Evidence, &evidence); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(env, evidence["environment"]); diff != "" {
				t.Errorf("environment (-want +got): %s", diff)
			}
		})
	}
}

// TestSettingsLocationKey: location.key of a settings or auto-approval hit is
// the key in the file, not the pointer in the model, and carries no entry
// text; the fingerprint anchor of a settings hit keeps the model pointer, so
// that existing baselines hold.
func TestSettingsLocationKey(t *testing.T) {
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	settings := model.Node{Kind: parse.KindSettings, Fields: []model.Member{{Key: "doc", Value: model.NewMap([]model.Member{{Key: "a.b", Value: str("x")}, {Key: "doc", Value: str("y")}}, model.Loc{})}}}
	entry := model.Node{Kind: parse.KindPermissionRule, Fields: []model.Member{{Key: "list", Value: str("auto_approve")}, {Key: "raw", Value: str("bash")}}}
	allow := model.Node{Kind: parse.KindPermissionRule, Fields: []model.Member{{Key: "list", Value: str("allow")}, {Key: "raw", Value: str("Bash")}}}
	server := model.Node{Kind: "mcp_server", Fields: []model.Member{{Key: "doc", Value: str("x")}}}
	for _, tc := range []struct {
		name, pointer, key, anchor string
		node                       model.Node
	}{
		{"setting", "/doc/a.b", "/a.b", "key:/doc/a.b", settings},
		{"setting named doc", "/doc/doc", "/doc", "key:/doc/doc", settings},
		{"whole document", "/doc", "", "key:/doc", settings},
		{"auto-approval entry", "/raw", "/chat.tools.terminal.autoApprove", "key:/chat.tools.terminal.autoApprove", entry},
		{"permission rule", "/raw", "/raw", "key:/raw", allow},
		{"other node", "/doc", "/doc", "key:/doc", server},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.node.File = "settings.json"
			loc, anchor, err := locate("value", Raw{Hit: rules.Hit{Node: tc.node, Pointer: tc.pointer}})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]string{tc.key, tc.anchor}, []string{loc.Key, anchor}); diff != "" {
				t.Errorf("key and anchor (-want +got): %s", diff)
			}
		})
	}
}
