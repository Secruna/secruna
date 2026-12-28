// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestReadonlyCaseConfig(t *testing.T) {
	for _, tc := range []struct {
		src, want string
		bad       bool
	}{
		{"readonly_servers: [docs]\n", `["docs"]`, false},
		{"", `[]`, false},
		{"readonly_server: [docs]\n", "", true},
		{"scan_yaml: {}\n", `[]`, false},
		{"flags: [fail_on]\n", "", true},
	} {
		dir := t.TempDir()
		if err := writeFile(filepath.Join(dir, "case.yaml"), []byte(tc.src)); err != nil {
			t.Fatal(err)
		}
		cfg, err := readCaseConfig(dir)
		if (err != nil) != tc.bad {
			t.Fatalf("readCaseConfig error=%v, want error=%v", err, tc.bad)
		}
		if tc.bad {
			continue
		}
		v, _ := scanConfig(cfg).Get("readonly_servers")
		if diff := cmp.Diff(tc.want, v.String()); diff != "" {
			t.Errorf("readonly_servers (-want +got): %s", diff)
		}
	}
}

func TestMCPHarnessPermissions(t *testing.T) {
	for _, tc := range []struct{ client, path, raw string }{
		{"claude-code", ".claude/settings.json", "mcp__docs__*"},
		{"cursor", ".cursor/cli.json", "Mcp(docs:*)"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			var row discover.Row
			for _, r := range discover.Table() {
				if r.Client == tc.client && r.Path.Linux == tc.path {
					row = r
					break
				}
			}
			patterns := discover.RepoPatterns([]discover.Row{row})
			if len(patterns) != 1 {
				t.Fatalf("discovery patterns: %v", patterns)
			}
			for _, valid := range []bool{true, false} {
				data := []byte(`{"permissions":{"allow":["` + tc.raw + `"]}}`)
				if !valid {
					data = []byte(`{"permissions":`)
				}
				u := modelUnit(t.Context(), parse.UnitInput{ID: "u", Kind: "repository"}, []candidate{{File: discover.File{Pattern: patterns[0], Content: data}, path: tc.path, row: row}}, "", parse.TrustEnv{})
				var got []string
				for _, n := range u.Nodes {
					if n.Kind == parse.KindPermissionRule {
						v, _ := n.Root().Get("server")
						s, _ := v.Str()
						got = append(got, s)
					}
				}
				if valid {
					if diff := cmp.Diff([]string{"docs"}, got); diff != "" {
						t.Errorf("servers (-want +got): %s", diff)
					}
				} else {
					if len(got) != 0 || !slices.ContainsFunc(u.Unparsed, func(up rules.UnparsedFile) bool { return slices.Contains(up.Kinds, parse.KindPermissionRule) }) {
						t.Error("invalid permissions were not marked Unparsed")
					}
				}
			}
		})
	}
}

func TestMCPRuleUnknown(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, kind string
		fields   []model.Member
	}{
		{"SCN-505", "mcp_server", []model.Member{{Key: "transport", Value: model.NewString("stdio", "", model.Loc{})}, {Key: "command_line", Value: model.NewUnknown("input_unparsed", model.Loc{})}}},
		{"SCN-506", "permission_rule", []model.Member{{Key: "list", Value: model.NewString("allow", "", model.Loc{})}, {Key: "tool", Value: model.NewUnknown("input_unparsed", model.Loc{})}}},
	} {
		i := slices.IndexFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == tc.id })
		if i < 0 {
			t.Errorf("missing %s", tc.id)
			continue
		}
		n := model.Node{Kind: tc.kind, Client: "claude-code", Scope: model.ScopeProject, Fields: tc.fields}
		result := plans[i].Evaluate(rules.Unit{Nodes: rules.NewPatterns().Annotate([]model.Node{n})}, rules.Env{Config: scanConfig(caseConfig{})})
		if len(result.Hits) != 0 || len(result.NotAssessed) == 0 {
			t.Errorf("%s unknown: hits=%d, not_assessed=%d", tc.id, len(result.Hits), len(result.NotAssessed))
		}
	}
}

// TestMCPHarnessServerGroups checks the existing combined-severity golden,
// including its unrelated servers. Breaking the shared identity must remove
// both the severity raises and the reciprocal links.
func TestMCPHarnessServerGroups(t *testing.T) {
	t.Parallel()
	plans := sourcePlans(t, "SCN-506", "SCN-509")
	set := []*rules.Rule{plans[0].Rule, plans[1].Rule}
	c := NewCase("../../../../rules", plans[1].Rule, rules.Test{Case: "tp-4-auto-approved", Kind: KindTruePositive})
	work := t.TempDir()
	if _, err := Verify(t.Context(), set, c, work); err != nil {
		t.Fatal(err)
	}
	// Negative control: these approvals no longer name the write-capable
	// server, although they still trigger the same number of findings.
	if err := writeFile(filepath.Join(work, unitDir, ".claude/settings.json"), []byte(`{"permissions":{"allow":["mcp__acme__*","mcp__docs__*"]}}`)); err != nil {
		t.Fatal(err)
	}
	finals, _, err := ScanMaterialised(t.Context(), c, work)
	if err != nil {
		t.Fatal(err)
	}
	if len(finals) != 4 {
		t.Fatalf("findings = %d, want four findings with unrelated server identities", len(finals))
	}
	for _, f := range finals {
		if f.Severity != "medium" || len(f.Related) != 0 {
			t.Errorf("unrelated server was raised or linked: %s %s", f.RuleID, f.Severity)
		}
	}
}
