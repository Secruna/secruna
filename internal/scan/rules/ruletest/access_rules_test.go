// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestAccessRules requires both new rules and verifies their fixture suites,
// including reciprocal fingerprint links for each SCN-601 combination.
func TestAccessRules(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "..", "rules")
	for _, id := range []string{"SCN-603", "SCN-605"} {
		t.Run(id, func(t *testing.T) {
			i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
			if i < 0 {
				t.Fatalf("required rule %s is missing", id)
			}
			r := set[i]
			if err := CheckSuite(os.DirFS(root), r); err != nil {
				t.Fatal(err)
			}
			for _, tc := range r.Tests {
				t.Run(tc.Case, func(t *testing.T) {
					c, work := NewCase(root, r, tc), t.TempDir()
					if _, err := Verify(t.Context(), set, c, work); err != nil {
						t.Fatal(err)
					}
					if tc.Case != "tp-1-combination" {
						return
					}
					cfg, err := readCaseConfig(c.Dir)
					if err != nil {
						t.Fatal(err)
					}
					units, err := scanUnits(t.Context(), work, cfg)
					if err != nil {
						t.Fatal(err)
					}
					plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
					if err != nil {
						t.Fatal(err)
					}
					plans = slices.DeleteFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID != id && p.Rule.ID != "SCN-601" })
					fs, na, err := evaluate(t.Context(), plans, units)
					if err != nil || len(na) != 0 || len(fs) != 2 {
						t.Fatalf("findings=%d not assessed=%v err=%v", len(fs), na, err)
					}
					for i, f := range fs {
						other := fs[1-i]
						want := []engine.Related{{RuleID: other.RuleID, Fingerprint: other.Fingerprint, Relation: "combined_with"}}
						if d := cmp.Diff(want, f.Related); d != "" {
							t.Errorf("links (-want +got):\n%s", d)
						}
					}
				})
			}
		})
	}
}

func TestAccessHarnessMissingGroup(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	plans = slices.DeleteFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID != "SCN-601" && p.Rule.ID != "SCN-605" })
	for _, key := range []string{"workflow", "job"} {
		for _, missing := range []bool{false, true} {
			t.Run(key+"/missing="+strconv.FormatBool(missing), func(t *testing.T) {
				p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "local/acme"}, parse.FileInput{
					Path: ".github/workflows/audit.yml", Scope: model.ScopeProject,
					Data: []byte("on: issue_comment\npermissions: {contents: write}\njobs:\n  audit:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with: {claude_args: --dangerously-skip-permissions}\n"),
				}, parse.StepInput{})
				for i := range p.Nodes {
					if p.Nodes[i].Kind != parse.KindStep {
						continue
					}
					if missing {
						p.Nodes[i].Fields = slices.DeleteFunc(p.Nodes[i].Fields, func(m model.Member) bool { return m.Key == key })
					} else {
						for j := range p.Nodes[i].Fields {
							if p.Nodes[i].Fields[j].Key == key {
								p.Nodes[i].Fields[j].Value = model.NewUnknown("input_unparsed", model.Loc{})
							}
						}
					}
				}
				fs, na, err := evaluate(t.Context(), plans, []caseUnit{{unit: rules.Unit{ID: "local/acme", Nodes: p.Nodes}}})
				if err != nil || len(na) == 0 {
					t.Fatalf("missing metadata must be not assessed: %v, %v", na, err)
				}
				for _, f := range fs {
					if f.Severity != "high" || len(f.Related) > 0 {
						t.Error("missing group escalated or linked findings")
					}
				}
			})
		}
	}
}

func TestAccessHarnessGroups(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	plans = slices.DeleteFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID != "SCN-601" && p.Rule.ID != "SCN-605" })
	job := func(name, permission, step string) string {
		return "  " + name + ":\n    permissions: {contents: " + permission + "}\n    steps:\n      - " + step + "\n"
	}
	exposed := job("audit", "write", "uses: anthropics/claude-code-action@v1")
	bypass := func(name string) string { return job(name, "read", "run: codex exec --yolo") }
	type source struct{ unit, file, data string }
	for _, tc := range []struct {
		name    string
		sources []source
		want    []string
	}{
		{"jobs", []source{{"local/acme", "audit.yml", exposed + bypass("separate")}}, []string{"SCN-601:high", "SCN-605:high"}},
		{"workflows", []source{{"local/acme", "audit.yml", exposed}, {"local/acme", "other.yml", bypass("audit")}}, []string{"SCN-601:high", "SCN-605:high"}},
		{"units", []source{{"local/acme-a", "audit.yml", exposed}, {"local/acme-b", "audit.yml", bypass("audit")}}, []string{"SCN-601:high", "SCN-605:high"}},
		{"same job", []source{{"local/acme", "audit.yml", job("audit", "write", "uses: anthropics/claude-code-action@v1\n        with: {claude_args: --dangerously-skip-permissions}")}}, []string{"SCN-601:critical", "SCN-605:critical"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var units []caseUnit
			for _, src := range tc.sources {
				f := parse.FileInput{Path: ".github/workflows/" + src.file, Client: "github-actions", Scope: model.ScopeProject, Data: []byte("on: issue_comment\njobs:\n" + src.data)}
				u := parse.UnitInput{ID: src.unit, Files: []parse.FileInput{f}}
				p := parse.ModelWorkflowSteps(t.Context(), u, f, parse.StepInput{})
				cmds := parse.ModelCommands(t.Context(), u, parse.CommandInput{Nodes: p.Nodes})
				nodes := append(p.Nodes, rules.NewPatterns().Annotate(cmds.Nodes)...)
				i := slices.IndexFunc(units, func(c caseUnit) bool { return c.unit.ID == src.unit })
				if i < 0 {
					units = append(units, caseUnit{unit: rules.Unit{ID: src.unit}})
					i = len(units) - 1
				}
				units[i].unit.Nodes = append(units[i].unit.Nodes, nodes...)
			}
			fs, na, err := evaluate(t.Context(), plans, units)
			if err != nil || len(na) != 0 {
				t.Fatalf("evaluate: %v, %v", na, err)
			}
			var got []string
			for _, f := range fs {
				got = append(got, f.RuleID+":"+f.Severity)
				if tc.name != "same job" && len(f.Related) > 0 {
					t.Error("cross-group links")
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("findings (-want +got): %s", diff)
			}
			reversed := slices.Clone(plans)
			slices.Reverse(reversed)
			again, na, err := evaluate(t.Context(), reversed, units)
			if err != nil || len(na) != 0 {
				t.Fatalf("reversed evaluate: %v, %v", na, err)
			}
			order := func(a, b engine.Final) int { return strings.Compare(a.Fingerprint, b.Fingerprint) }
			slices.SortFunc(fs, order)
			slices.SortFunc(again, order)
			if diff := cmp.Diff(fs, again, cmp.Exporter(func(reflect.Type) bool { return true })); diff != "" {
				t.Errorf("order changed severities/links (-first +reversed): %s", diff)
			}
		})
	}
}
