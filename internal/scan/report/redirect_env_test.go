// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// redirectValueMarker is in every value that a true-positive case of SCN-711
// sets for a matched variable (rules/SCN-711.tests/tp-*).
const redirectValueMarker = "acme-prepared-711"

// TestRedirectEnvValueNeverRendered is the redaction case of SCN-711
// (SEC-21): every true-positive case is scanned with the real
// producers and rules, assembled as the scan command does and rendered in
// every output format. Each output names every matched variable, and none
// holds any part of the value the settings file sets for it.
func TestRedirectEnvValueNeverRendered(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All() // SCN-711 ships with Guard v0.1; its file is tested in every build
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-711" })
	if i < 0 {
		t.Fatal("SCN-711 is not a built-in rule file")
	}
	r := set[i]
	infos := make([]report.RuleInfo, 0, len(set))
	for _, x := range set {
		infos = append(infos, report.RuleInfo{ID: x.ID, ASI: x.ASI})
	}
	rulesDir := filepath.Join("..", "..", "..", "rules")
	cases := 0
	for _, tc := range r.Tests {
		if tc.Kind != ruletest.KindTruePositive {
			continue
		}
		cases++
		t.Run(tc.Case, func(t *testing.T) {
			t.Parallel()
			c, work := ruletest.NewCase(rulesDir, r, tc), t.TempDir()
			if _, err := ruletest.Verify(t.Context(), set, c, work); err != nil {
				t.Fatal(err)
			}
			finals, nodes, err := ruletest.ScanMaterialised(t.Context(), c, work)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(finals)
			if err != nil {
				t.Fatal(err)
			}
			var findings []schema.Finding
			if err := json.Unmarshal(data, &findings); err != nil {
				t.Fatal(err)
			}
			var variables []string
			for _, f := range findings {
				if f.RuleID != "SCN-711" {
					continue
				}
				var ev struct {
					Variable string `json:"variable"`
				}
				if err := json.Unmarshal(f.Evidence, &ev); err != nil || ev.Variable == "" {
					t.Fatalf("SCN-711 finding without a variable name in its evidence: %v", err)
				}
				variables = append(variables, ev.Variable)
			}
			if len(variables) == 0 {
				t.Fatal("true-positive case yields no SCN-711 finding")
			}
			res := assembleCase(t, findings, nodes, infos)
			for _, renderer := range []struct {
				name   string
				render func() ([]byte, error)
			}{
				{"json", func() ([]byte, error) { return report.RenderJSON(res) }},
				{"sarif", func() ([]byte, error) { return sarif.Render(&res, sarif.Options{IncludeUser: true}) }},
				{"md", func() ([]byte, error) { return report.RenderMarkdown(res, report.MarkdownOptions{}) }},
				{"table", func() ([]byte, error) {
					return report.RenderTable(res, report.TableOptions{ShowInfo: true, Width: 400})
				}},
			} {
				out, err := renderer.render()
				if err != nil {
					t.Fatalf("%s: %v", renderer.name, err)
				}
				if strings.Contains(string(out), redirectValueMarker) {
					t.Errorf("%s output holds the value of a matched variable", renderer.name)
				}
				for _, v := range variables {
					if renderer.name == "md" {
						v = strings.ReplaceAll(v, "_", `\_`) // Markdown escapes the underscore
					}
					if !strings.Contains(string(out), v) {
						t.Errorf("%s output does not name the variable %s", renderer.name, v)
					}
				}
			}
		})
	}
	if cases < 3 {
		t.Errorf("SCN-711 has %d true-positive cases, want at least 3", cases)
	}
}
