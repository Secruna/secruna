// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSCN505ScanMatchesRuleTests: Scan reports the servers, severities and
// branches that the project cases of rules/SCN-505.tests expect, so the rule
// tests cannot pass on a model that a scan does not build.
func TestSCN505ScanMatchesRuleTests(t *testing.T) {
	rule := builtinRule(t, "SCN-505")
	files, err := filepath.Glob("../../../rules/SCN-505.tests/*/tree/dot-mcp.json")
	if err != nil || len(files) < 6 {
		t.Fatalf("%d project cases, want at least 6 (%v)", len(files), err)
	}
	for _, file := range files {
		dir := filepath.Dir(filepath.Dir(file))
		t.Run(filepath.Base(dir), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Clean(file))
			if err != nil {
				t.Fatal(err)
			}
			repo := writeRepo(t, map[string]string{".mcp.json": string(data)})
			res, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{rule}})
			if err != nil || len(res.NotAssessed) != 0 {
				t.Fatalf("Scan: not assessed %v, error %v", res.NotAssessed, err)
			}

			type result struct {
				Severity string `json:"severity"`
				Evidence struct {
					Server string `json:"server"`
					Branch string `json:"branch"`
				} `json:"evidence"`
			}
			var want []result
			raw, err := os.ReadFile(filepath.Join(filepath.Clean(dir), "expected.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			got := make([]result, len(res.Findings))
			for j, f := range res.Findings {
				got[j].Severity = f.Severity
				if err := json.Unmarshal(f.Evidence, &got[j].Evidence); err != nil {
					t.Fatal(err)
				}
			}
			byServer := func(a, b result) int { return strings.Compare(a.Evidence.Server, b.Evidence.Server) }
			slices.SortFunc(want, byServer)
			slices.SortFunc(got, byServer)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("findings (-rule test +scan):\n%s", diff)
			}
		})
	}
}
