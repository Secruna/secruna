// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

func TestScanCoverageSelectedRules(t *testing.T) {
	for _, tc := range []struct {
		name, scope, status string
		finding, broken     bool
	}{
		{"project finding", "repo", "assessed", true, false},
		{"project without findings", "repo", "assessed", false, false},
		// User discovery records unsupported application-state sources as gaps.
		{"user without findings", "user", "not_assessed", false, false},
		{"one unit unparsed", "repo", "partially_assessed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			for _, key := range relocationVars {
				t.Setenv(key, "")
			}
			args := []string{"scan"}
			if tc.scope == "repo" {
				root := t.TempDir()
				if tc.finding {
					materialise(t, root)
				} else {
					gitRepo(t, root, "empty")
				}
				args = append(args, root)
				if tc.broken {
					broken := t.TempDir()
					gitRepo(t, broken, "broken")
					writeFile(t, filepath.Join(broken, ".mcp.json"), `{"mcpServers":`)
					args = append(args, broken)
				}
			}
			args = append(args, "--scope", tc.scope, "--rule", "SCN-501", "--output", "json", "--deterministic", "--today", "2027-01-15")
			stdout, stderr, code := runCLI(t, args...)
			if code > 1 {
				t.Fatalf("scan exit %d: %s", code, stderr)
			}
			if err := schema.Validate(schema.ScanV1, []byte(stdout)); err != nil {
				t.Fatal(err)
			}
			var res struct {
				Coverage map[string]report.CoverageEntry `json:"coverage"`
			}
			if err := json.Unmarshal([]byte(stdout), &res); err != nil {
				t.Fatal(err)
			}
			if len(res.Coverage) != 10 {
				t.Fatalf("coverage has %d keys, want 10", len(res.Coverage))
			}
			for i := 1; i <= 10; i++ {
				id := fmt.Sprintf("ASI%02d", i)
				want := report.CoverageEntry{
					Name: id, Status: "not_assessed", Rules: []string{}, RulesNotAssessed: []string{},
					Note: "not assessed by Scan 0.1.0",
				}
				if id == "ASI03" {
					want.Status, want.Note, want.Rules = tc.status, "", []string{"SCN-501"}
					if tc.finding {
						want.Findings = 1
					}
					if tc.status != "assessed" {
						want.RulesNotAssessed = []string{"SCN-501"}
					}
				}
				if diff := cmp.Diff(want, res.Coverage[id]); diff != "" {
					t.Errorf("%s coverage (-want +got):\n%s", id, diff)
				}
			}
		})
	}
}
