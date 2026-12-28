// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestScanClonesOfOneRemote runs the built binary on two clones of one remote,
// of which only the second by root path has a finding. Both are scanned,
// whether they are found below a PATH or named in either order, and the second
// has the unit id with the suffix #2 (scan-engine §2.6 item 3).
func TestScanClonesOfOneRemote(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)
	work := t.TempDir()
	first, second := filepath.Join(work, "src", "a"), filepath.Join(work, "src", "b")
	gitRepo(t, first, "app")
	materialise(t, second)

	const wantSecond = wantUnit + "#2"

	for _, tc := range []struct {
		name  string
		paths []string
	}{
		{"found below a PATH", []string{filepath.Join(work, "src")}},
		{"named in root order", []string{first, second}},
		{"named in reverse order", []string{second, first}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runBinary(t, bin, work, append([]string{"scan", "--output", "json"}, tc.paths...)...)
			wantCode(t, got, 1)

			var r struct {
				Units []struct {
					ID string `json:"id"`
				} `json:"units"`
				Findings []struct {
					RuleID string `json:"rule_id"`
					Unit   string `json:"unit"`
				} `json:"findings"`
				Diagnostics []struct {
					Code string `json:"code"`
					Unit string `json:"unit"`
				} `json:"diagnostics"`
			}
			if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
				t.Fatalf("output is not a JSON result: %v", err)
			}

			var units, findings, repeated []string
			for _, u := range r.Units {
				units = append(units, u.ID)
			}
			for _, f := range r.Findings {
				findings = append(findings, f.RuleID+" "+f.Unit)
			}
			for _, d := range r.Diagnostics {
				if d.Code == "duplicate_unit_id" {
					repeated = append(repeated, d.Unit)
				}
			}

			want := [][]string{{wantUnit, wantSecond}, {wantRule + " " + wantSecond}, {wantSecond}}
			if diff := cmp.Diff(want, [][]string{units, findings, repeated}); diff != "" {
				t.Errorf("units, findings, duplicate_unit_id (-want +got):\n%s", diff)
			}

			if !strings.Contains(got.stderr, wantSecond) {
				t.Errorf("stderr = %q, want a warning that names %s", got.stderr, wantSecond)
			}
			checkNoToken(t, got.stdout, got.stderr)
		})
	}
}
