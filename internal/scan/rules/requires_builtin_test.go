// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestBuiltinUserScopeRules: SCN-304 reads user-scope trust entries only, so
// a run without the user scope (--scope repo) reports it not_assessed with
// reason scope_not_scanned instead of no finding; a run with the user scope
// runs it (FR-1.22, scan-rules-catalogue SCN-304).
func TestBuiltinUserScopeRules(t *testing.T) {
	t.Parallel()
	runner, err := rules.NewRunner(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	for _, tc := range []struct {
		name   string
		scopes []string
		want   []rules.Record
	}{
		{"repo", []string{"repo"}, []rules.Record{{Rule: "SCN-304", Unit: "u1", Reason: "scope_not_scanned"}}},
		{"all", []string{"repo", "user"}, nil},
		{"user", []string{"user"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := runner.Run(t.Context(), []rules.RunUnit{{ID: "u1", Facts: rules.Facts{Scopes: tc.scopes}}})
			if err != nil {
				t.Fatal(err)
			}
			var got []rules.Record
			for _, r := range out.NotAssessed {
				if r.Rule == "SCN-304" {
					got = append(got, r)
				}
			}
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("SCN-304 not_assessed records (-want +got):\n%s", d)
			}
		})
	}
}
