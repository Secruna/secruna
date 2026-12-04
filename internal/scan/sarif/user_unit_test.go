// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/schema"
)

func TestUserUnitUnlistedRefused(t *testing.T) {
	t.Parallel()
	for _, scope := range []string{"local", "managed"} {
		f := oneFinding()
		f.Unit, f.Scope, f.Location.Path = "user", scope, "~/.claude.json"
		for _, include := range []bool{false, true} {
			if _, err := Render(oneResult(f), Options{IncludeUser: include}); !errors.Is(err, ErrUnit) {
				t.Errorf("scope=%s include=%v: error=%v, want ErrUnit", scope, include, err)
			}
		}
	}
}

func TestUserUnitScopes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ scope, path string }{
		{"user", "~/.copilot/mcp-config.json"},
		{"local", "~/.claude.json"},
		{"managed", "/etc/claude-code/managed-mcp.json"},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			f := oneFinding()
			f.Unit, f.Scope, f.Location.Path = "user", tc.scope, tc.path
			for _, suppressed := range []bool{false, true} {
				res := withUnits([]string{"user"}, f)
				if suppressed {
					res.Findings = nil
					res.Suppressed = []schema.Suppressed{{Finding: f, Suppression: schema.Suppression{Reason: "fixture exception"}}}
				}
				for _, include := range []bool{false, true} {
					data, err := Render(res, Options{IncludeUser: include})
					if err != nil {
						t.Fatalf("suppressed=%v include=%v: %v", suppressed, include, err)
					}
					count := 0
					for _, run := range decodeLog(t, data).Runs {
						for _, got := range run.Results {
							count++
							if run.AutomationDetails.ID != "secruna-scan/user/" || len(run.OriginalURIBaseIDs) != 0 {
								t.Error("finding is not in the logical user run")
							}
							want := ArtifactLocation{URI: "file://" + tc.path}
							if diff := cmp.Diff(want, got.Locations[0].PhysicalLocation.ArtifactLocation); diff != "" {
								t.Error(diff)
							}
							if got.Properties.Scope != tc.scope || got.Properties.Unit != f.Unit || got.PartialFingerprints["secrunaFingerprint/v1"] != f.Fingerprint {
								t.Error("scope, unit or fingerprint changed")
							}
							wantSuppressions := []Suppression(nil)
							if suppressed {
								wantSuppressions = []Suppression{{Kind: "external", Status: "accepted", Justification: "fixture exception"}}
							}
							if diff := cmp.Diff(wantSuppressions, got.Suppressions); diff != "" {
								t.Error(diff)
							}
						}
					}
					wantCount := 0
					if include {
						wantCount = 1
					}
					if count != wantCount {
						t.Errorf("include=%v: %d results, want %d", include, count, wantCount)
					}
				}
			}
		})
	}
}

// TestUserUnitOneCategory: when the units list the user unit, its findings
// go to the logical user run only, and no run repeats its category (with
// IncludeUser no empty %SRCROOT% run stands beside the logical one).
func TestUserUnitOneCategory(t *testing.T) {
	t.Parallel()
	f := oneFinding()
	f.Unit, f.Scope, f.Location.Path = "user", "user", "~/.copilot/mcp-config.json"
	for _, units := range [][]string{{"user"}, {"repo", "user"}} {
		for _, include := range []bool{false, true} {
			data, err := Render(withUnits(units, f), Options{IncludeUser: include})
			if err != nil {
				t.Fatalf("units=%v include=%v: %v", units, include, err)
			}
			seen := map[string]bool{}
			for _, run := range decodeLog(t, data).Runs {
				id := run.AutomationDetails.ID
				if seen[id] {
					t.Errorf("units=%v include=%v: category %q repeated", units, include, id)
				}
				seen[id] = true
				if include && id == "secruna-scan/user/" && len(run.OriginalURIBaseIDs) != 0 {
					t.Errorf("units=%v: user run has a %%SRCROOT%% base", units)
				}
			}
			if !seen["secruna-scan/user/"] || len(seen) != len(units) {
				t.Errorf("units=%v include=%v: categories %v", units, include, seen)
			}
		}
	}
}
