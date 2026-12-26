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
// go to the logical user run only, no run repeats its category, and the run of
// the user unit never has the %SRCROOT% base of a repository, also when
// its findings are left out.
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
				if id == "secruna-scan/user/" && len(run.OriginalURIBaseIDs) != 0 {
					t.Errorf("units=%v include=%v: user run has a %%SRCROOT%% base", units, include)
				}
			}
			if !seen["secruna-scan/user/"] || len(seen) != len(units) {
				t.Errorf("units=%v include=%v: categories %v", units, include, seen)
			}
		}
	}
}

// TestUserUnitLabelled: a user unit named by --unit-label (user:LABEL) is
// a user unit: findings of every scope go to its one logical run, with its
// diagnostics and not-assessed entries, and are left out by default.
func TestUserUnitLabelled(t *testing.T) {
	t.Parallel()
	const unit = "user:laptop"
	findings := make([]schema.Finding, 0, 3)
	for _, tc := range []struct{ scope, path string }{
		{"user", "~/.copilot/mcp-config.json"},
		{"local", "~/.claude.json"},
		{"managed", "/etc/claude-code/managed-mcp.json"},
	} {
		f := oneFinding()
		f.Unit, f.Scope, f.Location.Path = unit, tc.scope, tc.path
		findings = append(findings, f)
	}
	for _, include := range []bool{false, true} {
		res := withUnits([]string{"repo", unit}, findings...)
		res.Diagnostics = []schema.Diagnostic{{Code: "parse_error", Class: "error", Unit: unit, Path: "~/.cursor/mcp.json", Message: "bad"}}
		res.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-501", Unit: unit, Reason: "input_unparsed"}}
		data, err := Render(res, Options{IncludeUser: include})
		if err != nil {
			t.Fatalf("include=%v: %v", include, err)
		}
		runs := decodeLog(t, data).Runs
		if len(runs) != 2 || runs[0].AutomationDetails.ID != "secruna-scan/repo/" || runs[1].AutomationDetails.ID != "secruna-scan/user:laptop/" {
			t.Fatalf("include=%v: %d runs, want one of repo and one of %s", include, len(runs), unit)
		}
		want := 0
		if include {
			want = len(findings)
		}
		if len(runs[0].Results) != 0 || len(runs[1].Results) != want {
			t.Errorf("include=%v: results = %d and %d, want 0 and %d", include, len(runs[0].Results), len(runs[1].Results), want)
		}
		if len(runs[1].OriginalURIBaseIDs) != 0 {
			t.Errorf("include=%v: user run has a %%SRCROOT%% base", include)
		}
		notes := runs[1].Invocations[0].Notifications
		if len(notes) != 1 || len(runs[1].Properties["secruna"].NotAssessed) != 1 {
			t.Fatalf("include=%v: the user run lacks its diagnostic or not-assessed entry", include)
		}
		// Without the findings the log names no path of the home directory.
		if got := len(notes[0].Locations) == 1; got != include {
			t.Errorf("include=%v: diagnostic has a location = %v", include, got)
		}
		files, _, err := Files(res, Options{IncludeUser: include, Split: true})
		if err != nil {
			t.Fatalf("include=%v split: %v", include, err)
		}
		if len(files) != 2 || files[0].Name != "repo.sarif" || files[1].Name != "user_laptop.sarif" {
			t.Errorf("include=%v: %d split files, want repo.sarif and user_laptop.sarif", include, len(files))
		}
	}
}

// TestUserUnitsMerged: a merged result lists one user unit per machine; each
// has its own run. A user-scope finding of a repository unit goes to
// the run user, so that no finding is lost.
func TestUserUnitsMerged(t *testing.T) {
	t.Parallel()
	units := []string{"user:alice", "repo", "user:bob"}
	findings := make([]schema.Finding, 0, len(units))
	for _, unit := range units {
		f := oneFinding()
		f.Unit, f.Scope, f.Location.Path = unit, "user", "~/.copilot/mcp-config.json"
		findings = append(findings, f)
	}
	data, err := Render(withUnits(units, findings...), Options{IncludeUser: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, run := range decodeLog(t, data).Runs {
		of := []string{}
		for _, r := range run.Results {
			of = append(of, r.Properties.Unit)
		}
		got[run.AutomationDetails.ID] = of
	}
	want := map[string][]string{
		"secruna-scan/repo/": {}, "secruna-scan/user:alice/": {"user:alice"},
		"secruna-scan/user:bob/": {"user:bob"}, "secruna-scan/user/": {"repo"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Error(diff)
	}
}
