// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"cmp"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// coverageUnits are the units of TestCoveragePerUnit.
const coverageUnits = `[{"id":"github.com/acme/app"},{"id":"github.com/acme/lib"},{"id":"user"}]`

// TestCoveragePerUnit: in a result of several units each run has the coverage
// of its own unit: its reported findings, and a status that is never better
// than the gaps of the unit allow (scan-engine §5.6, §6.1).
func TestCoveragePerUnit(t *testing.T) {
	t.Parallel()

	app, app2, lib, user, supp := oneFinding(), oneFinding(), oneFinding(), oneFinding(), oneFinding()
	app2.ID, app2.Fingerprint, app2.ASI = "f_000000000002", fp(2), []string{"ASI03", "ASI05"}
	lib.ID, lib.Fingerprint, lib.Unit = "f_000000000003", fp(3), "github.com/acme/lib"
	user.ID, user.Fingerprint, user.Unit, user.Scope = "f_000000000004", fp(4), "user", "user"
	user.Location.Path = "~/.claude/settings.json"
	supp.ID, supp.Fingerprint = "f_000000000005", fp(5)

	const (
		rules    = `"rules":["SCN-101","SCN-102"]`
		full     = "assessed"
		partial  = "partially_assessed"
		none     = "not_assessed"
		unitApp  = "github.com/acme/app"
		unitLib  = "github.com/acme/lib"
		unparsed = "input_unparsed"
	)

	for _, tc := range []struct {
		name        string
		run         string // the run member; complete when empty
		units       string // the units member; coverageUnits when empty
		asi05       string // the ASI05 entry of the result, without its findings
		notAssessed []schema.NotAssessed
		want        [3]string // ASI05 status of the runs app, lib and user
	}{
		{name: "no gap", asi05: `"status":"assessed",` + rules, want: [3]string{full, full, full}},
		{
			name: "one rule in one unit", asi05: `"status":"partially_assessed",` + rules + `,"rules_not_assessed":["SCN-101"]`,
			notAssessed: []schema.NotAssessed{{RuleID: "SCN-101", Unit: unitLib, Reason: unparsed}},
			want:        [3]string{full, partial, full},
		},
		{
			name: "every rule in one unit", asi05: `"status":"partially_assessed",` + rules + `,"rules_not_assessed":["SCN-101","SCN-102"]`,
			notAssessed: []schema.NotAssessed{
				{RuleID: "SCN-101", Unit: unitLib, Reason: unparsed},
				{RuleID: "SCN-102", Unit: unitLib, Path: "x.json", Reason: unparsed},
			},
			want: [3]string{full, none, full},
		},
		{
			name: "a unit, a category and a file without a rule", asi05: `"status":"partially_assessed",` + rules + `,"rules_not_assessed":["SCN-101","SCN-102"]`,
			notAssessed: []schema.NotAssessed{
				{Unit: "user", Reason: "tree_truncated"},
				{Unit: unitLib, Path: "x.json", Reason: unparsed},
				{ASI: "ASI03", Unit: unitApp, Reason: "detector_error"},
			},
			want: [3]string{full, partial, none},
		},
		{
			name: "a rule for the whole run", asi05: `"status":"partially_assessed",` + rules + `,"rules_not_assessed":["SCN-102"]`,
			notAssessed: []schema.NotAssessed{{RuleID: "SCN-102", Reason: "rule_skipped"}},
			want:        [3]string{partial, partial, partial},
		},
		{
			name: "a gap that no entry places in a unit", asi05: `"status":"partially_assessed",` + rules + `,"rules_not_assessed":["SCN-101"]`,
			notAssessed: []schema.NotAssessed{{RuleID: "SCN-101", Unit: "github.com/acme/gone", Reason: unparsed}},
			want:        [3]string{partial, partial, partial},
		},
		{
			name: "a rule without a category mapping", asi05: `"status":"partially_assessed","rules":["SCN-102"],"rules_not_assessed":["SCN-101"]`,
			want: [3]string{partial, partial, partial},
		},
		{name: "not assessed as a whole", asi05: `"status":"not_assessed","rules":[]`, want: [3]string{none, none, none}},
		{name: "no rules to recompute from", asi05: `"status":"partially_assessed"`, want: [3]string{partial, partial, partial}},
		{
			name: "incomplete run", run: `{"complete":false}`, asi05: `"status":"partially_assessed",` + rules,
			want: [3]string{partial, partial, partial},
		},
		{
			// A unit may come from a result that lacks a rule of another one.
			name: "merged rule versions", run: `{"complete":true,"flags":["merged_rules_versions=2026.11,2026.12"]}`,
			asi05: `"status":"assessed",` + rules, want: [3]string{partial, partial, partial},
		},
		{
			// The result does not say that the user scope was scanned.
			name: "user run of no listed unit", units: `[{"id":"github.com/acme/app"},{"id":"github.com/acme/lib"}]`,
			asi05: `"status":"assessed",` + rules, want: [3]string{full, full, partial},
		},
		{
			name: "user run of no listed unit, not assessed as a whole", units: `[{"id":"github.com/acme/app"},{"id":"github.com/acme/lib"}]`,
			asi05: `"status":"not_assessed","rules":[]`, want: [3]string{none, none, none},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := oneResult(app, app2, lib, user)
			res.Suppressed = []schema.Suppressed{{Finding: supp, Suppression: schema.Suppression{Rule: "SCN-101", Reason: "accepted", Source: "scan.yaml"}}}
			res.Units, res.NotAssessed = json.RawMessage(cmp.Or(tc.units, coverageUnits)), tc.notAssessed
			res.Run = json.RawMessage(cmp.Or(tc.run, `{"complete":true}`))
			res.Coverage = json.RawMessage(`{"ASI05":{"findings":4,` + tc.asi05 + `},"ASI07":{"status":"not_assessed","findings":0,"rules":[]}}`)

			for _, includeUser := range []bool{true, false} {
				out, err := Render(res, Options{IncludeUser: includeUser})
				if err != nil {
					t.Fatalf("Render: %v", err)
				}

				wantRuns := 3
				if !includeUser && tc.units != "" {
					wantRuns = 2
				}

				runs := decodeLog(t, out).Runs
				if len(runs) != wantRuns {
					t.Fatalf("IncludeUser %t: %d runs, want %d", includeUser, len(runs), wantRuns)
				}

				// Without IncludeUser the run of a user unit still counts the
				// findings it leaves out.
				for i, run := range runs {
					want := map[string]CoverageStatus{
						"ASI05": {Status: tc.want[i], Findings: []int{2, 1, 1}[i]},
						"ASI07": {Status: none},
					}
					if got := run.Properties["secruna"].Coverage; !reflect.DeepEqual(got, want) {
						t.Errorf("IncludeUser %t, run %s: coverage = %v, want %v", includeUser, run.AutomationDetails.ID, got, want)
					}
				}
			}
		})
	}
}

// TestCoverageUserScopeNotScanned: the run added for --sarif-include-user when
// the result lists no user unit does not repeat the coverage of the repository.
func TestCoverageUserScopeNotScanned(t *testing.T) {
	t.Parallel()

	res := oneResult(oneFinding())
	res.Coverage = json.RawMessage(`{"ASI05":{"status":"assessed","findings":1,"rules":["SCN-101"]}}`)

	out, err := Render(res, Options{IncludeUser: true})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	runs := decodeLog(t, out).Runs
	if len(runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(runs))
	}

	for i, want := range []CoverageStatus{{Status: "assessed", Findings: 1}, {Status: "not_assessed"}} {
		if got := runs[i].Properties["secruna"].Coverage["ASI05"]; got != want {
			t.Errorf("run %s: ASI05 = %v, want %v", runs[i].AutomationDetails.ID, got, want)
		}
	}
}

// TestCoverageCountsDroppedResults: the coverage counts the findings of the
// unit, also those that the limit of 5,000 results drops from the run.
func TestCoverageCountsDroppedResults(t *testing.T) {
	t.Parallel()

	fs := make([]schema.Finding, maxResults+1)
	for i := range fs {
		fs[i] = oneFinding()
		fs[i].ID, fs[i].Fingerprint = fmt.Sprintf("f_%012x", i), fp(i)
	}

	res := oneResult(fs...)
	res.Units = json.RawMessage(coverageUnits)
	res.Coverage = json.RawMessage(`{"ASI05":{"status":"assessed","findings":5001,"rules":["SCN-101"]}}`)

	out, err := Render(res, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	run := decodeLog(t, out).Runs[0]
	if n := run.Properties["secruna"].Coverage["ASI05"].Findings; len(run.Results) != maxResults || n != maxResults+1 {
		t.Errorf("%d results, coverage of %d findings", len(run.Results), n)
	}
}
