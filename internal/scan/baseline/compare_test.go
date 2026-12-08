// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	lastFile  = "testdata/compare/last.json"
	todayFile = "testdata/compare/today.json"
	unitOther = "github.com/acme/other"
	fp101     = "sha256:88f95cc242076023ec7b9aa8a5586bd034b306d6f24f8bbaa32be0ce44b5cf1d"
	fp509     = "sha256:5e755ce4bbe2c432c8757a56cb841327a66165711c7ea9a530d5d00f210737ea"
)

// ignoreNewFindings leaves the findings behind comparison.new out of a diff.
var ignoreNewFindings = cmp.FilterPath(func(p cmp.Path) bool { return p.Last().String() == ".NewFindings" }, cmp.Ignore()) //nolint:gochecknoglobals // immutable test option

// fpN is the fixture fingerprint ending in the digit n.
func fpN(n byte) string { return "sha256:" + strings.Repeat("0", 63) + string(n) }

func readPrevious(t *testing.T, path string) schema.Result {
	t.Helper()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			t.Errorf("close %s: %v", path, cerr)
		}
	}()

	res, err := baseline.ReadPrevious(f)
	if err != nil {
		t.Fatalf("ReadPrevious(%s): %v", path, err)
	}

	return res
}

// fixtureComparison compares today's fixture result with last month's.
func fixtureComparison(t *testing.T) (baseline.Comparison, schema.Result) {
	t.Helper()

	last, today := readPrevious(t, lastFile), readPrevious(t, todayFile)
	cur := baseline.Current{
		Reported: today.Findings, Complete: true, Rules: ranAll(last.Findings, today.Findings),
		NotAssessed: today.NotAssessed, Diagnostics: today.Diagnostics,
	}

	for _, s := range today.Suppressed {
		cur.Present = append(cur.Present, s.Finding)
	}

	return baseline.Compare(last, lastFile, cur), today
}

// ranAll is a rule set by unit in which every rule of the given findings ran
// on every unit of them.
func ranAll(groups ...[]schema.Finding) map[string][]string {
	var units, rules []string

	for _, g := range groups {
		for _, f := range g {
			units, rules = append(units, f.Unit), append(rules, f.RuleID)
		}
	}

	ran := make(map[string][]string, len(units))
	for _, u := range units {
		ran[u] = rules
	}

	return ran
}

// TestCompareFixtures: given last month's and today's fixture results, the
// comparison lists the new, fixed and changed findings and counts the
// unchanged ones; a severity change carries from and to.
func TestCompareFixtures(t *testing.T) {
	t.Parallel()

	got, _ := fixtureComparison(t)
	want := baseline.Comparison{
		Previous:  "2026-11-07",
		New:       []string{fp509, fp606},
		Fixed:     []baseline.Fixed{{Unit: unitApp, Fingerprint: fpN('9'), RuleID: "SCN-103", Path: ".claude/settings.local.json"}},
		Unchanged: 5,
		Changed:   []baseline.Change{{Unit: unitApp, Fingerprint: fp101, From: "medium", To: "high"}},
	}

	if diff := cmp.Diff(want, got, ignoreNewFindings); diff != "" {
		t.Errorf("comparison (-want +got):\n%s", diff)
	}

	var rules []string
	for _, f := range got.NewFindings {
		rules = append(rules, f.RuleID+" "+f.Severity)
	}

	if diff := cmp.Diff([]string{"SCN-509 high", "SCN-606 low"}, rules); diff != "" {
		t.Errorf("new findings (-want +got):\n%s", diff)
	}
}

// TestCompareSemantics: keys are (unit, fingerprint); a finding suppressed
// before is not new; a finding still present but no longer reported
// (suppressed, baselined, hidden) is not fixed; the output does not depend
// on the input order.
func TestCompareSemantics(t *testing.T) {
	t.Parallel()

	a := sev(finding("SCN-101", ".claude/settings.json", fpN('1'), unitApp), "high")
	b := sev(finding("SCN-502", ".mcp.json", fpN('2'), unitApp), "medium")
	c := sev(finding("SCN-606", ".github/workflows/x.yml", fpN('3'), unitApp), "low")
	aOther := a
	aOther.Unit = unitOther

	tests := map[string]struct {
		prevReported   []schema.Finding
		prevSuppressed []schema.Finding
		cur            baseline.Current
		want           baseline.Comparison
	}{
		"empty previous: everything is new": {
			cur:  baseline.Current{Reported: []schema.Finding{b, a}},
			want: baseline.Comparison{New: []string{fpN('1'), fpN('2')}},
		},
		"nothing now: everything previous is fixed": {
			prevReported: []schema.Finding{a},
			want:         baseline.Comparison{Fixed: []baseline.Fixed{{Unit: unitApp, Fingerprint: fpN('1'), RuleID: "SCN-101", Path: ".claude/settings.json"}}},
		},
		"suppressed before, reported now: not new": {
			prevSuppressed: []schema.Finding{a},
			cur:            baseline.Current{Reported: []schema.Finding{a}},
			want:           baseline.Comparison{Unchanged: 1},
		},
		"reported before, still present but not reported: not fixed": {
			prevReported: []schema.Finding{a, b},
			cur:          baseline.Current{Reported: []schema.Finding{b}, Present: []schema.Finding{a}},
			want:         baseline.Comparison{Unchanged: 1},
		},
		"same fingerprint in another unit is another finding": {
			prevReported: []schema.Finding{a},
			cur:          baseline.Current{Reported: []schema.Finding{aOther}},
			want: baseline.Comparison{
				New:   []string{fpN('1')},
				Fixed: []baseline.Fixed{{Unit: unitApp, Fingerprint: fpN('1'), RuleID: "SCN-101", Path: ".claude/settings.json"}},
			},
		},
		"severity lowered is a change": {
			prevReported: []schema.Finding{a, c},
			cur:          baseline.Current{Reported: []schema.Finding{sev(c, "info"), sev(a, "medium")}},
			want: baseline.Comparison{Changed: []baseline.Change{
				{Unit: unitApp, Fingerprint: fpN('1'), From: "high", To: "medium"},
				{Unit: unitApp, Fingerprint: fpN('3'), From: "low", To: "info"},
			}},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			prev := emptyResult(t, tc.prevReported, tc.prevSuppressed)
			tc.cur.Complete, tc.cur.Rules = true, ranAll(tc.prevReported, tc.cur.Reported, []schema.Finding{aOther})
			tc.want.Previous = "last.json"
			if tc.want.New == nil {
				tc.want.New = []string{}
			}
			if tc.want.Fixed == nil {
				tc.want.Fixed = []baseline.Fixed{}
			}
			if tc.want.Changed == nil {
				tc.want.Changed = []baseline.Change{}
			}

			got := baseline.Compare(prev, "/home/alice/scans/last.json", tc.cur)
			if diff := cmp.Diff(tc.want, got, ignoreNewFindings); diff != "" {
				t.Errorf("comparison (-want +got):\n%s", diff)
			}

			rev := tc.cur
			rev.Reported = slices.Clone(tc.cur.Reported)
			slices.Reverse(rev.Reported)
			slices.Reverse(prev.Findings)

			if diff := cmp.Diff(got, baseline.Compare(prev, "/home/alice/scans/last.json", rev)); diff != "" {
				t.Errorf("output depends on input order (-first +reversed):\n%s", diff)
			}
		})
	}
}

// TestCompareFixedNeedsEvidence: a previous finding absent now is fixed only
// when this run assessed it: the run is complete, its rule ran on its unit,
// no not_assessed entry concerns it and its file has no error diagnostic.
// Otherwise it is not assessed, never fixed (fail closed).
func TestCompareFixedNeedsEvidence(t *testing.T) {
	t.Parallel()

	a := finding("SCN-101", ".claude/settings.json", fpN('1'), unitApp)
	ran := map[string][]string{unitApp: {"SCN-101", "SCN-502"}}
	gone := baseline.Fixed{Unit: unitApp, Fingerprint: fpN('1'), RuleID: "SCN-101", Path: ".claude/settings.json"}
	parseErr := func(class, unit, path string) []schema.Diagnostic {
		return []schema.Diagnostic{{Code: "parse_error", Class: class, Unit: unit, Path: path, Message: "x"}}
	}

	tests := map[string]struct {
		cur   baseline.Current
		fixed bool
	}{
		"assessed: fixed":                 {baseline.Current{Complete: true, Rules: ran}, true},
		"incomplete run":                  {baseline.Current{Rules: ran}, false},
		"no rule set":                     {baseline.Current{Complete: true}, false},
		"rule did not run":                {baseline.Current{Complete: true, Rules: map[string][]string{unitApp: {"SCN-502"}}}, false},
		"unit not scanned":                {baseline.Current{Complete: true, Rules: map[string][]string{unitOther: {"SCN-101"}}}, false},
		"rule not assessed on unit":       {baseline.Current{Complete: true, Rules: ran, NotAssessed: []schema.NotAssessed{{RuleID: "SCN-101", Unit: unitApp, Reason: "rule_skipped"}}}, false},
		"rule not assessed anywhere":      {baseline.Current{Complete: true, Rules: ran, NotAssessed: []schema.NotAssessed{{RuleID: "SCN-101", Reason: "rule_skipped"}}}, false},
		"file not assessed":               {baseline.Current{Complete: true, Rules: ran, NotAssessed: []schema.NotAssessed{{Path: ".claude/settings.json", Reason: "input_unparsed"}}}, false},
		"not assessed in another unit":    {baseline.Current{Complete: true, Rules: ran, NotAssessed: []schema.NotAssessed{{RuleID: "SCN-101", Unit: unitOther, Reason: "rule_skipped"}}}, true},
		"another rule not assessed":       {baseline.Current{Complete: true, Rules: ran, NotAssessed: []schema.NotAssessed{{RuleID: "SCN-502", Reason: "rule_skipped"}}}, true},
		"file did not parse":              {baseline.Current{Complete: true, Rules: ran, Diagnostics: parseErr("error", unitApp, ".claude/settings.json")}, false},
		"unit-wide error":                 {baseline.Current{Complete: true, Rules: ran, Diagnostics: parseErr("error", unitApp, "")}, false},
		"another file did not parse":      {baseline.Current{Complete: true, Rules: ran, Diagnostics: parseErr("error", unitApp, ".mcp.json")}, true},
		"warning on the file":             {baseline.Current{Complete: true, Rules: ran, Diagnostics: parseErr("warning", unitApp, ".claude/settings.json")}, true},
		"same file in another unit fails": {baseline.Current{Complete: true, Rules: ran, Diagnostics: parseErr("error", unitOther, ".claude/settings.json")}, true},
	}

	for name, tc := range tests {
		got := baseline.Compare(emptyResult(t, []schema.Finding{a}, nil), lastFile, tc.cur)

		want := baseline.Comparison{Previous: "last.json", New: []string{}, Fixed: []baseline.Fixed{}, Changed: []baseline.Change{}}
		if tc.fixed {
			want.Fixed = []baseline.Fixed{gone}
		} else {
			want.NotAssessed = []baseline.Fixed{gone}
		}

		if diff := cmp.Diff(want, got, ignoreNewFindings); diff != "" {
			t.Errorf("%s: comparison (-want +got):\n%s", name, diff)
		}
	}
}

// emptyResult is a minimal result with the given reported and suppressed
// findings and no run start time.
func emptyResult(t *testing.T, reported, suppressed []schema.Finding) schema.Result {
	t.Helper()

	res := schema.Result{Schema: "secruna.scan/v1", Run: json.RawMessage(`{"deterministic":true}`), Findings: slices.Clone(reported)}
	for _, f := range suppressed {
		res.Suppressed = append(res.Suppressed, schema.Suppressed{Finding: f, Suppression: schema.Suppression{Rule: f.RuleID, Reason: "accepted"}})
	}

	return res
}

// TestCompareDoesNotMutateInput: --compare alone does not change the exit
// code, because Compare leaves the current findings, and with them
// counts_for_fail_on, as they are.
func TestCompareDoesNotMutateInput(t *testing.T) {
	t.Parallel()

	last, today := readPrevious(t, lastFile), readPrevious(t, todayFile)
	before, err := json.Marshal(today.Findings)
	if err != nil {
		t.Fatal(err)
	}

	_ = baseline.Compare(last, lastFile, baseline.Current{Reported: today.Findings, Complete: true, Rules: ranAll(last.Findings), Diagnostics: today.Diagnostics})

	after, err := json.Marshal(today.Findings)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(before, after) {
		t.Error("Compare changed the current findings")
	}
}

// TestFailsOnNew: with --fail-on-new a new finding counts exactly when the
// engine set its counts_for_fail_on; severity and confidence are not judged
// again. A new finding without counts_for_fail_on counts (fail closed).
func TestFailsOnNew(t *testing.T) {
	t.Parallel()

	c, _ := fixtureComparison(t) // new: SCN-509 high (medium confidence), SCN-606 low
	if len(c.NewFindings) != 2 {
		t.Fatalf("fixture has %d new findings, want 2", len(c.NewFindings))
	}

	yes, no := true, false

	tests := []struct {
		name   string
		counts []*bool
		want   bool
	}{
		{"none counts", []*bool{&no, &no}, false},
		{"one counts", []*bool{&no, &yes}, true},
		{"not set counts", []*bool{&no, nil}, true},
	}
	for _, tt := range tests {
		got := c
		got.NewFindings = slices.Clone(c.NewFindings)

		for i := range got.NewFindings {
			got.NewFindings[i].CountsForFailOn = tt.counts[i]
		}

		if baseline.FailsOnNew(got) != tt.want {
			t.Errorf("%s: FailsOnNew = %v, want %v", tt.name, !tt.want, tt.want)
		}
	}

	// The engine's decision wins: a low-confidence info finding it counts
	// counts, a critical one it does not count does not.
	judged := c
	judged.NewFindings = slices.Clone(c.NewFindings)
	judged.NewFindings[0].Severity, judged.NewFindings[0].Confidence, judged.NewFindings[0].CountsForFailOn = "info", "low", &yes
	judged.NewFindings[1].Severity, judged.NewFindings[1].CountsForFailOn = "critical", &no

	if !baseline.FailsOnNew(baseline.Comparison{NewFindings: judged.NewFindings[:1]}) {
		t.Error("a low-confidence info finding the engine counts does not count")
	}

	if baseline.FailsOnNew(baseline.Comparison{NewFindings: judged.NewFindings[1:]}) {
		t.Error("a critical finding the engine does not count counts")
	}

	if baseline.FailsOnNew(baseline.Comparison{}) {
		t.Error("an empty comparison fails")
	}
}

// TestComparisonValidates: the result with the comparison member validates
// against secruna.scan/v1, also when every list is empty.
func TestComparisonValidates(t *testing.T) {
	t.Parallel()

	c, today := fixtureComparison(t)
	empty := baseline.Compare(emptyResult(t, nil, nil), lastFile, baseline.Current{})

	for name, cmpn := range map[string]baseline.Comparison{"fixtures": c, "empty": empty} {
		raw, err := cmpn.JSON()
		if err != nil {
			t.Fatalf("%s: JSON: %v", name, err)
		}

		res := today
		res.Comparison = raw

		doc, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}

		if err := schema.Validate(schema.ScanV1, doc); err != nil {
			t.Errorf("%s: result with comparison is invalid: %v\n%s", name, err, raw)
		}

		for _, k := range []string{`"new":[]`, `"fixed":[]`, `"changed":[]`} {
			if name == "empty" && !strings.Contains(string(raw), k) {
				t.Errorf("empty comparison lacks %s: %s", k, raw)
			}
		}
	}
}

// TestComparePreviousLabel: the previous run's start date names it; without
// one, the base name of the file does, never its directory.
func TestComparePreviousLabel(t *testing.T) {
	t.Parallel()

	got := baseline.Compare(emptyResult(t, nil, nil), "/home/alice/scans/last.json", baseline.Current{})
	if got.Previous != "last.json" {
		t.Errorf("previous = %q, want last.json", got.Previous)
	}

	prev := emptyResult(t, nil, nil)
	prev.Run = json.RawMessage(`{"started_at":"not a time"}`)

	if got := baseline.Compare(prev, "dir/x.json", baseline.Current{}); got.Previous != "x.json" {
		t.Errorf("previous with an unreadable start = %q, want x.json", got.Previous)
	}
}

// TestReadPreviousRefuses: a previous result that is not a valid
// secruna.scan/v1 document is refused with exit code 2, and the error never
// quotes the file.
func TestReadPreviousRefuses(t *testing.T) {
	t.Parallel()

	const marker = "MARKER-a1b2c3"

	valid, err := os.ReadFile(todayFile)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string][]byte{
		"empty":           nil,
		"not json":        []byte(marker),
		"baseline file":   []byte(`{"schema":"secruna.baseline/v1","tool_version":"` + marker + `","rules_version":"2026.11","entries":[]}`),
		"wrong schema":    bytes.Replace(valid, []byte(`"secruna.scan/v1"`), []byte(`"`+marker+`"`), 1),
		"too large":       append(bytes.Repeat([]byte(" "), baseline.MaxPreviousBytes), valid...),
		"trailing data":   append(slices.Clone(valid), []byte(`{"x":"`+marker+`"}`)...),
		"findings absent": bytes.Replace(valid, []byte(`"findings":`), []byte(`"findings_`+marker+`":`), 1),
	}

	for name, data := range tests {
		_, err := baseline.ReadPrevious(bytes.NewReader(data))

		var pe *baseline.PreviousError
		if !errors.As(err, &pe) {
			t.Errorf("%s: err = %v, want *PreviousError", name, err)
			continue
		}

		if pe.ExitCode() != 2 || pe.Code() != "compare_invalid" {
			t.Errorf("%s: exit %d code %q", name, pe.ExitCode(), pe.Code())
		}

		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: error quotes the file: %v", name, err)
		}
	}
}
