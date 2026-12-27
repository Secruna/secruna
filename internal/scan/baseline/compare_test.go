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

	// An unknown key is allowed, so only the depth can refuse these two.
	bomb := strings.Repeat("[", 1<<20)
	nested := func(value string) []byte {
		return bytes.Replace(valid, []byte(`"findings":`), []byte(`"`+marker+`": `+value+`, "findings":`), 1)
	}

	tests := map[string][]byte{
		"empty":           nil,
		"not json":        []byte(marker),
		"depth bomb":      nested(bomb + strings.Repeat("]", len(bomb))),
		"open depth bomb": []byte(bomb),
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

// TestReadPreviousDuplicateKeys refuses ambiguous identities within and across
// reported and suppressed findings, even when their severities agree.
func TestReadPreviousDuplicateKeys(t *testing.T) {
	t.Parallel()

	for _, placement := range []string{"reported", "suppressed", "both"} {
		for _, variant := range []string{"identical", "different severity", "different unit", "different fingerprint"} {
			t.Run(placement+"/"+variant, func(t *testing.T) {
				t.Parallel()

				res := readPrevious(t, lastFile)
				a := res.Findings[0]
				b := a
				duplicate := true

				switch variant {
				case "different severity":
					b.Severity = "info"
					if a.Severity == b.Severity {
						b.Severity = "critical"
					}
				case "different unit":
					b.Unit = "github.com/acme/distinct"
					duplicate = false
				case "different fingerprint":
					b.Fingerprint = fpN('9')
					duplicate = false
				}

				suppression := res.Suppressed[0].Suppression
				res.Findings, res.Suppressed = []schema.Finding{}, []schema.Suppressed{}

				switch placement {
				case "reported":
					res.Findings = []schema.Finding{a, b}
				case "suppressed":
					res.Suppressed = []schema.Suppressed{{Finding: a, Suppression: suppression}, {Finding: b, Suppression: suppression}}
				case "both":
					res.Findings = []schema.Finding{a}
					res.Suppressed = []schema.Suppressed{{Finding: b, Suppression: suppression}}
				}

				data, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}

				if err := schema.Validate(schema.ScanV1, data); err != nil {
					t.Fatalf("fixture must pass schema validation: %v", err)
				}

				got, err := baseline.ReadPrevious(bytes.NewReader(data))
				if !duplicate {
					if err != nil {
						t.Fatalf("distinct keys refused: %v", err)
					}

					return
				}

				var pe *baseline.PreviousError
				if !errors.As(err, &pe) || pe.ExitCode() != 2 || pe.Error() != "compare_invalid: the previous result has duplicate finding keys" {
					t.Fatalf("duplicate keys: err = %v, want fixed PreviousError with exit 2", err)
				}

				if diff := cmp.Diff(schema.Result{}, got); diff != "" {
					t.Errorf("refused result (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestReadPreviousSize: a result of exactly MaxPreviousBytes is read, and one
// byte more is refused as too large, not as a mismatch with the schema.
func TestReadPreviousSize(t *testing.T) {
	t.Parallel()

	valid, err := os.ReadFile(todayFile)
	if err != nil {
		t.Fatal(err)
	}

	full := append(slices.Clone(valid), bytes.Repeat([]byte(" "), baseline.MaxPreviousBytes-len(valid))...)
	if _, err := baseline.ReadPrevious(bytes.NewReader(full)); err != nil {
		t.Errorf("result of MaxPreviousBytes: %v", err)
	}

	_, err = baseline.ReadPrevious(bytes.NewReader(append(full, ' ')))
	if err == nil || err.Error() != "compare_invalid: the previous result is too large" {
		t.Errorf("result over MaxPreviousBytes: err = %v, want too large", err)
	}
}

// TestMismatches: a previous result of another rules version, scope or unit
// set is named, one text each; an equal one, whatever the unit order, is not.
// The texts never quote the previous file, and a member that does not decode
// is a mismatch.
func TestMismatches(t *testing.T) {
	t.Parallel()

	const (
		rulesText = "the previous result has another rules version: findings can be new or gone because the rules changed"
		scopeText = "the previous result has another --scope"
	)

	same := baseline.Coverage{RulesVersion: "2026.11", Scope: "repo", Units: []string{unitApp, unitOther}}
	units := json.RawMessage(`[{"id":"` + unitOther + `","kind":"repository"},{"id":"` + unitApp + `","kind":"repository"}]`)

	tests := map[string]struct {
		tool, run string
		units     json.RawMessage
		cur       baseline.Coverage
		want      []string
	}{
		"same":                  {`{"rules_version":"2026.11"}`, `{"scope":"repo"}`, units, same, nil},
		"another rules version": {`{"rules_version":"2026.10"}`, `{"scope":"repo"}`, units, same, []string{rulesText}},
		"another scope":         {`{"rules_version":"2026.11"}`, `{"scope":"all"}`, units, same, []string{scopeText}},
		"another unit set": {
			`{"rules_version":"2026.11"}`, `{"scope":"repo"}`, units,
			baseline.Coverage{RulesVersion: "2026.11", Scope: "repo", Units: []string{unitApp, "github.com/acme/a", "github.com/acme/b"}},
			[]string{"the previous result has another set of units: 1 of its units not scanned now, 2 scanned now not in it"},
		},
		"nothing decodes": {
			`1`, `1`, json.RawMessage(`1`), same,
			[]string{rulesText, scopeText, "the previous result has another set of units: 0 of its units not scanned now, 2 scanned now not in it"},
		},
	}

	for name, tc := range tests {
		prev := schema.Result{Tool: json.RawMessage(tc.tool), Run: json.RawMessage(tc.run), Units: tc.units}
		if diff := cmp.Diff(tc.want, baseline.Mismatches(prev, tc.cur)); diff != "" {
			t.Errorf("%s: mismatches (-want +got):\n%s", name, diff)
		}
	}
}

// addPreviousSeeds extends the scheduled FuzzRead target with previous
// results of --compare: a valid one with a single finding, cut from the
// fixture because a large seed slows every reader's fuzzing, and refused ones.
func addPreviousSeeds(f *testing.F) {
	f.Helper()

	data, err := os.ReadFile(lastFile)
	if err != nil {
		f.Fatal(err)
	}

	var res schema.Result
	if err := json.Unmarshal(data, &res); err != nil {
		f.Fatal(err)
	}

	res.Findings, res.Suppressed, res.Diagnostics, res.NotAssessed = res.Findings[:1], []schema.Suppressed{}, []schema.Diagnostic{}, []schema.NotAssessed{}
	res.Inventory = json.RawMessage(`{"clients":[],"mcp_servers":[],"workflows":[]}`)

	seed, err := json.Marshal(res)
	if err != nil {
		f.Fatal(err)
	}

	if _, err := baseline.ReadPrevious(bytes.NewReader(seed)); err != nil {
		f.Fatalf("the seed is refused: %v", err)
	}

	f.Add(seed)
	f.Add([]byte(`{"schema":"secruna.scan/v1"}`))
	f.Add([]byte(strings.Repeat("[", 20000)))
}

// checkPreviousInput: ReadPrevious never panics, every refusal is a
// *PreviousError with exit code 2, and an accepted result compared with its
// own findings has nothing new, fixed or not assessed.
func checkPreviousInput(t *testing.T, data []byte) {
	t.Helper()

	res, err := baseline.ReadPrevious(bytes.NewReader(data))
	if err != nil {
		var pe *baseline.PreviousError
		if !errors.As(err, &pe) || pe.ExitCode() != 2 {
			t.Fatalf("err = %v, want *baseline.PreviousError with exit 2", err)
		}

		return
	}

	_ = baseline.Mismatches(res, baseline.Coverage{})

	c := baseline.Compare(res, lastFile, baseline.Current{Reported: res.Findings})
	if len(c.New) != 0 || len(c.Fixed) != 0 || len(c.NotAssessed) != 0 {
		t.Fatalf("compared with itself: %d new, %d fixed, %d not assessed", len(c.New), len(c.Fixed), len(c.NotAssessed))
	}
}
