// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

const (
	compareResult = "testdata/compare/result.json"
	compareGolden = "testdata/compare/section.golden.md"
)

// TestCompareMarkdownGolden: the section "Changes since <previous>" matches
// the golden file and stands right after Summary; the rest of the report is
// the report without a comparison.
func TestCompareMarkdownGolden(t *testing.T) {
	t.Parallel()

	res := loadResult(t, compareResult)
	doc := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})

	got, err := AddComparison([]byte(doc), res, CompareDetail{New: newOf(t, res)})
	if err != nil {
		t.Fatalf("AddComparison: %v", err)
	}

	sectionWant, err := os.ReadFile(compareGolden)
	if err != nil {
		t.Fatal(err)
	}

	without := res
	without.Comparison = nil
	plain := renderMarkdown(t, without, MarkdownOptions{GeneratedAt: generatedAt()})

	want := strings.Replace(plain, "\n## Inventory\n", "\n"+string(sectionWant)+"\n## Inventory\n", 1)
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Errorf("report with comparison (-want +got):\n%s", diff)
	}

	checkGolden(t, compareGolden, "## Changes since 2026-11-07\n"+section(t, string(got), "## Changes since 2026-11-07"))
}

// TestCompareMarkdownAbsent: without a comparison member the report is
// unchanged.
func TestCompareMarkdownAbsent(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	doc := []byte(renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}))

	got, err := AddComparison(doc, res, CompareDetail{})
	if err != nil {
		t.Fatalf("AddComparison: %v", err)
	}

	if string(got) != string(doc) {
		t.Error("a report without comparison changed")
	}
}

// TestCompareMarkdownInvalid: a comparison that does not decode, that names
// a new finding the result does not carry, or a report without Summary is
// ErrInvalid and no output.
func TestCompareMarkdownInvalid(t *testing.T) {
	t.Parallel()

	res := loadResult(t, compareResult)
	doc := []byte(renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}))

	unknown := res
	unknown.Comparison = json.RawMessage(`{"previous":"x","new":["sha256:` + strings.Repeat("f", 64) + `"],"fixed":[],"unchanged":0,"changed":[]}`)

	garbled := res
	garbled.Comparison = json.RawMessage(`{"previous":1}`)

	news := newOf(t, res)
	otherUnit := slices.Clone(news)
	otherUnit[0].Unit = "github.com/acme/elsewhere"

	unknownChange := res
	unknownChange.Comparison = json.RawMessage(strings.Replace(string(res.Comparison), `"unit": "github.com/acme/app"`, `"unit": "github.com/acme/elsewhere"`, 1))
	if string(unknownChange.Comparison) == string(res.Comparison) {
		t.Fatal("the fixture's changed entry has no unit to replace")
	}

	tests := map[string]struct {
		doc    []byte
		res    schema.Result
		detail CompareDetail
	}{
		"unknown new finding":         {doc, unknown, CompareDetail{}},
		"new findings not given":      {doc, res, CompareDetail{}},
		"new findings out of order":   {doc, res, CompareDetail{New: []schema.Finding{news[1], news[0]}}},
		"new finding in another unit": {doc, res, CompareDetail{New: otherUnit}},
		"changed in another unit":     {doc, unknownChange, CompareDetail{New: news}},
		"does not decode":             {doc, garbled, CompareDetail{}},
		"no summary":                  {[]byte("# Secruna Scan report\n"), res, CompareDetail{New: news}},
	}

	for name, tc := range tests {
		got, err := AddComparison(tc.doc, tc.res, tc.detail)
		if !errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("%s: AddComparison = %q, %v; want nil, ErrInvalid", name, got, err)
		}
	}
}

// TestCompareMarkdownEscapes: a previous file name is data and is escaped
// for Markdown; empty lists add no sub-section.
func TestCompareMarkdownEscapes(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Comparison = json.RawMessage(`{"previous":"<b>|x*.json","new":[],"fixed":[],"unchanged":7,"changed":[]}`)
	doc := []byte(renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}))

	got, err := AddComparison(doc, res, CompareDetail{})
	if err != nil {
		t.Fatalf("AddComparison: %v", err)
	}

	if !strings.Contains(string(got), "\n## Changes since \\<b\\>\\|x\\*.json\n") {
		t.Errorf("heading not escaped:\n%s", got)
	}

	sec := section(t, string(got), "## Changes since \\<b\\>\\|x\\*.json")
	if strings.Contains(sec, "###") || !strings.Contains(sec, "| Unchanged | 7 |") {
		t.Errorf("section:\n%s", sec)
	}
}

// newOf is the findings behind comparison.new of res, in its order; each
// fingerprint names one finding of res.
func newOf(t *testing.T, res schema.Result) []schema.Finding {
	t.Helper()

	var c struct {
		New []string `json:"new"`
	}
	if err := json.Unmarshal(res.Comparison, &c); err != nil {
		t.Fatal(err)
	}

	out := make([]schema.Finding, 0, len(c.New))
	for _, fp := range c.New {
		i := slices.IndexFunc(res.Findings, func(f schema.Finding) bool { return f.Fingerprint == fp })
		if i < 0 {
			t.Fatalf("new fingerprint %s is not among the findings", fp)
		}

		out = append(out, res.Findings[i])
	}

	return out
}

// TestCompareMarkdownKeysByUnit: a fingerprint found in two units is two
// findings; the New and Severity changed rows show the unit and location of
// the finding the comparison names, keyed by (unit, fingerprint).
func TestCompareMarkdownKeysByUnit(t *testing.T) {
	t.Parallel()

	const fp = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	res := loadResult(t, sampleMarkdownResult)
	app := schema.Finding{RuleID: "SCN-501", Severity: "critical", Unit: "github.com/acme/app", Fingerprint: fp, Location: schema.Location{Path: "app.json", StartLine: 1}}
	other := schema.Finding{RuleID: "SCN-501", Severity: "medium", Unit: "github.com/acme/other", Fingerprint: fp, Location: schema.Location{Path: "other.json", StartLine: 2}}
	res.Findings = append(res.Findings, app, other)
	res.Comparison = json.RawMessage(`{"previous":"last.json","new":["` + fp + `"],"fixed":[],"unchanged":0,` +
		`"changed":[{"unit":"github.com/acme/app","fingerprint":"` + fp + `","from":"high","to":"critical"}]}`)
	doc := []byte(renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}))

	got, err := AddComparison(doc, res, CompareDetail{New: []schema.Finding{other}})
	if err != nil {
		t.Fatalf("AddComparison: %v", err)
	}

	sec := section(t, string(got), "## Changes since last.json")
	newRows, changedRows, ok := strings.Cut(sec, "### Severity changed")
	if !ok {
		t.Fatalf("no Severity changed table:\n%s", sec)
	}

	if !strings.Contains(newRows, "| medium | SCN-501 | github.com/acme/other | other.json:2 |") || strings.Contains(newRows, "app.json") {
		t.Errorf("New row is not the finding of unit other:\n%s", newRows)
	}

	if !strings.Contains(changedRows, "| SCN-501 | github.com/acme/app | app.json:1 | high | critical |") || strings.Contains(changedRows, "other.json") {
		t.Errorf("Severity changed row is not the finding of unit app:\n%s", changedRows)
	}
}

// TestCompareMarkdownNotAssessed: previous findings the run could not assess
// are counted on their own row, never as fixed.
func TestCompareMarkdownNotAssessed(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Comparison = json.RawMessage(`{"previous":"last.json","new":[],"fixed":[],"unchanged":0,"changed":[]}`)
	doc := []byte(renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()}))

	got, err := AddComparison(doc, res, CompareDetail{NotAssessed: 2})
	if err != nil {
		t.Fatalf("AddComparison: %v", err)
	}

	sec := section(t, string(got), "## Changes since last.json")
	if !strings.Contains(sec, "| Fixed | 0 |") || !strings.Contains(sec, "| Not assessed now | 2 |") {
		t.Errorf("section:\n%s", sec)
	}
}

const compareTableGolden = "testdata/compare/table.golden.txt"

// TestCompareTableGolden: the terminal table of a --compare run ends with
// the block "Changes since <previous>": the counts, then one line per new,
// fixed and changed finding; the table before it is unchanged.
func TestCompareTableGolden(t *testing.T) {
	t.Parallel()

	res := loadResult(t, compareResult)
	opts := TableOptions{Width: 100}

	doc, err := RenderTable(res, opts)
	if err != nil {
		t.Fatalf("RenderTable: %v", err)
	}

	got, err := AddComparisonTable(doc, res, CompareDetail{New: newOf(t, res), NotAssessed: 2}, opts)
	if err != nil {
		t.Fatalf("AddComparisonTable: %v", err)
	}

	block, ok := strings.CutPrefix(string(got), string(doc))
	if !ok {
		t.Fatalf("the table before the block changed:\n%s", got)
	}

	checkGolden(t, compareTableGolden, block)

	plain := res
	plain.Comparison = nil

	same, err := AddComparisonTable(doc, plain, CompareDetail{}, opts)
	if err != nil || string(same) != string(doc) {
		t.Errorf("a table without comparison changed: %v", err)
	}

	if got, err := AddComparisonTable(doc, res, CompareDetail{}, opts); !errors.Is(err, ErrInvalid) || got != nil {
		t.Errorf("new findings not given: AddComparisonTable = %q, %v; want nil, ErrInvalid", got, err)
	}
}

// TestCompareTableSanitises: a previous file name is data: control
// characters are not written to the terminal.
func TestCompareTableSanitises(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Comparison = json.RawMessage(`{"previous":"\u001b[31mx.json","new":[],"fixed":[],"unchanged":7,"changed":[]}`)

	got, err := AddComparisonTable(nil, res, CompareDetail{}, TableOptions{})
	if err != nil {
		t.Fatalf("AddComparisonTable: %v", err)
	}

	if strings.ContainsRune(string(got), 0x1b) || !strings.Contains(string(got), "7 unchanged") {
		t.Errorf("block:\n%q", got)
	}
}
