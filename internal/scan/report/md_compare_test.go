// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"os"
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

	got, err := AddComparison([]byte(doc), res)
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

	got, err := AddComparison(doc, res)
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

	tests := map[string]struct {
		doc []byte
		res schema.Result
	}{
		"unknown new finding": {doc, unknown},
		"does not decode":     {doc, garbled},
		"no summary":          {[]byte("# Secruna Scan report\n"), res},
	}

	for name, tc := range tests {
		got, err := AddComparison(tc.doc, tc.res)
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

	got, err := AddComparison(doc, res)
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
