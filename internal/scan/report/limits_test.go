// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// limitsSource is the fixed block "Limits of this scan" (scan-engine §6.2).
const limitsSource = "limits.md"

// limitsPage is the generated page "What Scan cannot see" (NFR-1.6), written
// by tools/gen/ruledocs.
const limitsPage = "../../../docs/scan/limits.md"

func readLimitsSource(t *testing.T) string {
	t.Helper()

	src, err := os.ReadFile(limitsSource)
	if err != nil {
		t.Fatalf("read %s: %v", limitsSource, err)
	}

	if len(src) == 0 || !strings.HasSuffix(string(src), "\n") || strings.HasSuffix(string(src), "\n\n") {
		t.Fatalf("%s must be non-empty and end with exactly one newline", limitsSource)
	}

	return string(src)
}

// TestLimitsEmbedded: the embedded text is the source file, byte for byte.
func TestLimitsEmbedded(t *testing.T) {
	t.Parallel()

	if src := readLimitsSource(t); limitsText != src {
		t.Errorf("embedded limits text differs from %s", limitsSource)
	}
}

// TestLimitsMarkdownGolden (SEC-2): every Markdown report ends with the
// heading "Limits of this scan" followed by the source file byte for byte, so
// that a stated limit cannot be dropped or reworded silently.
func TestLimitsMarkdownGolden(t *testing.T) {
	t.Parallel()

	src := readLimitsSource(t)
	want := "\n## Limits of this scan\n\n" + src
	assessment, _ := withAssessment(t)

	for _, tc := range []struct {
		name   string
		res    schema.Result
		render func(schema.Result, MarkdownOptions) ([]byte, error)
		opts   MarkdownOptions
	}{
		{"no generation time", loadResult(t, sampleMarkdownResult), RenderMarkdown, MarkdownOptions{}},
		{"generation time", loadResult(t, sampleMarkdownResult), RenderMarkdown, MarkdownOptions{GeneratedAt: generatedAt()}},
		{"assessment", assessment, RenderMarkdownWithAssessment, MarkdownOptions{}},
		{"assessment generation time", assessment, RenderMarkdownWithAssessment, MarkdownOptions{GeneratedAt: generatedAt()}},
		{"assessment absent", loadResult(t, sampleMarkdownResult), RenderMarkdownWithAssessment, MarkdownOptions{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := tc.render(tc.res, tc.opts)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			got := string(out)
			if !strings.HasSuffix(got, want) {
				t.Errorf("the Markdown report does not end with the limits block of %s byte for byte", limitsSource)
			}

			if strings.Count(got, "## Limits of this scan") != 1 {
				t.Errorf("the Markdown report has %d limits headings, want 1", strings.Count(got, "## Limits of this scan"))
			}
		})
	}
}

// TestLimitsDocsPage (NFR-1.6, SEC-2): the page "What Scan cannot see" holds
// the source file byte for byte under its own heading.
func TestLimitsDocsPage(t *testing.T) {
	t.Parallel()

	src := readLimitsSource(t)

	page, err := os.ReadFile(limitsPage)
	if err != nil {
		t.Fatalf("read %s: %v (run make gen-docs)", limitsPage, err)
	}

	got := section(t, string(page), "## Limits of this scan")
	want := "\n<!-- claims:quote -->\n" + src
	if got != want {
		t.Errorf("%s does not hold %s byte for byte under its heading:\n%s", limitsPage, limitsSource, got)
	}
	if strings.Count(string(page), "\n## Limits of this scan\n") != 1 {
		t.Error("the limits page must have exactly one limits section")
	}
}
