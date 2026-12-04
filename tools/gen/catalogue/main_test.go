// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// section is a minimal §5 in the catalogue's form.
const section = "# Catalogue\n\n## 5. Rule summary\n\n" +
	"| ID | Title | Target | Pri | Default severity | ASI | Release |\n" +
	"|---|---|---|---|---|---|---|\n" +
	"| SCN-101 | Repository-committed hooks | claude-code | MUST | high | 05 | S1 |\n" +
	"| SCN-510 | Hidden characters | mcp | SHOULD | high | 01, 04 | S2 |\n" +
	"\nRelease: S1 = Scan v0.1.\n\n## 6. Next\n"

func TestExtract(t *testing.T) {
	t.Parallel()

	got, err := extract([]byte(section))
	if err != nil {
		t.Fatal(err)
	}

	want := "id\ttitle\ttarget\tpriority\tdefault_severity\tasi\trelease\n" +
		"SCN-101\tRepository-committed hooks\tclaude-code\tMUST\thigh\t05\tS1\n" +
		"SCN-510\tHidden characters\tmcp\tSHOULD\thigh\t01, 04\tS2\n"
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Fatal(diff)
	}
}

func TestExtractRefuses(t *testing.T) {
	t.Parallel()

	for name, doc := range map[string]string{
		"no section":       strings.Replace(section, "## 5. Rule summary", "## 5. Summary", 1),
		"other header":     strings.Replace(section, "| Release |", "| Version |", 1),
		"no separator":     strings.Replace(section, "|---|---|---|---|---|---|---|\n", "", 1),
		"no rows":          strings.Replace(strings.Replace(section, "| SCN-101 | Repository-committed hooks | claude-code | MUST | high | 05 | S1 |\n", "", 1), "| SCN-510 | Hidden characters | mcp | SHOULD | high | 01, 04 | S2 |\n", "", 1),
		"short row":        strings.Replace(section, "| 05 | S1 |", "| S1 |", 1),
		"empty cell":       strings.Replace(section, "| 05 |", "|  |", 1),
		"tab in a cell":    strings.Replace(section, "Repository-committed hooks", "Repository\thooks", 1),
		"escaped pipe":     strings.Replace(section, "Repository-committed hooks", `Repository\|hooks`, 1),
		"not an id":        strings.Replace(section, "| SCN-101 |", "| SCN-1 |", 1),
		"table not closed": strings.Replace(section, "| S2 |\n", "| S2", 1),
		"duplicate id":     strings.Replace(section, "| SCN-510 |", "| SCN-101 |", 1),
		"too large":        section + strings.Repeat("x", maxDocSize),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got, err := extract([]byte(doc)); err == nil {
				t.Fatalf("extract accepted it:\n%s", got)
			}
		})
	}
}

// TestCommittedCopyIsCurrent fails when testdata/catalogue/source.md
// §5 and testdata/catalogue/rules.tsv differ.
func TestCommittedCopyIsCurrent(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	if code := run("../../..", []string{"-check"}, io.Discard, &stderr); code != 0 {
		t.Fatalf("run -check = %d: %s", code, stderr.String())
	}
}

// TestCheckCatchesDrift is the negative control of the check: a document
// edited after the copy, or a copy edited by hand, fails it; writing the copy
// again passes it.
func TestCheckCatchesDrift(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	write := func(rel, data string) {
		t.Helper()

		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(rel)), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, rel), []byte(data), 0o600); err != nil { //nolint:gosec // G703: rel is docPath or tsvPath below a temporary root
			t.Fatal(err)
		}
	}
	check := func() int { return run(root, []string{"-check"}, io.Discard, io.Discard) }

	write(docPath, section)

	if code := check(); code != 1 {
		t.Errorf("missing copy: -check = %d, want 1", code)
	}

	if code := run(root, nil, io.Discard, io.Discard); code != 0 {
		t.Fatalf("write = %d", code)
	}

	if code := check(); code != 0 {
		t.Fatalf("fresh copy: -check = %d, want 0", code)
	}

	write(docPath, strings.Replace(section, "| MUST | high |", "| MUST | medium |", 1))

	if code := check(); code != 1 {
		t.Errorf("document severity changed: -check = %d, want 1", code)
	}

	if code := run(root, nil, io.Discard, io.Discard); code != 0 {
		t.Fatalf("write = %d", code)
	}

	copied, err := os.ReadFile(filepath.Join(root, tsvPath))
	if err != nil {
		t.Fatal(err)
	}

	write(tsvPath, strings.Replace(string(copied), "\tmedium\t", "\thigh\t", 1))

	if code := check(); code != 1 {
		t.Errorf("copy severity changed: -check = %d, want 1", code)
	}

	write(docPath, "no section 5")

	if code := check(); code != 2 {
		t.Errorf("unparsable document: -check = %d, want 2", code)
	}

	if code := run(root, []string{"-bogus"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("unknown flag = %d, want 2", code)
	}
}
