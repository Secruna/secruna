// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
)

// TestGeneratedPageCurrent: docs/guard/capabilities.md is byte for byte what the generator
// writes from the capability table of internal/guard/compile.
func TestGeneratedPageCurrent(t *testing.T) {
	got, err := page()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../../" + outPath)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Fatalf("regenerate with tools/go run ./tools/gen/capabilities (-want +got):\n%s", diff)
	}
}

// TestPageCoversTheTable: every target, every column, every gap code and every minimum of the
// table appears on the page, and a client whose version is unknown is shown in the lowest column.
func TestPageCoversTheTable(t *testing.T) {
	b, err := page()
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	cols, err := columns()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cols {
		if !strings.Contains(got, "| "+c.Column+" |") && !strings.Contains(got, " "+c.Column+" |") {
			t.Errorf("column %q missing", c.Column)
		}
		for _, g := range c.Gaps {
			if !strings.Contains(got, "`"+g+"`") {
				t.Errorf("gap %q of %q missing", g, c.Column)
			}
		}
	}
	for _, m := range compile.Minimums() {
		if m.Install != "" && !strings.Contains(got, m.Install) {
			t.Errorf("minimum %s of %s missing", m.Install, m.Target)
		}
	}
	unknown, err := compile.Capabilities(compile.TargetClaudeCode, "")
	if err != nil || !strings.Contains(got, unknown.Column) {
		t.Errorf("the column of an unknown Claude Code version (%q, %v) is not on the page", unknown.Column, err)
	}
	if len(cols) != 6 {
		t.Errorf("columns() = %d, want the six columns of the table", len(cols))
	}
}

// TestGapLegend: the page explains every gap code of the table, with the columns that have it, and every code that
// guard status adds from the state of the machine. A code without an explanation stops the generator.
func TestGapLegend(t *testing.T) {
	b, err := page()
	if err != nil {
		t.Fatal(err)
	}
	_, legend, ok := strings.Cut(string(b), "\n## Gap codes\n")
	if !ok {
		t.Fatal("the page has no section Gap codes")
	}
	cols, err := columns()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cols {
		for _, g := range c.Gaps {
			row := regexp.MustCompile("(?m)^\\| `" + g + "` \\| [A-Z][^|]+\\. \\| [^|]*" + regexp.QuoteMeta(c.Column) + "[^|]* \\|$")
			if !row.MatchString(legend) {
				t.Errorf("the legend does not explain %s of %s", g, c.Column)
			}
		}
	}
	status, err := os.ReadFile("../../../internal/guard/doctor/status.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{
		apply.GapDiscarded, apply.GapManagedHooksOnly, apply.GapHooksDisabled, "untested_version", "scan_only",
	} {
		if !strings.Contains(string(status), `"`+g+`"`) {
			t.Errorf("guard status no longer reports %s", g)
		}
		if !regexp.MustCompile("(?m)^\\| `" + g + "` \\| [A-Z][^|]+\\. \\|$").MatchString(legend) {
			t.Errorf("the legend does not explain %s", g)
		}
	}
	if _, err := legendRow("new_code", ""); err == nil {
		t.Error("a gap code without an explanation was accepted")
	}
}

// TestRunReportsTheCause: a failed write returns an error that names the cause, so main can print it.
func TestRunReportsTheCause(t *testing.T) {
	err := run(filepath.Join(t.TempDir(), "missing", "capabilities.md"))
	if err == nil {
		t.Fatal("run wrote into a directory that does not exist")
	}
	if !strings.Contains(err.Error(), "write") {
		t.Errorf("run error %q does not name the failed step", err)
	}
}
