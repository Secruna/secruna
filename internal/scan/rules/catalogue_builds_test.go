// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/rules"
)

// asiDoc is a §1.2 whose ASI01 row has the given cell.
func asiDoc(cell string) string {
	doc := "\n### 1.2 Names\n\n| ASI01 | Name | " + cell + " |\n"
	for _, id := range []string{"ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI09", "ASI10"} {
		doc += "| " + id + " | Name | **not assessed by Scan v0.1** |\n"
	}

	return doc + "\n## 2. Next\n"
}

// TestCatalogueASICell: a §1.2 cell lists rule ids in full or by number, with
// notes in parentheses anywhere; any other text is an error, so no id is
// dropped silently.
func TestCatalogueASICell(t *testing.T) {
	t.Parallel()

	for cell, want := range map[string][]string{
		"SCN-601, 602":                      {"SCN-601", "SCN-602"},
		"SCN-602, SCN-601":                  {"SCN-601", "SCN-602"},
		"SCN-703 (files only), 704":         {"SCN-703", "SCN-704"},
		"SCN-104 (a, b), SCN-705 (c)":       {"SCN-104", "SCN-705"},
		"**not assessed by Scan v0.1**":     {},
		"not assessed by Scan v0.1 (later)": {},
	} {
		got, err := asiTable(asiDoc(cell))
		if err != nil {
			t.Errorf("%q: %v", cell, err)

			continue
		}

		if diff := cmp.Diff(want, got["ASI01"]); diff != "" {
			t.Errorf("%q (-want +got):\n%s", cell, diff)
		}
	}

	for _, cell := range []string{
		"SCN-601 to 604", "SCN-601; 602", "SCN-601,", "SCN-601, 601", "SCN-60", "none",
		"SCN-601 (open, 602", "(only a note)", "SCN-601, not assessed by Scan v0.1",
	} {
		if got, err := asiTable(asiDoc(cell)); err == nil {
			t.Errorf("%q parsed as %v, want an error", cell, got["ASI01"])
		}
	}

	twice := strings.Replace(asiDoc("SCN-601"), "| ASI02 |", "| ASI01 | Name | SCN-602 |\n| ASI02 |", 1)
	if _, err := asiTable(twice); err == nil {
		t.Error("a §1.2 with two ASI01 rows parsed")
	}
}

// TestCatalogueHeadings is the negative control of headingProblems.
func TestCatalogueHeadings(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(catalogueDoc)
	if err != nil {
		t.Fatal(err)
	}

	doc, rows := string(data), readTSV(t)
	if p := headingProblems(doc, rows); len(p) != 0 {
		t.Fatalf("the catalogue as committed: %v", p)
	}

	const heading = "\n#### SCN-101 — Repository-committed Claude Code hooks\n"

	for name, c := range map[string]struct{ doc, want string }{
		"other title":      {strings.Replace(doc, heading, "\n#### SCN-101 — Hooks\n", 1), "SCN-101"},
		"no heading":       {strings.Replace(doc, heading, "\n", 1), "SCN-101"},
		"heading twice":    {doc + heading, "SCN-101"},
		"heading, no row":  {doc + "\n#### SCN-799 — No row\n", "SCN-799"},
		"heading, no dash": {strings.Replace(doc, heading, "\n#### SCN-101 Repository-committed Claude Code hooks\n", 1), "SCN-101"},
	} {
		if p := headingProblems(c.doc, rows); len(p) == 0 || !strings.HasPrefix(p[0], c.want) {
			t.Errorf("%s: %v, want a problem of %s", name, p, c.want)
		}
	}
}

// TestCatalogueLaterBuilds runs the completeness check as a build of each
// later release would: the rules of that release and of earlier ones are
// active, and only the rows after it are reported as a later release.
func TestCatalogueLaterBuilds(t *testing.T) {
	t.Parallel()

	rows, files := readTSV(t), fileRows(t)

	for _, tc := range []struct{ build, last string }{ // last: a rule of the build's own release
		{"scan-0.2", "SCN-513"},
		{"guard-0.1", "SCN-711"},
	} {
		t.Run(tc.build, func(t *testing.T) {
			t.Parallel()

			var active []catalogueRow

			for _, f := range files {
				in, err := rules.InBuild(f.Release, tc.build)
				if err != nil {
					t.Fatal(err)
				}

				if in {
					active = append(active, f)
				}
			}

			reports := compare(tc.build, rows, active, active, files, allowedPending())
			ok := 0

			for _, r := range reports {
				switch {
				case len(r.Problems) > 0:
					t.Error(r.line())
				case r.InBuild && r.Status == "ok":
					ok++
				case r.InBuild || !strings.HasPrefix(r.Status, "later release"):
					t.Errorf("%s, want ok or a later release", r.line())
				}
			}

			if ok != len(active) {
				t.Errorf("%d rows ok, %d rules active", ok, len(active))
			}

			if err := releaseCheck(tc.build, reports); err != nil {
				t.Error(err)
			}

			// Negative control: the release is not ready without one of its rules.
			less := slices.DeleteFunc(slices.Clone(active), func(r catalogueRow) bool { return r.ID == tc.last })
			if len(less) != len(active)-1 {
				t.Fatalf("%s is not active in a %s build", tc.last, tc.build)
			}

			err := releaseCheck(tc.build, compare(tc.build, rows, less, less, files, allowedPending()))
			if err == nil || !strings.Contains(err.Error(), tc.last) {
				t.Errorf("release check without %s: %v", tc.last, err)
			}
		})
	}

	t.Run("Guard rule in a scan-0.2 build", func(t *testing.T) {
		t.Parallel()

		for _, r := range compare("scan-0.2", rows, files, files, files, allowedPending()) {
			if bad := slices.Contains(r.Problems, "active in a scan-0.2 build"); bad != (r.ID == "SCN-711") {
				t.Error(r.line())
			}
		}
	})

	t.Run("unknown build", func(t *testing.T) {
		t.Parallel()

		for _, r := range compare("scan-9.9", rows, files, files, files, allowedPending()) {
			if len(r.Problems) == 0 {
				t.Errorf("%s passed in an unknown build", r.ID)
			}
		}
	})
}

// TestCatalogueRemovedRule is the negative control for a rule that was merged
// and is gone, or is no longer active: it fails, and is not reported as a rule
// that is not written yet. Only a row whose rule never was merged is pending.
func TestCatalogueRemovedRule(t *testing.T) {
	t.Parallel()

	rows, active, files := readTSV(t), embeddedRows(t), fileRows(t)
	without := func(set []catalogueRow, id string) []catalogueRow {
		return slices.DeleteFunc(slices.Clone(set), func(r catalogueRow) bool { return r.ID == id })
	}
	report := func(rows, active, files []catalogueRow, id string) rowReport {
		reports := compare(buildRelease, rows, active, active, files, allowedPending())

		i := slices.IndexFunc(reports, func(r rowReport) bool { return r.ID == id })
		if i < 0 {
			return rowReport{ID: id, Status: "no report"}
		}

		return reports[i]
	}

	const (
		should = "SCN-108" // a SHOULD rule of this build
		gone   = "the rule was merged and its file is gone"
	)

	fresh := catalogueRow{
		ID: "SCN-199", Title: "New rule", Target: "claude-code", Priority: "SHOULD",
		Severity: "low", ASI: []string{"ASI02"}, Release: "S1",
	}
	written := fresh
	written.Priority, written.Release, written.TP, written.TN = "should", "scan-0.1", 3, 3

	moved := slices.Clone(files)
	moved[slices.IndexFunc(moved, func(r catalogueRow) bool { return r.ID == should })].Release = "scan-0.2"

	withRow, less := append(slices.Clone(rows), fresh), without(active, should)

	for _, c := range []struct {
		name string
		got  rowReport
		want string
	}{
		{"SHOULD rule deleted", report(rows, less, without(files, should), should), gone},
		{"later-release rule deleted", report(rows, active, without(files, "SCN-512"), "SCN-512"), gone},
		{"Guard rule deleted", report(rows, active, without(files, "SCN-711"), "SCN-711"), gone},
		{"row and rule deleted", report(without(rows, should), less, without(files, should), should), "no catalogue row"},
		{"moved to a later release", report(rows, less, moved, should), `release "scan-0.2", catalogue "scan-0.1"`},
		{"file present, not active", report(rows, less, files, should), "not active in a scan-0.1 build"},
		{
			"merged, not on the merged list",
			report(withRow, append(slices.Clone(active), written), append(slices.Clone(files), written), fresh.ID),
			"not on the merged list",
		},
	} {
		if len(c.got.Problems) == 0 || !strings.Contains(c.got.line(), c.want) {
			t.Errorf("%s: got %q, want a failure containing %q", c.name, c.got.line(), c.want)
		}
	}

	if r := report(withRow, active, files, fresh.ID); len(r.Problems) > 0 || !r.Pending || r.Status != "pending (SHOULD)" {
		t.Errorf("a rule not merged yet: got %q, want pending (SHOULD) without failure", r.line())
	}
}
