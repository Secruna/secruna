// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestRuleFamilyTable checks the section "Rule families per system" of
// docs/ci/README.md against the rule files and the discovery rows: the status,
// confidence, release and target of every rule of the four families, a rule
// page for each, the cell of every SCN-60x concern, and the files read. A
// missing row or cell fails.
func TestRuleFamilyTable(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	data, err := os.ReadFile(filepath.Join(root, "docs", "ci", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(data), "\n## Rule families per system\n")
	section, _, _ = strings.Cut(section, "\n## ")

	var table [][]string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) != 5 {
			t.Fatalf("table row has %d cells, want 5: %s", len(cells), line)
		}
		table = append(table, cells)
	}
	// The header, the files read, and one row for each of SCN-601 to SCN-609.
	if len(table) != 11 {
		t.Fatalf("table has %d rows, want 11", len(table))
	}

	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile("`([^`]+)`")
	for i, system := range []struct {
		title, family, target string
		rows                  []discover.Row
		others                []string // code spans of the files cell that are no path
	}{
		{"GitLab CI", "62", "gitlab-ci", discover.GitLabCIRows(), []string{"include:", "local:"}},
		{"Azure Pipelines", "63", "azure-pipelines", discover.CIAzureRows(), nil},
		{"Bitbucket Pipelines", "64", "bitbucket-pipelines", discover.BitbucketCIRows(), nil},
		{"CircleCI", "65", "circleci", discover.CircleCIRows(), nil},
	} {
		column := i + 1
		if got := table[0][column]; got != system.title {
			t.Errorf("column %d is %q, want %q", column, got, system.title)
		}

		var files, wantFiles []string
		for _, m := range code.FindAllStringSubmatch(table[1][column], -1) {
			if !slices.Contains(system.others, m[1]) {
				files = append(files, m[1])
			}
		}
		for _, row := range system.rows {
			// ".circleci/**/*.y*ml" is written as the directory ".circleci/".
			dir, _, _ := strings.Cut(row.Path.Linux, "**")
			wantFiles = append(wantFiles, dir)
		}
		slices.Sort(files)
		slices.Sort(wantFiles)
		if wantFiles = slices.Compact(wantFiles); !slices.Equal(files, wantFiles) {
			t.Errorf("%s: files read %v, want the discovery rows %v", system.title, files, wantFiles)
		}

		implemented := map[string]bool{}
		for _, r := range ciFamily(t, set, system.family) {
			implemented[r.ID] = true
			if r.Status != "experimental" || r.Confidence != "low" || r.Release != "scan-0.2" || r.Target != system.target {
				t.Errorf("%s: status %q, confidence %q, release %q, target %q; want experimental, low, scan-0.2, %s",
					r.ID, r.Status, r.Confidence, r.Release, r.Target, system.target)
			}
			if _, err := os.Stat(filepath.Join(root, "docs", "scan", "rules", r.ID+".md")); err != nil {
				t.Errorf("%s has no rule page: %v", r.ID, err)
			}
		}
		for n, row := range table[2:] {
			digit := string(rune('1' + n))
			if mirrored := "(SCN-60" + digit + ")"; !strings.HasSuffix(row[0], mirrored) {
				t.Errorf("row %q does not name %s", row[0], mirrored)
			}
			id := "SCN-" + system.family + digit
			cell := regexp.MustCompile(`^none: ` + id + ` is (unused|reserved)$`)
			if implemented[id] {
				cell = regexp.MustCompile(`^` + id + `(, .+)?$`)
			}
			if !cell.MatchString(row[column]) {
				t.Errorf("%s, SCN-60%s: cell %q, want %s", system.title, digit, row[column], cell)
			}
		}
	}
}
