// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestScanExcludePaths: a path matched by walk.exclude_paths is not walked,
// so its finding is absent, while a path next to it is still scanned
// (scan-engine §2.5 step 4, §13.7).
func TestScanExcludePaths(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	selected := slices.DeleteFunc(slices.Clone(set), func(r *rules.Rule) bool { return r.ID != "SCN-601" })

	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	wf := "on: issue_comment\njobs:\n  audit:\n    permissions: {contents: write}\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
	for _, name := range []string{"kept.yml", "skipped.yml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(wf), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name    string
		exclude []string
		want    []string
	}{
		{"none", nil, []string{".github/workflows/kept.yml", ".github/workflows/skipped.yml"}},
		{"file", []string{".github/workflows/skipped.yml"}, []string{".github/workflows/kept.yml"}},
		{"glob", []string{".github/**"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Rules: selected, ExcludePaths: tc.exclude})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			var got []string
			for _, f := range res.Findings {
				got = append(got, f.Location.Path)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("finding paths = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestScanExcludePathsInvalidGlob: an exclusion the walker cannot compile
// fails the scan with ErrExcludePaths, so that the CLI reports a
// configuration error, and never with an empty matcher.
func TestScanExcludePathsInvalidGlob(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}

	for _, exclude := range [][]string{{"fixtures/{unclosed"}, {"/absolute/**"}, {"testdata/**", "[bad"}} {
		_, err := Scan(t.Context(), Options{Paths: []string{root}, ExcludePaths: exclude})
		if !errors.Is(err, ErrExcludePaths) {
			t.Errorf("exclude %q: err = %v, want ErrExcludePaths", exclude, err)
		}
		if errors.Is(err, ErrUsage) {
			t.Errorf("exclude %q: err = %v is a PATH usage error", exclude, err)
		}
	}
}
