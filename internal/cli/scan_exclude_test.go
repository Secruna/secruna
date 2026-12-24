// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSelectRulesExcludePaths: selectRules returns walk.exclude_paths of the
// configuration that applies to a repository unit, and none when
// --ignore-repo-config is set or the scope has no repository (root "")
// (scan-engine §2.5 step 4, §13.7).
func TestSelectRulesExcludePaths(t *testing.T) {
	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(repo, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\"testdata/**\"]\n")
	file := filepath.Join(t.TempDir(), "scan.yaml")
	write(file, "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\"fixtures/**\"]\n")

	for _, tc := range []struct {
		name string
		sf   scanFlags
		root string
		want []string
	}{
		{"repository config", scanFlags{}, repo, []string{"testdata/**"}},
		{"ignore-repo-config", scanFlags{ignoreRepoConf: true}, repo, nil},
		{"config file", scanFlags{config: file}, repo, []string{"fixtures/**"}},
		{"config file, ignore-repo-config", scanFlags{config: file, ignoreRepoConf: true}, repo, []string{"fixtures/**"}},
		{"user scope", scanFlags{}, "", nil},
		{"user scope, config file", scanFlags{config: file}, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, _, code := selectRules(t.Context(), &tc.sf, all, tc.root, "", io.Discard)
			if code != ExitOK {
				t.Fatalf("exit %d", code)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("exclude paths = %q, want %q", got, tc.want)
			}
		})
	}
}
