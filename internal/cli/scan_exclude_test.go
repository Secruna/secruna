// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/config"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestSelectRulesExcludePaths: selectRules returns the walk settings of the
// configuration that applies to a repository unit, and none when
// --ignore-repo-config is set or the scope has no repository (root "")
// (scan-engine §2.5 steps 4 and 7, §13.7).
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
	write(filepath.Join(repo, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\"testdata/**\"]\n  max_file_bytes: 2048\n")
	file := filepath.Join(t.TempDir(), "scan.yaml")
	write(file, "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\"fixtures/**\"]\n  max_file_bytes: 4096\n")

	repoWalk := config.Walk{ExcludePaths: []string{"testdata/**"}, MaxFileBytes: 2048}
	fileWalk := config.Walk{ExcludePaths: []string{"fixtures/**"}, MaxFileBytes: 4096}

	for _, tc := range []struct {
		name string
		sf   scanFlags
		root string
		want config.Walk
	}{
		{"repository config", scanFlags{}, repo, repoWalk},
		{"ignore-repo-config", scanFlags{ignoreRepoConf: true}, repo, config.Walk{}},
		{"config file", scanFlags{config: file}, repo, fileWalk},
		{"config file, ignore-repo-config", scanFlags{config: file, ignoreRepoConf: true}, repo, fileWalk},
		{"user scope", scanFlags{}, "", config.Walk{}},
		{"user scope, config file", scanFlags{config: file}, "", config.Walk{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, code := selectRules(t.Context(), &tc.sf, all, tc.root, "", io.Discard)
			if code != ExitOK {
				t.Fatalf("exit %d", code)
			}
			if diff := cmp.Diff(tc.want, got.walk); diff != "" {
				t.Errorf("walk settings (-want +got):\n%s", diff)
			}
		})
	}
}
