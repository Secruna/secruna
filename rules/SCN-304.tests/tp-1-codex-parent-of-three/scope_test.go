// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package scope_test checks SCN-304 per scan scope on a real home directory
// (scan-engine §4.2 and §4.9).
package scope_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules"
)

// TestScopeOfTrustedParent scans a home directory that trusts the parent of
// three clones. A run without the user scope reports the rule as not
// assessed instead of clean; a run with it reports the parent with its count.
// The trusted path is one of the host, so on Windows it is a drive path. An
// injected user environment is never probed for work trees, so the home
// directory is set through the environment of the process.
func TestScopeOfTrustedParent(t *testing.T) {
	var catalogue rules.Catalogue
	set, err := catalogue.Rules()
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-304" })
	if at < 0 {
		t.Fatal("SCN-304 missing")
	}
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// The variables that move a client's configuration out of the home directory.
	for _, name := range []string{
		"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA",
	} {
		t.Setenv(name, "") // restores the value after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}

	parent := filepath.Join(home, "src")
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, clone := range []string{"app-a", "app-b", "app-c"} {
		write(filepath.Join(parent, clone, ".git", "HEAD"), "ref: refs/heads/main\n")
	}
	write(filepath.Join(home, ".codex", "config.toml"), "[projects."+strconv.Quote(parent)+"]\ntrust_level = \"trusted\"\n")

	finding := []string{"medium multi_repo_parent 3"}
	skipped := []string{"scope_not_scanned"}
	for _, tc := range []struct {
		scope                 string
		findings, notAssessed []string
	}{
		{"repo", nil, skipped},
		{"user", finding, nil},
		{"all", finding, nil},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			opts := engine.Options{Scope: tc.scope, Home: home, Rules: []*rules.Rule{set[at]}}
			if tc.scope != "user" {
				opts.Paths = []string{filepath.Join(parent, "app-a")}
			}
			result, err := engine.Scan(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			var findings, notAssessed []string
			for _, f := range result.Findings {
				var ev struct {
					PathKind  string      `json:"path_kind"`
					WorkTrees json.Number `json:"work_trees_found"`
				}
				data, err := json.Marshal(f.Evidence)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &ev); err != nil {
					t.Fatal(err)
				}
				findings = append(findings, f.Severity+" "+ev.PathKind+" "+ev.WorkTrees.String())
			}
			for _, n := range result.NotAssessed {
				if n.RuleID == "SCN-304" {
					notAssessed = append(notAssessed, n.Reason)
				}
			}
			if d := cmp.Diff(tc.findings, findings); d != "" {
				t.Errorf("findings (-want +got):\n%s", d)
			}
			if d := cmp.Diff(tc.notAssessed, notAssessed); d != "" {
				t.Errorf("not_assessed (-want +got):\n%s", d)
			}
		})
	}
}
