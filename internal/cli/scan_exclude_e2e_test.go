// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestScanExcludePathsEndToEnd: the built binary does not walk a path that
// walk.exclude_paths of the repository configuration or of --config FILE
// excludes, and walks it again under --ignore-repo-config
// (scan-engine §2.5 step 4).
func TestScanExcludePathsEndToEnd(t *testing.T) {
	bin := buildBinary(t)
	tr := makeFlagTrees(t)
	cfg := "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\"" + wantPath + "\"]\n"
	writeFile(t, filepath.Join(tr.skeleton, ".secruna", "scan.yaml"), cfg)
	file := filepath.Join(tr.work, "exclude.yaml")
	writeFile(t, file, cfg)

	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		findings int
	}{
		{"repository config", nil, 0, 0},
		{"ignore-repo-config", []string{"--ignore-repo-config"}, 1, 1},
		{"config file", []string{"--ignore-repo-config", "--config", file}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runBinary(t, bin, tr.work, append([]string{"scan", tr.skeleton, "--output", "json"}, tc.args...)...)
			wantCode(t, got, tc.code)
			if r := decodeFlags(t, got.stdout); len(r.Findings) != tc.findings {
				t.Errorf("findings %+v, want %d", r.Findings, tc.findings)
			}
		})
	}
}

// TestScanExcludePathsInvalidGlob: an exclusion the walker cannot compile is
// a configuration error (exit 2, no report), not an internal error, and the
// message does not echo the pattern.
func TestScanExcludePathsInvalidGlob(t *testing.T) {
	bin := buildBinary(t)
	tr := makeFlagTrees(t)
	const pattern = "fixtures/{unclosed"
	writeFile(t, filepath.Join(tr.skeleton, ".secruna", "scan.yaml"),
		"schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\""+pattern+"\"]\n")

	got := runBinary(t, bin, tr.work, "scan", tr.skeleton, "--output", "json")
	wantCode(t, got, 2)
	if got.stdout != "" {
		t.Errorf("stdout = %q, want no report", got.stdout)
	}
	if !strings.Contains(got.stderr, "invalid scan configuration: walk.exclude_paths") {
		t.Errorf("stderr = %q, want the invalid configuration message", got.stderr)
	}
	if strings.Contains(got.stderr, pattern) {
		t.Errorf("stderr echoes the pattern: %q", got.stderr)
	}
}
