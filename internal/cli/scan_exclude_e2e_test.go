// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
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
