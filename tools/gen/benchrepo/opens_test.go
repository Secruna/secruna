// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
)

// expectedOpens lists the files the walk reads: every candidate it read, and
// the two lower-precedence CODEOWNERS rows, which the walk reads as rows of
// the table and drops afterwards by the first-found rule (§2.2.5).
func expectedOpens(result discover.WalkResult) []string {
	want := []string{"CODEOWNERS", "docs/CODEOWNERS"}
	for _, f := range result.Files {
		if !f.Unread && f.Refused != discover.DiagFileTooLarge {
			want = append(want, f.Path)
		}
	}
	return want
}

func assertCandidateOpens(t *testing.T, dir string, result discover.WalkResult) {
	t.Helper()
	want := expectedOpens(result)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Clean(filepath.Join(cwd, "../../.."))
	// A test-only overlay gives the probe access to discovery's private
	// counting filesystem without adding a production API or editing that package.
	overlay := map[string]map[string]string{"Replace": {
		filepath.Join(repo, "internal/scan/discover/benchrepo_probe_test.go"): filepath.Join(cwd, "testdata/opens_test.go"),
	}}
	tmp := t.TempDir()
	writeJSON := func(name string, value any) string {
		t.Helper()
		data, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		p := filepath.Join(tmp, name)
		if writeErr := os.WriteFile(p, data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		return p
	}
	overlayPath := writeJSON("overlay.json", overlay)
	wantPath := writeJSON("opens.json", want)
	// Resolve Go through PATH and inherit the pinned GOTOOLCHAIN and module/cache
	// settings. LookPath also resolves the executable extension on Windows.
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("locate Go for candidate-open probe: %v", err)
	}
	for _, extra := range []bool{true, false} {
		name := "candidates_only"
		if extra {
			name = "reject_extra_open"
		}
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), goPath,
				"test", "-race", "-count=1", "-overlay", overlayPath,
				"./internal/scan/discover", "-run", "^TestBenchrepoOpenProbe$", "-v")
			cmd.Dir = repo
			cmd.Env = append(os.Environ(), "SECRUNA_BENCH_ROOT="+dir, "SECRUNA_BENCH_OPENS="+wantPath, "SECRUNA_BENCH_EXTRA="+name)
			output, runErr := cmd.CombinedOutput()
			if extra {
				if runErr == nil || !strings.Contains(string(output), "opened files mismatch") {
					t.Fatalf("extra-open control must fail at the open assertion: %v\n%s", runErr, output)
				}
				t.Logf("extra non-candidate open rejected by the open assertion:\n%s", output)
				return
			}
			if runErr != nil {
				t.Fatalf("candidate-open probe: %v\n%s", runErr, output)
			}
			t.Log(string(output))
		})
	}
}
