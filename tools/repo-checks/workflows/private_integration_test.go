//go:build integration

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPrivateSigningDryRun executes the workflow's actual signing and tamper
// checks on a fixture archive. The full five-platform build and syft run live
// in private-self-test; this local integration test requires pinned bin/cosign.
func TestPrivateSigningDryRun(t *testing.T) {
	cosign, err := filepath.Abs("../../../bin/cosign")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cosign); err != nil {
		t.Fatal("pinned bin/cosign is required for the private signing integration test")
	}
	w := releaseModeWorkflow(t)
	script := ""
	for _, step := range w.Jobs["private-self-test"].Steps {
		if step.ID == "dry-run" {
			start := strings.Index(step.Run, `mkdir -p "$RUNNER_TEMP/private-signing"`)
			if start < 0 {
				t.Fatal("missing isolated key generation")
			}
			script = step.Run[start:]
		}
	}
	if script == "" {
		t.Fatal("missing private dry run")
	}
	dir := t.TempDir()
	for _, sub := range []string{"bin", "dist/release", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(cosign, filepath.Join(dir, "bin/cosign")); err != nil {
		t.Fatal(err)
	}
	fixture := `printf 'acme fixture\n' > payload
 tar -czf dist/release/secruna_fixture.tar.gz payload
 cd dist/release
 sha256sum secruna_fixture.tar.gz > checksums.txt
 cd ../..
 `
	cmd := exec.CommandContext(t.Context(), "bash", "-euc", fixture+script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "COSIGN_PASSWORD=", "RUNNER_TEMP=" + filepath.Join(dir, "tmp"), "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("private signing dry run: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "changed checksums refused") {
		t.Fatalf("missing verification result: %s", out)
	}
	t.Log("private fixture archive: checksum and signature verified; changed checksums refused")
}
