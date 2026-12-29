// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// weakeningTest runs the end-to-end test of scan-action with the given secruna binary.
func weakeningTest(t *testing.T, root, binary string) (string, error) {
	t.Helper()
	run := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "integrations/scan-action/test/pr_weakening_test.sh"), binary)
	run.Dir = root
	out, err := run.CombinedOutput()
	return string(out), err
}

// TestActionPRWeakening (SEC-16) runs every step of scan-action with the real scanner: a pull request that adds
// a hook and a suppression for it still fails and shows SCN-710, and a privileged trigger is refused. NEGATIVE
// CONTROL: with a binary that reports nothing, the same script fails.
func TestActionPRWeakening(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), filepath.Join(root, "tools/go"), "build", "-trimpath", "-o", binary, "./cmd/secruna")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := weakeningTest(t, root, binary)
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("the end-to-end test of scan-action: %v", err)
	}
	// A status of 0 is not enough: the cases of the requirement must have run.
	for _, name := range []string{
		"head suppression: the last step exits 1",
		"head suppression: SCN-701 is not suppressed",
		"head suppression: SCN-710 is reported",
		"head suppression: the job summary shows SCN-710",
		"head baseline: the last step exits 1",
		"base suppression: the job summary lists the reason",
		"hide.yaml: the last step exits 1",
		"pull_request_target: the last step exits 2",
		"pull_request_target: the documented message",
		"workflow_run: the last step exits 2",
	} {
		if !strings.Contains(out, "ok    "+name+"\n") {
			t.Errorf("the end-to-end test did not report %q", name)
		}
	}

	silent := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(silent, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := weakeningTest(t, root, silent); err == nil {
		t.Errorf("the end-to-end test passes with a binary that reports nothing:\n%s", out)
	}
}
