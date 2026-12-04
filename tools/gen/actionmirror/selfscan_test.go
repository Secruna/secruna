// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

// Execute the actual CI preparation step offline, then compare its action
// and every executable source with the release mirror (only uses refs differ).
func TestSelfScanActionInputs(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ ID, Name, Run, If, Uses string }
		}
	}
	data := readFile(t, filepath.Join(repo, ".github/workflows/ci.yml"))
	if err := yaml.Unmarshal([]byte(data), &workflow); err != nil {
		t.Fatal(err)
	}
	steps := workflow.Jobs["self-scan"].Steps
	preparation := -1
	var script string
	for i, step := range steps {
		if step.ID == "prepare-action-inputs" {
			if step.If != "" || step.Uses != "" || step.Run == "" {
				t.Fatal("preparation must run unconditionally offline")
			}
			preparation, script = i, step.Run
		}
		if strings.Contains(step.Run, "scan . --strict") && (preparation < 0 || preparation >= i) {
			t.Fatal("strict self-scan runs without preparing local action inputs")
		}
	}
	if preparation < 0 {
		t.Fatal("CI has no action input preparation")
	}
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "integrations/scan-action"), os.DirFS(filepath.Join(repo, "integrations/scan-action"))); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", script)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare: %v: %s", err, out)
	}
	prepared, err := readSource(filepath.Join(root, "dist/action-mirror"))
	if err != nil {
		t.Fatal(err)
	}
	release, _ := fakeRelease(t, snapshotVer, false)
	mirror := filepath.Join(t.TempDir(), "mirror")
	if err := Mirror(t.Context(), options(release, mirror), offline(t, errors.New("unsigned snapshot")), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	want, err := readSource(mirror)
	if err != nil {
		t.Fatal(err)
	}
	// The published action pins remote uses; the offline scan keeps the
	// committed references. No step, script or executable mode may differ.
	action := prepared["action.yml"]
	pinned, _, err := pinUses(action.data, testPins())
	if err != nil {
		t.Fatal(err)
	}
	prepared["action.yml"] = file{pinned, action.mode}
	delete(want, sumsName)
	delete(prepared, sumsName)
	if diff := cmp.Diff(want, prepared, cmp.AllowUnexported(file{})); diff != "" {
		t.Errorf("mirror scan inputs (-want +got): %s", diff)
	}
}

// TestReleaseSelfScanActionInputs is the regression for the rehearsal
// self-scan failure (run 47330758849): release.yml's self-scan job scans
// the whole release commit, including the action-mirror job's
// uses: ./dist/action-mirror, but that path does not exist in a plain
// checkout. A strict scan fails closed on an unparsable local action
// (exit 2, zero findings) unless self-scan prepares the same stand-in
// tree ci.yml's self-scan job prepares, before it scans.
func TestReleaseSelfScanActionInputs(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ ID, Name, Run, If, Uses string }
		}
	}
	data := readFile(t, filepath.Join(repo, ".github/workflows/release.yml"))
	if err := yaml.Unmarshal([]byte(data), &workflow); err != nil {
		t.Fatal(err)
	}
	steps := workflow.Jobs["self-scan"].Steps
	preparation := -1
	var script string
	for i, step := range steps {
		if strings.Contains(step.Run, "dist/action-mirror") && strings.Contains(step.Run, "mkdir") {
			preparation, script = i, step.Run
		}
		if strings.Contains(step.Run, "scan . --strict") && (preparation < 0 || preparation >= i) {
			t.Fatal("release self-scan runs the strict scan without preparing local action inputs")
		}
	}
	if preparation < 0 {
		t.Fatal("release self-scan has no action input preparation; uses: ./dist/action-mirror " +
			"(the action-mirror job) cannot be parsed, failing --strict with exit 2")
	}
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "integrations/scan-action"), os.DirFS(filepath.Join(repo, "integrations/scan-action"))); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", script)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "dist/action-mirror/action.yml")); err != nil {
		t.Fatalf("prepared local action is unreadable: %v", err)
	}
}
