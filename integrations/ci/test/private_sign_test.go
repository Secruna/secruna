// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestPrivateSignPrerequisites requires ordinary test failure, never a skip code,
// when signing cannot be assessed. The isolated PATH cannot invoke real cosign.
func TestPrivateSignPrerequisites(t *testing.T) {
	script, err := os.ReadFile("private_sign_test.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, diagnostic string
	}{
		{"snapshot", "no snapshot directory"},
		{"hash", "neither sha256sum nor shasum is on PATH"},
		{"cosign", "bin/cosign is absent"},
		{"version", "bin/cosign is not v3.1.4"},
		{"checksums", "no checksums.txt"},
		{"strace", "strace is not on PATH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runPrivateSignPrerequisite(t, script, tc.name)
			if code != 1 || !strings.Contains(out, "NOT ASSESSED: "+tc.diagnostic) {
				t.Fatalf("exit %d, want 1 and diagnostic %q; output: %s", code, tc.diagnostic, out)
			}
		})
	}
}

// TestPrivateSignPrerequisitesNegativeControl keeps a broken script that returns
// success for missing evidence, and proves the exit-status assertion detects it.
func TestPrivateSignPrerequisitesNegativeControl(t *testing.T) {
	script, err := os.ReadFile("private_sign_test.sh")
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(script),
		`na() { echo "NOT ASSESSED: $*" >&2; exit 1; }`,
		`na() { echo "NOT ASSESSED: $*" >&2; exit 0; }`, 1)
	if broken == string(script) {
		t.Fatal("negative control did not change the prerequisite failure")
	}
	code, out := runPrivateSignPrerequisite(t, []byte(broken), "snapshot")
	if code != 0 || !strings.Contains(out, "NOT ASSESSED: no snapshot directory") {
		t.Fatalf("negative control did not reach the broken success path: exit %d: %s", code, out)
	}
}

func runPrivateSignPrerequisite(t *testing.T, script []byte, missing string) (int, string) {
	t.Helper()
	root := t.TempDir()
	fixtureRoot, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := fixtureRoot.Close(); err != nil {
			t.Error(err)
		}
	}()
	path := filepath.Join(root, "path")
	for _, dir := range []string{"integrations/ci/test", "bin", "path", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if missing != "snapshot" {
		if err := os.Mkdir(filepath.Join(root, "dist"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"dirname", "mktemp", "rm", "grep"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(path, name)); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := fixtureRoot.WriteFile(name, data, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if missing != "hash" {
		// Only command discovery is expected; hashing would be a test error.
		write("path/sha256sum", []byte("#!/bin/sh\nexit 99\n"))
	}
	if missing == "version" || missing == "checksums" {
		version := "v0.0.0"
		if missing == "checksums" {
			version = "v3.1.4"
		}
		write("bin/cosign", []byte("#!/bin/sh\n[ \"$*\" = version ] || exit 99\nprintf 'GitVersion: "+version+"\\n'\n"))
	}
	write("integrations/ci/test/private_sign_test.sh", script)
	args := []string{filepath.Join(root, "integrations/ci/test/private_sign_test.sh"), filepath.Join(root, "dist")}
	if missing == "strace" {
		args = slices.Insert(args, 1, "--trace")
	}
	cmd := exec.CommandContext(t.Context(), "bash", args...)
	cmd.Env = []string{"PATH=" + path, "TMPDIR=" + filepath.Join(root, "tmp"), "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, string(out)
}
