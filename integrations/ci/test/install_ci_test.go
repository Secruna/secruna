// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallCI runs the release installer harness without a listening socket. Run the script
// without an argument for the transfer over local HTTPS.
func TestInstallCI(t *testing.T) {
	run := exec.CommandContext(t.Context(), "bash", "install_ci_test.sh", "shim")
	out, err := run.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("installer harness: %v", err)
	}
	// A status of 0 is not enough: every security case must have run on every platform.
	for _, platform := range []string{"Linux:x86_64", "Linux:aarch64", "Darwin:x86_64", "Darwin:arm64", "MINGW64_NT:AMD64"} {
		for _, name := range []string{"good", "mismatch", "parent", "absolute", "production", "production-unset"} {
			if line := "ok " + platform + " " + name + "\n"; !strings.Contains(string(out), line) {
				t.Errorf("the installer harness did not report %q", strings.TrimSpace(line))
			}
		}
	}
}

// TestInstallTestSwitchStaysInTests keeps the installer's test switch out of the recipes and
// wrappers: with it, SECRUNA_DOWNLOAD_BASE would choose the download host.
func TestInstallTestSwitchStaysInTests(t *testing.T) {
	const name = "SECRUNA_CI_INSTALL_TEST"
	allowed := map[string]string{
		"integrations/ci/install-ci.sh.tmpl": `if [ "${` + name + `:-}" = 1 ] && [ -n "${SECRUNA_DOWNLOAD_BASE:-}" ]; then`,
	}
	root := filepath.Join("..", "..", "..")
	seen := map[string]bool{}
	for _, dir := range []string{"docs/ci", "integrations"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if entry.IsDir() && (rel == "integrations/ci/test" || entry.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			text, err := os.ReadFile(path) //nolint:gosec // G304: a file of this repository.
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(text), "\n") {
				if !strings.Contains(line, name) {
					continue
				}
				seen[rel] = true
				if strings.TrimSpace(line) != allowed[rel] {
					t.Errorf("%s uses the installer's test switch: %s", rel, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range allowed {
		if !seen[rel] {
			t.Errorf("%s no longer names the test switch", rel)
		}
	}
	// The Azure handler passes on listed variables only, so a job variable cannot set the switch.
	handler, err := os.ReadFile(filepath.Join(root, "integrations", "azure-devops", "index.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(handler), "...process.env") || !strings.Contains(string(handler), "passed.filter(") {
		t.Error("integrations/azure-devops/index.js copies the job environment instead of the listed variables")
	}
}
