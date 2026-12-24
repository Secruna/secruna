//go:build integration

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func assertKeysRemoved(t *testing.T, runnerTemp, workDir string) {
	t.Helper()
	for _, gone := range []string{
		filepath.Join(runnerTemp, "private-signing/cosign.key"),
		filepath.Join(runnerTemp, "private-signing/cosign.pub"),
		filepath.Join(workDir, "release/cosign.pub"),
	} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("key material left behind: %s", gone)
		}
	}
}

// recordCosign writes a bin/cosign that runs the pinned binary and records the
// payload and the result of every verify-blob. It returns the path of the record.
func recordCosign(t *testing.T, cosign, binDir string) string {
	t.Helper()
	record := filepath.Join(t.TempDir(), "verifications")
	shim := fmt.Sprintf(`#!/bin/sh
result=accepted status=0
%q "$@" || { status=$?; result=refused; }
if [ "$1" = verify-blob ]; then
	for payload; do :; done
	printf '%%s %%s\n' "${payload##*/}" "$result" >> %q
fi
exit "$status"
`, cosign, record)
	if err := os.WriteFile(filepath.Join(binDir, "cosign"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	return record
}

// assertVerifications requires both checks of the dry run: the signed checksums
// are accepted, then the changed ones are refused. The script's last line is
// printed whether or not the checks ran, so it is no evidence.
func assertVerifications(t *testing.T, record string) {
	t.Helper()
	got, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("no signature was verified: %v", err)
	}
	if want := "checksums.txt accepted\nchanged-checksums.txt refused\n"; string(got) != want {
		t.Fatalf("verifications = %q, want %q", got, want)
	}
}

func dryRunStepScript(t *testing.T) string {
	t.Helper()
	for _, step := range releaseModeWorkflow(t).Jobs["private-self-test"].Steps {
		if step.ID == "dry-run" {
			return step.Run
		}
	}
	t.Fatal("missing dry-run step in private-self-test")
	return ""
}

// TestPrivateSigningDryRun executes the workflow's actual signing, checksum
// verification, tamper refusal and throw-away key cleanup across all five
// platform archive entries using the pinned bin/cosign binary.
func TestPrivateSigningDryRun(t *testing.T) {
	cosign, err := filepath.Abs("../../../bin/cosign")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cosign); err != nil {
		t.Fatal("pinned bin/cosign is required for the private signing integration test")
	}
	full := dryRunStepScript(t)
	start := strings.Index(full, `mkdir -p "$RUNNER_TEMP/private-signing"`)
	if start < 0 {
		t.Fatal("missing isolated key generation")
	}
	dir := t.TempDir()
	for _, sub := range []string{"bin", "dist/release", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	record := recordCosign(t, cosign, filepath.Join(dir, "bin"))
	fixture := "for target in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do printf 'acme %s\\n' \"$target\" > \"p_$target\" && tar -czf \"dist/release/secruna_0.1.0_${target}.tar.gz\" \"p_$target\"; done\nprintf 'acme windows\\n' > p_win && tar -czf dist/release/secruna_0.1.0_windows_amd64.zip p_win\n(cd dist/release && sha256sum secruna_0.1.0_*.tar.gz secruna_0.1.0_*.zip > checksums.txt)\n"
	cmd := exec.CommandContext(t.Context(), "bash", "-euc", fixture+full[start:])
	cmd.Dir = dir
	// macOS keeps sha256sum in /sbin.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/sbin:/usr/local/bin:/opt/homebrew/bin", "COSIGN_PASSWORD=", "RUNNER_TEMP=" + filepath.Join(dir, "tmp"), "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("private signing dry run: %v\n%s", err, out)
	}
	assertVerifications(t, record)
	assertKeysRemoved(t, filepath.Join(dir, "tmp"), dir)
}

// TestPrivateFullArtefactsDryRun runs the private-self-test archive build,
// SPDX SBOM generation, throw-away key signing, verification and tamper checks
// using the pinned bin/goreleaser, bin/syft and bin/cosign binaries.
func TestPrivateFullArtefactsDryRun(t *testing.T) {
	repoRoot, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"goreleaser", "cosign", "syft"} {
		if _, err := os.Stat(filepath.Join(repoRoot, "bin", name)); err != nil {
			t.Fatalf("pinned bin/%s is required for the full private artefacts integration test", name)
		}
	}
	localScript := strings.NewReplacer(
		`make tools TOOLS="goreleaser cosign syft"`, ":",
		"bin/goreleaser release --clean --skip=publish,docker,announce,sign,sbom",
		"bin/goreleaser release --snapshot --clean --skip=publish,docker,announce,sign,sbom",
		`printf '%s\n' "$REBUILD_SUMS" > "$RUNNER_TEMP/rebuild-sums.txt"`,
		`cp dist/release/checksums-unsigned.txt "$RUNNER_TEMP/rebuild-sums.txt"`,
	).Replace(dryRunStepScript(t))

	runnerTemp := t.TempDir()
	cloneDir := filepath.Join(runnerTemp, "private-dry-run")
	if out, err := exec.CommandContext(t.Context(), "git", "clone", "--no-hardlinks", repoRoot, cloneDir).CombinedOutput(); err != nil {
		t.Fatalf("clone repo: %v\n%s", err, out)
	}
	binDir := filepath.Join(cloneDir, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"goreleaser", "syft"} {
		if err := os.Symlink(filepath.Join(repoRoot, "bin", name), filepath.Join(binDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	record := recordCosign(t, filepath.Join(repoRoot, "bin/cosign"), binDir)
	cmd := exec.CommandContext(t.Context(), "bash", "-euc", localScript)
	cmd.Dir = cloneDir
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=", "SYFT_CHECK_FOR_APP_UPDATE=false", "RUNNER_TEMP="+runnerTemp)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("full private artefacts dry run: err=%v\n%s", err, out)
	}
	assertVerifications(t, record)
	if matches, err := filepath.Glob(filepath.Join(cloneDir, "dist/release/secruna_*.spdx.json")); err != nil || len(matches) != 5 {
		t.Fatalf("expected 5 SPDX SBOMs, got %d (err=%v)", len(matches), err)
	}
	assertKeysRemoved(t, runnerTemp, cloneDir)
}
