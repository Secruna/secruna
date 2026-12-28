//go:build integration

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package installmatrix

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSnapshotSignature runs the signing commands of a snapshot cell with the
// pinned bin/cosign, the real installer generator and a throwaway key, without
// a transparency log: the signed install-ci.sh verifies with the command of the
// cell, and a changed install-ci.sh and a changed checksums.txt are refused.
func TestSnapshotSignature(t *testing.T) {
	t.Parallel()

	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}

	cosign := filepath.Join(root, "bin", "cosign")
	if _, err := os.Stat(cosign); err != nil {
		t.Fatalf("pinned bin/cosign is required: %v", err)
	}

	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}

	const keys = `(cd "$RUNNER_TEMP" && COSIGN_PASSWORD='' "$QS_COSIGN" generate-key-pair)`

	_, signing, found := strings.Cut(stepScript(t, "cell", "Harness: build the snapshot"), keys)
	if !found {
		t.Fatal("the snapshot step does not make a throwaway key")
	}

	temp, env := newCell(t, goodBinary)
	serve := filepath.Join(temp, "serve")

	var sums strings.Builder
	for _, target := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"} {
		sums.WriteString(sha256Hex(target) + "  secruna_" + releaseVersion + "_" + target + "\n")
	}

	write(t, filepath.Join(serve, "checksums.txt"), sums.String(), 0o600)
	// tools/go looks up go on PATH: with the PATH of the cell it would find this double again.
	write(t, filepath.Join(temp, "fake", "go"), "#!/bin/sh\nPATH='"+filepath.Dir(goTool)+":/usr/bin:/bin' exec '"+root+"/tools/go' \"$@\"\n", 0o700)

	env = append(env, "QS_MODE=snapshot", "QS_COSIGN="+cosign, "ROOT="+root, "TMPDIR="+temp)

	functions := stepScript(t, "cell", "The quick start, as functions")
	if out, err := runScript(t, functions+"\ncd \"$ROOT\"\n"+keys+signing+"\n. \"$RUNNER_TEMP/qs.sh\"\nverify_installer \"$QS_SERVE\"\n", env); err != nil {
		t.Fatalf("sign and verify: %v\n%s", err, out)
	}

	installer := filepath.Join(serve, "install-ci.sh")
	write(t, installer, read(t, installer)+"echo changed\n", 0o600)

	if out, err := runScript(t, ". \"$RUNNER_TEMP/qs.sh\"\nverify_installer \"$QS_SERVE\"\n", env); err == nil {
		t.Fatalf("a changed install-ci.sh verified\n%s", out)
	}

	write(t, filepath.Join(serve, "checksums.txt"), strings.Replace(sums.String(), sha256Hex("windows_amd64.zip"), sha256Hex("changed"), 1), 0o600)

	out, err := runScript(t, `cd "$ROOT"; go run ./tools/gen/installci --release "$QS_SERVE" --cosign "$QS_COSIGN" --key "$RUNNER_TEMP/cosign.pub" --out "$RUNNER_TEMP/changed.sh"`, env)
	if err == nil || !strings.Contains(out, "signature does not verify") {
		t.Fatalf("err = %v, want a refusal of the changed checksums.txt\n%s", err, out)
	}
}
