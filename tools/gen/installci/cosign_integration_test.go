//go:build integration

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRealCosign renders from checksums signed with a throw-away key and the pinned bin/cosign, and
// refuses changed checksums and an unrelated key. The keyless mode needs Sigstore and is not run here.
func TestRealCosign(t *testing.T) {
	cosign, err := filepath.Abs("../../../bin/cosign")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cosign); err != nil {
		t.Fatal("pinned bin/cosign is required for the signature test")
	}
	dir := t.TempDir()
	sums := filepath.Join(dir, "checksums.txt")
	put(t, sums, fixtureSums())
	// A closed proxy: signing and verification with a key contact no host.
	env := append(os.Environ(), "COSIGN_PASSWORD=", "HOME="+dir, "HTTPS_PROXY=http://127.0.0.1:9", "HTTP_PROXY=http://127.0.0.1:9", "NO_PROXY=")
	for _, args := range [][]string{
		{"generate-key-pair", "--output-key-prefix", filepath.Join(dir, "release")},
		{"generate-key-pair", "--output-key-prefix", filepath.Join(dir, "other")},
		{
			"sign-blob", "--yes", "--key", filepath.Join(dir, "release.key"), "--tlog-upload=false", "--use-signing-config=false",
			"--new-bundle-format=false", "--output-signature", sums + ".sig", sums,
		},
	} {
		cmd := exec.CommandContext(t.Context(), cosign, args...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cosign %s: %v\n%s", args[0], err, out)
		}
	}
	for _, tc := range []struct {
		name, sums, key string
		refused         bool
	}{
		{"signed checksums", fixtureSums(), "release.pub", false},
		{"changed checksums", strings.Replace(fixtureSums(), "a", "b", 1), "release.pub", true},
		{"unrelated key", fixtureSums(), "other.pub", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			put(t, sums, tc.sums)
			var stdout, stderr strings.Builder
			args := []string{"--dry-run", "--release", dir, "--cosign", cosign, "--key", filepath.Join(dir, tc.key)}
			code := run(context.Background(), args, "../../../integrations/ci", &stdout, &stderr, cosignVerifier)
			if !tc.refused {
				if code != 0 || !strings.Contains(stdout.String(), strings.Split(tc.sums, "\n")[0]) {
					t.Fatalf("code %d: %s", code, stderr.String())
				}
				return
			}
			if code == 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "signature does not verify") {
				t.Fatalf("code %d: rendered from checksums that do not verify: %s", code, stderr.String())
			}
		})
	}
}
