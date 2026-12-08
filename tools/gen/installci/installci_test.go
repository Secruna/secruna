// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixtureSums() string {
	var lines []string
	for _, platform := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"} {
		lines = append(lines, strings.Repeat("a", 64)+"  secruna_0.1.0-SNAPSHOT-abc1234_"+platform)
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestVerifiedRender(t *testing.T) {
	for _, tc := range []struct {
		name, sums     string
		reject, bundle bool
	}{
		{"verified", fixtureSums(), false, true},
		{"bad signature", fixtureSums(), true, true},
		{"absent signature", fixtureSums(), false, false},
		{"empty", "", false, true},
		{"duplicate", fixtureSums() + strings.Split(fixtureSums(), "\n")[0] + "\n", false, true},
		{"missing platform", strings.Join(strings.Split(fixtureSums(), "\n")[1:], "\n"), false, true},
		{"shell input", strings.ReplaceAll(fixtureSums(), "abc1234", "$(id)"), false, true},
		{"mixed releases", strings.Replace(fixtureSums(), "abc1234", "def5678", 1), false, true},
		{"oversize", strings.Repeat("x", (1<<20)+1), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, filepath.Join(dir, "checksums.txt"), tc.sums)
			if tc.bundle {
				put(t, filepath.Join(dir, "checksums.txt.sigstore.json"), "fixture bundle")
			}
			verified := false
			verify := func(_ context.Context, sums, bundle, version string) error {
				verified = true
				data, err := os.ReadFile(sums)
				if err != nil {
					return err
				}
				if string(data) != tc.sums || version != "0.1.0-SNAPSHOT-abc1234" {
					return errors.New("unexpected verifier input")
				}
				if _, err := os.Stat(bundle); err != nil {
					return err
				}
				if tc.reject {
					return errors.New("invalid signature")
				}
				return nil
			}
			script, err := render(context.Background(), dir, "../../../integrations/ci", "checksums.txt.sigstore.json", verify)
			if tc.name != "verified" {
				if err == nil {
					t.Fatal("rendered unverified or malformed input")
				}
				if script != "" {
					t.Fatal("refusal left output")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !verified {
				t.Fatal("verification was bypassed")
			}
			for _, line := range strings.Split(strings.TrimSpace(tc.sums), "\n") {
				if strings.Count(script, line) != 1 {
					t.Fatal("archive checksum not embedded exactly once")
				}
			}
			helper, err := os.ReadFile("../../../integrations/ci/secruna-pr-base")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(script, string(helper)) {
				t.Fatal("helper not embedded")
			}
		})
	}
}

func TestCosignFailure(t *testing.T) {
	dir := t.TempDir()
	// The verifier runs an executable, not shell text. No network or clock in this test.
	stub := filepath.Join(dir, "cosign")
	put(t, stub, "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cosignVerifier(stub, "")(context.Background(), "checksums.txt", "bundle", "0.1.0"); err == nil {
		t.Fatal("accepted failed verifier")
	}
}

func TestVerifierArguments(t *testing.T) {
	for _, key := range []string{"", "release/cosign.pub"} {
		t.Run(key, func(t *testing.T) {
			dir := t.TempDir()
			stub, args := filepath.Join(dir, "cosign"), filepath.Join(dir, "args")
			t.Setenv("INSTALLCI_ARGS", args)
			put(t, stub, "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$INSTALLCI_ARGS\"\n")
			if err := os.Chmod(stub, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := cosignVerifier(stub, key)(context.Background(), "checksums.txt", "bundle", "0.1.0"); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(args)
			if err != nil {
				t.Fatal(err)
			}
			// The reusable signing workflow, the calling repository and the tag; never release.yml, which signed before.
			want := "verify-blob\n--bundle\nbundle\n--certificate-identity-regexp\n^https://github\\.com/secruna/release-workflows/\\.github/workflows/build-sign\\.yml@[0-9a-f]{40}$\n" +
				"--certificate-github-workflow-repository\nsecruna/secruna\n--certificate-github-workflow-ref\nrefs/tags/v0.1.0\n" +
				"--certificate-oidc-issuer\nhttps://token.actions.githubusercontent.com\nchecksums.txt\n"
			if strings.Contains(string(got), "release.yml") {
				t.Fatal("the identity of release.yml is still accepted")
			}
			if key != "" {
				want = "verify-blob\n--key\nrelease/cosign.pub\n--signature\nbundle\n--insecure-ignore-tlog=true\nchecksums.txt\n"
			}
			if string(got) != want {
				t.Fatal("incorrect verification arguments")
			}
		})
	}
}

// A dry run prints the script and never creates the release asset; a release run writes the asset.
// Both refuse after a failed verification and leave nothing behind.
func TestDryRunOutput(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		reject, stdout bool
		asset          string
	}{
		{"release asset", nil, false, false, "install-ci.sh"},
		{"dry run", []string{"--dry-run"}, false, true, ""},
		{"dry run to file", []string{"--dry-run", "--out", "rehearsal.sh"}, false, false, "rehearsal.sh"},
		{"private release asset", []string{"--key", "release/cosign.pub"}, false, false, "install-ci.sh"},
		{"release refused", nil, true, false, ""},
		{"dry run refused", []string{"--dry-run"}, true, false, ""},
		{"private dry run refused", []string{"--dry-run", "--key", "release/cosign.pub"}, true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, filepath.Join(dir, "checksums.txt"), fixtureSums())
			put(t, filepath.Join(dir, "checksums.txt.sigstore.json"), "fixture bundle")
			put(t, filepath.Join(dir, "checksums.txt.sig"), "fixture signature")
			args := append([]string{"--release", dir, "--cosign", "pinned-cosign"}, tc.args...)
			for i, arg := range args {
				if arg == "rehearsal.sh" {
					args[i] = filepath.Join(dir, arg)
				}
			}
			var stdout, stderr strings.Builder
			var gotCosign, gotKey string
			code := run(context.Background(), args, "../../../integrations/ci", &stdout, &stderr, func(cosign, key string) verifier {
				gotCosign, gotKey = cosign, key
				return func(context.Context, string, string, string) error {
					if tc.reject {
						return errors.New("invalid signature")
					}
					return nil
				}
			})
			if gotCosign != "pinned-cosign" || (gotKey != "") != strings.Contains(strings.Join(tc.args, " "), "--key") {
				t.Fatal("verifier not built from the flags")
			}
			if tc.reject {
				if code == 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "signature does not verify") {
					t.Fatalf("code %d: rendered after failed verification", code)
				}
			} else if code != 0 {
				t.Fatalf("code %d: %s", code, stderr.String())
			}
			for _, name := range []string{"install-ci.sh", "rehearsal.sh"} {
				_, err := os.Stat(filepath.Join(dir, name))
				if exists := err == nil; exists != (name == tc.asset) {
					t.Fatalf("%s exists=%v", name, exists)
				}
			}
			if tc.stdout != strings.Contains(stdout.String(), strings.Split(fixtureSums(), "\n")[0]) {
				t.Fatal("dry run must print the script, a release run must not")
			}
		})
	}
}
