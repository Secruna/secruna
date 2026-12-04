// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func fixture(t *testing.T) (string, verifier) {
	t.Helper()
	dir := t.TempDir()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	verify := func(_ context.Context, payload, signature, tag string) error {
		data, err := os.ReadFile(payload)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(signature)
		if err != nil {
			return err
		}
		if tag != "v0.2.0" || !ed25519.Verify(key.Public().(ed25519.PublicKey), data, sig) {
			return errors.New("signature refused")
		}
		return nil
	}
	sums := ""
	for _, platform := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"} {
		sums += strings.Repeat("a", 64) + "  secruna_0.2.0_" + platform + "\n"
	}
	for name, data := range map[string]string{"checksums.txt": sums, "ciwrappers.json": `{"version":"0.2.0","image":"ghcr.io/secruna/secruna-ci@sha256:` + strings.Repeat("b", 64) + `"}`} {
		write(t, filepath.Join(dir, name), []byte(data))
		write(t, filepath.Join(dir, name+".sigstore.json"), ed25519.Sign(key, []byte(data)))
	}
	return dir, verify
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(filepath.Base(path), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifiedTrees(t *testing.T) {
	dir, verify := fixture(t)
	out := filepath.Join(t.TempDir(), "trees")
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"gitlab-component/templates/scan.yml", "bitbucket-pipe/Dockerfile", "circleci-orb/src/executors/default.yml", "circleci-orb/src/commands/scan.yml", "azure-devops/release.json"} {
		data, err := os.ReadFile(filepath.Join(out, path))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "@@") {
			t.Fatalf("unfilled marker in %s", path)
		}
		expected := "0.2.0"
		if !strings.Contains(path, "azure") && !strings.Contains(path, "commands") {
			expected = "ghcr.io/secruna/secruna-ci@sha256:" + strings.Repeat("b", 64)
		}
		if !strings.Contains(string(data), expected) {
			t.Fatalf("missing pin in %s", path)
		}
	}
	data, err := os.ReadFile(filepath.Join(out, "azure-devops/release.json"))
	if err != nil {
		t.Fatal(err)
	}
	var azure struct{ Version, Checksums string }
	if err := json.Unmarshal(data, &azure); err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(strings.TrimSpace(azure.Checksums), "\n")) != 4 || strings.Contains(azure.Checksums, "windows") {
		t.Fatal("Azure must receive four supported archive checksums")
	}
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err == nil {
		t.Fatal("overwrote previous tree")
	}
}

func TestRefusesUnverifiedInputs(t *testing.T) {
	for _, name := range []string{"missing sums", "missing signature", "bad signature", "changed sums", "changed image", "wrong release", "oversized", "missing image signature", "unknown metadata", "mixed archives"} {
		t.Run(name, func(t *testing.T) {
			dir, verify := fixture(t)
			tag := "v0.2.0"
			switch name {
			case "missing sums":
				if err := os.Remove(filepath.Join(dir, "checksums.txt")); err != nil {
					t.Fatal(err)
				}
			case "missing signature":
				if err := os.Remove(filepath.Join(dir, "checksums.txt.sigstore.json")); err != nil {
					t.Fatal(err)
				}
			case "bad signature":
				write(t, filepath.Join(dir, "checksums.txt.sigstore.json"), []byte("invalid"))
			case "changed sums":
				write(t, filepath.Join(dir, "checksums.txt"), []byte("changed"))
			case "changed image":
				write(t, filepath.Join(dir, "ciwrappers.json"), []byte(`{"version":"0.2.0","image":"changed"}`))
			case "wrong release":
				tag = "v0.3.0"
			case "oversized":
				write(t, filepath.Join(dir, "checksums.txt"), make([]byte, (1<<20)+1))
			case "missing image signature":
				if err := os.Remove(filepath.Join(dir, "ciwrappers.json.sigstore.json")); err != nil {
					t.Fatal(err)
				}
			case "unknown metadata":
				write(t, filepath.Join(dir, "ciwrappers.json"), []byte(`{}`))
				verify = func(context.Context, string, string, string) error { return nil }
			case "mixed archives":
				data, err := os.ReadFile(filepath.Join(dir, "checksums.txt"))
				if err != nil {
					t.Fatal(err)
				}
				write(t, filepath.Join(dir, "checksums.txt"), []byte(strings.Replace(string(data), "0.2.0", "0.3.0", 1)))
				verify = func(context.Context, string, string, string) error { return nil }
			}
			out := filepath.Join(t.TempDir(), "trees")
			if err := render(t.Context(), dir, "../../../integrations", out, tag, ".sigstore.json", verify); err == nil {
				t.Fatal("accepted invalid release")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("invalid release left output")
			}
		})
	}
}

func TestVerificationPolicy(t *testing.T) {
	args := verificationArgs("sums", "bundle", "v0.2.0", "")
	joined := strings.Join(args, " ")
	for _, want := range []string{"--certificate-identity https://github.com/secruna/secruna/.github/workflows/release.yml@refs/tags/v0.2.0", "--certificate-oidc-issuer https://token.actions.githubusercontent.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s", want)
		}
	}
	if strings.Contains(joined, "--key") || strings.Contains(joined, "regexp") {
		t.Fatal("production policy broadened")
	}
	snapshot := strings.Join(verificationArgs("sums", "signature", "v0.2.0", "throw-away.pub"), " ")
	if !strings.Contains(snapshot, "--key throw-away.pub") || !strings.Contains(snapshot, "--insecure-ignore-tlog=true") || strings.Contains(snapshot, "certificate-identity") {
		t.Fatal("snapshot policy mixed with production")
	}
}

func TestPackedOrb(t *testing.T) {
	dir, verify := fixture(t)
	out := filepath.Join(t.TempDir(), "trees")
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err != nil {
		t.Fatal(err)
	}
	packed, err := os.ReadFile(filepath.Join(out, "circleci-orb/orb.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var orb struct {
		Commands map[string]struct {
			Steps []struct{ Run struct{ Command string } }
		}
		Executors map[string]struct{ Docker []struct{ Image string } }
		Jobs      map[string]struct{ Executor string }
	}
	if err := yaml.Unmarshal(packed, &orb); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../../../integrations/circleci-orb/src/scripts/scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	if got := orb.Commands["scan"].Steps[0].Run.Command; got != string(source) {
		t.Fatal("packed script differs from source")
	}
	if got := orb.Executors["default"].Docker[0].Image; got != "ghcr.io/secruna/secruna-ci@sha256:"+strings.Repeat("b", 64) {
		t.Fatal("packed executor pin differs")
	}
	if orb.Jobs["scan"].Executor != "default" {
		t.Fatal("packed job missing executor")
	}
}

func TestSnapshotCannotBeMistakenForProduction(t *testing.T) {
	dir, verify := fixture(t)
	for _, name := range []string{"checksums.txt", "ciwrappers.json"} {
		if err := os.Rename(filepath.Join(dir, name+".sigstore.json"), filepath.Join(dir, name+".sig")); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "trees")
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err == nil {
		t.Fatal("production fell back to snapshot signatures")
	}
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sig", verify); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "SNAPSHOT-ONLY.txt")); err != nil {
		t.Fatal("missing rehearsal marker")
	}
}

func TestAllArchivePins(t *testing.T) {
	dir, _ := fixture(t)
	good, err := os.ReadFile(filepath.Join(dir, "checksums.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Replace(string(good), "darwin_arm64", "darwin_amd64", 1), strings.Replace(string(good), "linux_arm64", "unknown_arch", 1), strings.Replace(string(good), "0.2.0", "0.3.0", 1), strings.Replace(string(good), "  secruna", " secruna", 1)} {
		if _, err := archiveSums([]byte(bad), "0.2.0"); err == nil {
			t.Fatal("accepted malformed archive set")
		}
	}
}

func TestPackageModesRefuseBeforeUsingPayloads(t *testing.T) {
	script, err := filepath.Abs("package.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode, releaseMode, refusal string
		snapshot                         bool
	}{
		{"unknown mode", "unknown", "", "unknown packaging mode", false},
		{"private cannot publish", "public", "private", "public packaging requires RELEASE_MODE=public", false},
		{"unset cannot publish", "public", "", "public packaging requires RELEASE_MODE=public", false},
		{"unknown release mode", "public", "unknown", "public packaging requires RELEASE_MODE=public", false},
		{"snapshot cannot publish", "public", "public", "snapshot tree cannot be packaged in public mode", true},
		{"snapshot marker required", "snapshot", "", "snapshot packaging requires a marked tree and signing keys", false},
		{"snapshot keys required", "snapshot", "", "snapshot packaging requires a marked tree and signing keys", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release, verify := fixture(t)
			dir := filepath.Join(t.TempDir(), "trees")
			if err := render(t.Context(), release, "../../../integrations", dir, "v0.2.0", ".sigstore.json", verify); err != nil {
				t.Fatal(err)
			}
			if tc.snapshot {
				write(t, filepath.Join(dir, "SNAPSHOT-ONLY.txt"), []byte("snapshot"))
			}
			cmd := exec.CommandContext(t.Context(), "bash", script, "gitlab", dir, tc.mode)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			if tc.releaseMode != "" {
				cmd.Env = append(cmd.Env, "RELEASE_MODE="+tc.releaseMode)
			}
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || string(out) != "ciwrappers: "+tc.refusal+"\n" {
				t.Fatalf("expected mode refusal, got %v: %s", err, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "packages")); !os.IsNotExist(err) {
				t.Fatal("refused mode created packages")
			}
		})
	}
}

// Invoke the shipped main function in a child process so its exit status and
// external verifier boundary are exercised without a network or a trust anchor.
func TestCommandProcess(_ *testing.T) {
	if os.Getenv("CIWRAPPERS_TEST_COMMAND") != "1" {
		return
	}
	flag.CommandLine = flag.NewFlagSet("ciwrappers", flag.ExitOnError)
	os.Args = []string{"ciwrappers", "--dry-run", "--release", os.Getenv("TEST_RELEASE"), "--tag", "v0.2.0", "--out", os.Getenv("TEST_OUT"), "--cosign", os.Getenv("TEST_VERIFIER")}
	main()
	os.Exit(0)
}

func TestCommandVerifierFailure(t *testing.T) {
	for _, refused := range []string{"checksums.txt", "ciwrappers.json", "none"} {
		t.Run(refused, func(t *testing.T) {
			release, _ := fixture(t)
			dir := t.TempDir()
			out := filepath.Join(dir, "trees")
			verifierPath := filepath.Join(dir, "cosign")
			log := filepath.Join(dir, "calls")
			write(t, verifierPath, []byte("#!/bin/sh\nfor payload; do :; done\nprintf '%s\\n' \"${payload##*/}\" >> \"$TEST_CALLS\"\n[ \"${payload##*/}\" != \"$TEST_REFUSED\" ]\n"))
			if err := os.Chmod(verifierPath, 0o700); err != nil {
				t.Fatal(err)
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestCommandProcess$")
			cmd.Dir = "../../.."
			cmd.Env = []string{"CIWRAPPERS_TEST_COMMAND=1", "TEST_RELEASE=" + release, "TEST_OUT=" + out, "TEST_VERIFIER=" + verifierPath, "TEST_CALLS=" + log, "TEST_REFUSED=" + refused}
			output, err := cmd.CombinedOutput()
			if refused == "none" {
				if err != nil || string(output) != "ciwrappers: four verified pinned trees; no publication\n" {
					t.Fatalf("successful verifier: %v: %s", err, output)
				}
			} else {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || string(output) != "ciwrappers: refused: release signature refused\n" {
					t.Fatalf("failed verifier: %v: %s", err, output)
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("failed verifier left output")
				}
			}
			calls, err := os.ReadFile(log)
			want := "checksums.txt\nciwrappers.json\n"
			if refused == "checksums.txt" {
				want = "checksums.txt\n"
			}
			if err != nil || string(calls) != want {
				t.Fatalf("verifier calls = %q, %v; want %q", calls, err, want)
			}
		})
	}
}
