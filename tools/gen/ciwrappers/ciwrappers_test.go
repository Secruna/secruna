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

	"github.com/google/go-cmp/cmp"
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
	for name, data := range map[string]string{"checksums.txt": fixtureSums, "ciwrappers.json": `{"version":"0.2.0","image":"ghcr.io/secruna/secruna-ci@sha256:` + strings.Repeat("b", 64) + `"}`} {
		signed(t, dir, name, data)
	}
	return dir, verify
}

// Every archive has its own digest, so a test can tell which lines were pinned.
const fixtureSums = "" +
	"1111111111111111111111111111111111111111111111111111111111111111  secruna_0.2.0_darwin_amd64.tar.gz\n" +
	"2222222222222222222222222222222222222222222222222222222222222222  secruna_0.2.0_darwin_arm64.tar.gz\n" +
	"3333333333333333333333333333333333333333333333333333333333333333  secruna_0.2.0_linux_amd64.tar.gz\n" +
	"4444444444444444444444444444444444444444444444444444444444444444  secruna_0.2.0_linux_arm64.tar.gz\n" +
	"5555555555555555555555555555555555555555555555555555555555555555  secruna_0.2.0_windows_amd64.zip\n"

// signed writes a payload with a valid fixture signature, as a release would.
func signed(t *testing.T, dir, name, data string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	write(t, filepath.Join(dir, name), []byte(data))
	write(t, filepath.Join(dir, name+".sigstore.json"), ed25519.Sign(key, []byte(data)))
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
	// Exactly the four non-Windows input lines, in input order: the Azure task installs only these.
	if want := strings.Join(strings.Split(fixtureSums, "\n")[:4], "\n") + "\n"; azure.Version != "0.2.0" || azure.Checksums != want {
		t.Fatalf("Azure pins = %q %q, want %q", azure.Version, azure.Checksums, want)
	}
	digests, err := os.ReadFile(filepath.Join(out, "gitlab-component/digests.json"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"0.2.0":"sha256:` + strings.Repeat("b", 64) + "\"}\n"; string(digests) != want {
		t.Fatalf("GitLab digest map = %q, want %q", digests, want)
	}
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err == nil {
		t.Fatal("overwrote previous tree")
	}
}

func TestRefusesUnverifiedInputs(t *testing.T) {
	for _, name := range []string{"missing sums", "missing signature", "bad signature", "changed sums", "changed image", "wrong release", "oversized", "missing image signature", "mixed archives", "signed other version", "signed other release", "signed other archives", "symlinked sums"} {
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
			case "signed other version":
				// Validly signed, but for another release than the requested tag.
				signed(t, dir, "ciwrappers.json", `{"version":"0.3.0","image":"ghcr.io/secruna/secruna-ci@sha256:`+strings.Repeat("b", 64)+`"}`)
			case "signed other release":
				// Both payloads consistently signed for 0.3.0: only the requested tag refuses them.
				signed(t, dir, "ciwrappers.json", `{"version":"0.3.0","image":"ghcr.io/secruna/secruna-ci@sha256:`+strings.Repeat("b", 64)+`"}`)
				signed(t, dir, "checksums.txt", strings.ReplaceAll(fixtureSums, "0.2.0", "0.3.0"))
			case "signed other archives":
				signed(t, dir, "checksums.txt", strings.ReplaceAll(fixtureSums, "0.2.0", "0.3.0"))
			case "symlinked sums":
				if err := os.Rename(filepath.Join(dir, "checksums.txt"), filepath.Join(dir, "real.txt")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("real.txt", filepath.Join(dir, "checksums.txt")); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				write(t, filepath.Join(dir, "checksums.txt"), make([]byte, (1<<20)+1))
			case "missing image signature":
				if err := os.Remove(filepath.Join(dir, "ciwrappers.json.sigstore.json")); err != nil {
					t.Fatal(err)
				}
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

// A valid signature does not make the image mapping acceptable: these payloads pass the verifier,
// and the expected message shows which check behind it refuses each one.
func TestRefusesSignedImageMetadata(t *testing.T) {
	const mismatch, invalid = "image metadata does not match release", "invalid image metadata"
	digest := strings.Repeat("b", 64)
	mapping := func(image string) string { return `{"version":"0.2.0","image":"` + image + `"}` }
	good := mapping("ghcr.io/secruna/secruna-ci@sha256:" + digest)
	for _, tc := range []struct{ name, payload, want string }{
		{"valid mapping", good, ""},
		{"other registry", mapping("registry.example.com/secruna/secruna-ci@sha256:" + digest), mismatch},
		{"other registry in front", mapping("registry.example.com/ghcr.io/secruna/secruna-ci@sha256:" + digest), mismatch},
		{"host that resembles the registry", mapping("ghcrxio/secruna/secruna-ci@sha256:" + digest), mismatch},
		{"other organisation", mapping("ghcr.io/acme/secruna-ci@sha256:" + digest), mismatch},
		{"other image", mapping("ghcr.io/secruna/secruna@sha256:" + digest), mismatch},
		{"mutable tag", mapping("ghcr.io/secruna/secruna-ci:0.2.0"), mismatch},
		{"tag and digest", mapping("ghcr.io/secruna/secruna-ci:0.2.0@sha256:" + digest), mismatch},
		{"no digest", mapping("ghcr.io/secruna/secruna-ci"), mismatch},
		{"short digest", mapping("ghcr.io/secruna/secruna-ci@sha256:" + digest[1:]), mismatch},
		{"long digest", mapping("ghcr.io/secruna/secruna-ci@sha256:" + digest + "b"), mismatch},
		{"upper-case digest", mapping("ghcr.io/secruna/secruna-ci@sha256:" + strings.ToUpper(digest)), mismatch},
		{"line after the digest", mapping("ghcr.io/secruna/secruna-ci@sha256:" + digest + `\nRUN true`), mismatch},
		{"no image", `{"version":"0.2.0"}`, mismatch},
		{"no version", `{"image":"ghcr.io/secruna/secruna-ci@sha256:` + digest + `"}`, mismatch},
		{"no fields", `{}`, mismatch},
		{"second document", good + good, mismatch},
		{"unknown field", strings.TrimSuffix(good, "}") + `,"registry":"registry.example.com"}`, invalid},
		{"not JSON", "image", invalid},
		{"empty", "", invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, verify := fixture(t)
			signed(t, dir, "ciwrappers.json", tc.payload)
			out := filepath.Join(t.TempDir(), "trees")
			err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("signed valid mapping refused: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("render = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("refused mapping left output")
			}
		})
	}
}

func TestVerificationPolicy(t *testing.T) {
	args := verificationArgs("sums", "bundle", "v0.2.0", "")
	joined := strings.Join(args, " ")
	// The reusable signing workflow at a commit, called by this repository at exactly the requested tag.
	for _, want := range []string{
		`--certificate-identity-regexp ^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$ `,
		"--certificate-github-workflow-repository Secruna/secruna ", "--certificate-github-workflow-ref refs/tags/v0.2.0 ",
		"--certificate-oidc-issuer https://token.actions.githubusercontent.com",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s", want)
		}
	}
	// release.yml signed before; its identity is refused, and so is a key.
	if strings.Contains(joined, "--key") || strings.Contains(joined, "release.yml") || strings.Contains(joined, "--certificate-identity ") {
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
	var commands []string
	for _, step := range orb.Commands["scan"].Steps {
		if step.Run.Command != "" {
			commands = append(commands, step.Run.Command)
		}
	}
	// scan.sh runs the scan and defers its status; result.sh fails the job with it after the reports are stored.
	var want []string
	for _, name := range []string{"scan.sh", "result.sh"} {
		source, err := os.ReadFile(filepath.Join("../../../integrations/circleci-orb/src/scripts", name))
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, string(source))
	}
	if diff := cmp.Diff(want, commands); diff != "" {
		t.Fatalf("packed scripts differ from their sources (-want +got):\n%s", diff)
	}
	if got := orb.Executors["default"].Docker[0].Image; got != "ghcr.io/secruna/secruna-ci@sha256:"+strings.Repeat("b", 64) {
		t.Fatal("packed executor pin differs")
	}
	if orb.Jobs["scan"].Executor != "default" {
		t.Fatal("packed job missing executor")
	}
}

// Each wrapper has its own renderer beside its sources, which the container harnesses use. The
// release trees must be what those renderers produce, or the harnesses test something else.
func TestTreesMatchTheWrapperRenderers(t *testing.T) {
	dir, verify := fixture(t)
	out := filepath.Join(t.TempDir(), "trees")
	if err := render(t.Context(), dir, "../../../integrations", out, "v0.2.0", ".sigstore.json", verify); err != nil {
		t.Fatal(err)
	}
	renderer := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "python3", append([]string{"-I"}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SECRUNA_VERSION=0.2.0", "SECRUNA_CI_IMAGE=ghcr.io/secruna/secruna-ci@sha256:" + strings.Repeat("b", 64)}
		data, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
		return string(data)
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	component := renderer("../../../integrations/gitlab-component/render.py", "0.2.0", filepath.Join(out, "gitlab-component/digests.json"))
	if diff := cmp.Diff(component, read(filepath.Join(out, "gitlab-component/templates/scan.yml"))); diff != "" {
		t.Errorf("GitLab component (-render.py +tree):\n%s", diff)
	}
	if diff := cmp.Diff(renderer("../../../integrations/bitbucket-pipe/render.py"), read(filepath.Join(out, "bitbucket-pipe/Dockerfile"))); diff != "" {
		t.Errorf("Bitbucket Dockerfile (-render.py +tree):\n%s", diff)
	}
	orb := filepath.Join(t.TempDir(), "src")
	renderer("../../../integrations/circleci-orb/render.py", orb)
	files := 0
	if err := filepath.WalkDir(orb, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		files++
		relative, err := filepath.Rel(orb, path)
		if err != nil {
			return err
		}
		if diff := cmp.Diff(read(path), read(filepath.Join(out, "circleci-orb/src", relative))); diff != "" {
			t.Errorf("orb source %s (-render.py +tree):\n%s", relative, diff)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("render.py wrote no orb source")
	}
}

// The packed orb is compared by content with a pack of the pinned CircleCI CLI: layout and
// comments may differ, a value, a missing step or an unreadable file may not.
func TestSameOrb(t *testing.T) {
	dir := t.TempDir()
	const ours = "# comment\nversion: 2.1\ncommands:\n  scan:\n    steps:\n      - run:\n          command: |\n            set -eu\n            true\n"
	for _, tc := range []struct {
		name, theirs string
		same         bool
	}{
		{"other layout", "commands: {scan: {steps: [{run: {command: \"set -eu\\ntrue\\n\"}}]}}\nversion: 2.1\n", true},
		{"other script", strings.Replace(ours, "true", "false", 1), false},
		{"missing section", "version: 2.1\n", false},
		{"empty", "", false},
		{"not a mapping", "text\n", false},
		{"malformed", "version: [\n", false},
		{"second document", ours + "---\nversion: 2.1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, filepath.Join(dir, "ours.yml"), []byte(ours))
			write(t, filepath.Join(dir, "theirs.yml"), []byte(tc.theirs))
			if err := sameOrb(t.Context(), filepath.Join(dir, "ours.yml"), filepath.Join(dir, "theirs.yml")); (err == nil) != tc.same {
				t.Fatalf("sameOrb = %v, want same %v", err, tc.same)
			}
		})
	}
	write(t, filepath.Join(dir, "empty.yml"), nil)
	if err := sameOrb(t.Context(), filepath.Join(dir, "empty.yml"), filepath.Join(dir, "empty.yml")); err == nil {
		t.Fatal("two empty orbs accepted")
	}
	if err := sameOrb(t.Context(), filepath.Join(dir, "ours.yml"), filepath.Join(dir, "absent.yml")); err == nil {
		t.Fatal("missing CLI pack accepted")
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
	tag, ok := os.LookupEnv("TEST_TAG")
	if !ok {
		tag = "v0.2.0"
	}
	os.Args = []string{"ciwrappers", "--dry-run", "--release", os.Getenv("TEST_RELEASE"), "--tag", tag, "--out", os.Getenv("TEST_OUT"), "--cosign", os.Getenv("TEST_VERIFIER")}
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
			cmd.Env = []string{"CIWRAPPERS_TEST_COMMAND=1", "TEST_RELEASE=" + release, "TEST_OUT=" + out, "TEST_VERIFIER=" + verifierPath, "TEST_CALLS=" + log, "TEST_REFUSED=" + refused, "TMPDIR=" + os.TempDir()}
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

// Without --tag the command names the missing flag instead of blaming the release.
func TestCommandRequiresTag(t *testing.T) {
	release, _ := fixture(t)
	out := filepath.Join(t.TempDir(), "trees")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestCommandProcess$")
	cmd.Dir = "../../.."
	cmd.Env = []string{"CIWRAPPERS_TEST_COMMAND=1", "TEST_RELEASE=" + release, "TEST_OUT=" + out, "TEST_VERIFIER=/nonexistent", "TEST_TAG="}
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || string(output) != "ciwrappers: --tag vX.Y.Z is required: the requested release, independent of the input\n" {
		t.Fatalf("missing tag: %v: %s", err, output)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("missing tag left output")
	}
}

// The Azure packager must read the rendered release.json, not the unprovisioned one.
func TestAzurePackagingUsesRenderedPins(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `node "$tree/azure-devops/package.cjs" "$tree/azure-extension" "$tree/azure-devops/release.json"`) {
		t.Fatal("package.sh does not pass the rendered release.json to package.cjs")
	}
}

// The pipe has no RUN step, so each architecture builds without emulation, but
// only from a base of that architecture: public packaging pulls each one first.
func TestPipePullsEachArchitecture(t *testing.T) {
	template, err := os.ReadFile("../../../integrations/bitbucket-pipe/Dockerfile.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(template), "\n") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "RUN") {
			t.Fatal("pipe Dockerfile runs code; the cross-architecture build would need emulation")
		}
	}
	calls, output, err := packageWithDoubles(t, "bitbucket")
	if err != nil {
		t.Fatalf("package.sh bitbucket: %v: %s", err, output)
	}
	image := "ghcr.io/secruna/secruna-ci@sha256:" + strings.Repeat("b", 64)
	last := -1
	for _, arch := range []string{"amd64", "arm64"} {
		pull := strings.Index(calls, "docker pull --platform linux/"+arch+" "+image+"\n")
		build := strings.Index(calls, "docker build --network=none --pull=false --platform linux/"+arch+" ")
		if pull < 0 || build < 0 || pull > build || pull < last {
			t.Fatalf("linux/%s base not pulled before its build:\n%s", arch, calls)
		}
		// The classic image store refuses to overwrite the other architecture: untag it first.
		if untag := strings.LastIndex(calls[:pull], "docker image rm "+image+"\n"); untag < 0 || untag < last {
			t.Fatalf("linux/%s base pulled without untagging the image first:\n%s", arch, calls)
		}
		last = build
	}
	// The image is signed by the reusable signing workflow; the packages by this job (release.yml
	// at the tag, WRAPPER_SIGNER_REF unset). Neither identity may stand for the other.
	imageSigner := `--certificate-identity-regexp ^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$ --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref refs/tags/v0.2.0 `
	jobSigner := "--certificate-identity https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/v0.2.0 "
	for _, line := range strings.Split(strings.TrimSpace(calls), "\n") {
		switch {
		case strings.HasPrefix(line, "cosign verify ") || strings.HasPrefix(line, "cosign verify-attestation "):
			if !strings.Contains(line, imageSigner) {
				t.Errorf("image verified without the signing workflow identity: %s", line)
			}
		case strings.HasPrefix(line, "cosign verify-blob "):
			if !strings.Contains(line, jobSigner) {
				t.Errorf("package verified without the identity of the job: %s", line)
			}
		}
	}
	if !strings.Contains(calls, "cosign verify ") || !strings.Contains(calls, "cosign verify-blob ") {
		t.Fatalf("package.sh verified neither the image nor the packages:\n%s", calls)
	}
}

// An image of another architecture under the tag of this one is refused before it is saved or signed.
func TestPipeRefusesAnotherArchitecture(t *testing.T) {
	calls, output, err := packageWithDoubles(t, "bitbucket", "TEST_ARCH=amd64")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(output, "ciwrappers: pipe image is not linux/arm64\n") {
		t.Fatalf("amd64 image accepted as arm64: %v: %s", err, output)
	}
	if strings.Contains(calls, "pipe-arm64.tar") || strings.Contains(calls, "packages.sha256") {
		t.Fatalf("refused image was packaged:\n%s", calls)
	}
}

// The packages carry the ref of the run: the tag on a push, main on a dispatch, nothing else. The
// image keeps the identity of the signing workflow at the release tag in every case.
func TestPackageSignerRef(t *testing.T) {
	const signer = "--certificate-identity https://github.com/Secruna/secruna/.github/workflows/release.yml@"
	for ref, want := range map[string]string{"refs/tags/v0.2.0": "refs/tags/v0.2.0", "refs/heads/main": "refs/heads/main", "refs/tags/v0.3.0": "", "refs/heads/other": ""} {
		t.Run(ref, func(t *testing.T) {
			calls, output, err := packageWithDoubles(t, "circleci", "WRAPPER_SIGNER_REF="+ref)
			if want == "" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 2 || output != "ciwrappers: unexpected signer ref\n" || calls != "" {
					t.Fatalf("ref accepted: %v: %s\n%s", err, output, calls)
				}
				return
			}
			if err != nil {
				t.Fatalf("package.sh circleci: %v: %s", err, output)
			}
			if !strings.Contains(calls, signer+want+" ") || !strings.Contains(calls, "--certificate-github-workflow-ref refs/tags/v0.2.0 ") {
				t.Fatalf("package or image verified under another ref:\n%s", calls)
			}
			// The pinned CLI packs the same sources and the two packs are compared before signing.
			compare := strings.Index(calls, "--compare-orb ")
			if pack := strings.Index(calls, "tool.sh pack "); pack < 0 || compare < pack || compare > strings.Index(calls, "cosign sign-blob ") {
				t.Fatalf("orb signed without the comparison with the pinned CLI:\n%s", calls)
			}
		})
	}
}

// The pinned cosign writes a detached signature only with the old bundle format; without the
// flag it stops, and a snapshot rehearsal with it.
func TestSnapshotSignaturesAreDetached(t *testing.T) {
	signatures := 0
	for _, name := range []string{"package.sh", "rehearse.sh"} {
		script, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(script), "\\\n", " "), "\n") {
			if !strings.Contains(line, "--output-signature") {
				continue
			}
			signatures++
			if !strings.Contains(line, "--new-bundle-format=false") {
				t.Errorf("%s: detached signature without --new-bundle-format=false: %s", name, strings.TrimSpace(line))
			}
		}
	}
	if signatures != 3 {
		t.Fatalf("%d detached signatures, want the payloads, the pipe archives and the package index", signatures)
	}
}

// The pipe is built on the CI image of both architectures. A rehearsal host that lacks one is refused
// before keys, trees or packages exist, and nothing is pulled in its place.
func TestRehearsalNeedsBothImageArchitectures(t *testing.T) {
	script, err := filepath.Abs("rehearse.sh")
	if err != nil {
		t.Fatal(err)
	}
	image := "ghcr.io/secruna/secruna-ci@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct{ name, loaded, missing string }{
		{"no image", "none", "amd64"},
		{"amd64 only", "linux/amd64", "arm64"},
		{"arm64 only", "linux/arm64", "amd64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work, stubs, temp := t.TempDir(), t.TempDir(), t.TempDir()
			log, out := filepath.Join(stubs, "calls"), filepath.Join(work, "trees")
			// create succeeds only for the loaded platform; every other call succeeds.
			double := "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> \"$TEST_CALLS\"\n" +
				"[ \"$1\" = create ] || exit 0\n" +
				"case \"$*\" in *\"--platform $TEST_LOADED \"*) echo acme;; *) exit 1;; esac\n"
			if err := os.Mkdir(filepath.Join(work, "bin"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{filepath.Join(stubs, "docker"), filepath.Join(work, "bin/cosign")} {
				write(t, path, []byte(double))
				if err := os.Chmod(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", script, t.TempDir(), "v0.2.0", image, out)
			cmd.Dir = work
			cmd.Env = []string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH"), "TMPDIR=" + temp, "TEST_CALLS=" + log, "TEST_LOADED=" + tc.loaded}
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || string(output) != "ciwrappers: the CI image is not loaded for linux/"+tc.missing+"; load both architectures by digest first\n" {
				t.Fatalf("rehearsal = %v: %s", err, output)
			}
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
				if !strings.HasPrefix(line, "docker create --pull=never ") && line != "docker rm acme" {
					t.Errorf("unexpected call before the refusal: %s", line)
				}
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Error("refused rehearsal left trees")
			}
			if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("refused rehearsal left temporary files: %v %v", left, err)
			}
		})
	}
}

// packageWithDoubles runs package.sh in public mode for one system on a rendered tree, with doubles
// for docker, the pinned tools and the harnesses, and returns their calls and the script's output.
func packageWithDoubles(t *testing.T, system string, env ...string) (string, string, error) {
	t.Helper()
	release, verify := fixture(t)
	tree := filepath.Join(t.TempDir(), "trees")
	if err := render(t.Context(), release, "../../../integrations", tree, "v0.2.0", ".sigstore.json", verify); err != nil {
		t.Fatal(err)
	}
	work, stubs := t.TempDir(), t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	// Save, build and sign create their output; an image has the architecture its tag names.
	double := "#!/bin/sh\nprintf '%s\\n' \"${0##*/} $*\" >> \"$TEST_CALLS\"\n" +
		"prev=; for a; do case \"$prev\" in --output|-o|--bundle) : > \"${a#*=}\";; esac; prev=$a; done\n" +
		"case \"$*\" in 'image inspect --format '*) printf '%s\\n' \"${TEST_ARCH:-${prev##*-}}\";; esac\n"
	for _, path := range []string{
		filepath.Join(stubs, "docker"), filepath.Join(work, "bin/cosign"), filepath.Join(work, "bin/syft"), filepath.Join(work, "tools/go"),
		filepath.Join(work, "integrations/ci/test/bitbucket_pipe_test.sh"), filepath.Join(work, "integrations/ci/test/circleci_orb_test.sh"),
		filepath.Join(work, "integrations/circleci-orb/tool.sh"),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, path, []byte(double))
		if err := os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("package.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", script, system, tree, "public")
	cmd.Dir = work
	cmd.Env = append([]string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH"), "RELEASE_MODE=public", "TEST_CALLS=" + log}, env...)
	output, runErr := cmd.CombinedOutput()
	calls, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(calls), string(output), runErr
}
