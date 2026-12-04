// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const (
	// repo is the repository root seen from this package.
	repo        = "../../.."
	snapshotVer = "0.1.0-SNAPSHOT-abc1234"
	pinnedSHA   = "0123456789abcdef0123456789abcdef01234567"
	fakeCosign  = "ACTIONMIRROR_FAKE_COSIGN"
	uploadSARIF = "github/codeql-action/upload-sarif"
)

// TestMain lets the test binary stand in for cosign: with ACTIONMIRROR_FAKE_COSIGN
// set it checks its arguments and exits as that mode says.
func TestMain(m *testing.M) {
	switch os.Getenv(fakeCosign) {
	case "":
		os.Exit(m.Run())
	case "ok":
		args := os.Args[1:]
		want := []string{"verify-blob", "--bundle", "", "--certificate-identity-regexp", signerIdentity, "--certificate-oidc-issuer", signerIssuer, ""}

		if len(args) != len(want) || !strings.HasSuffix(args[2], bundleName) || !strings.HasSuffix(args[7], sumsName) {
			os.Exit(3)
		}

		for i, w := range want {
			if w != "" && args[i] != w {
				os.Exit(3)
			}
		}

		os.Exit(0)
	default:
		os.Exit(1)
	}
}

// fakeRelease writes what a release directory holds for the tool: the five
// "archives" (their bytes are only hashed), checksums.txt and, when signed,
// a bundle file. It returns the directory and the expected checksum lines.
func fakeRelease(t *testing.T, version string, signed bool) (string, []string) {
	t.Helper()

	dir := t.TempDir()

	var lines []string

	for _, name := range archiveNames(version) {
		body := []byte("archive " + name)
		writeFile(t, filepath.Join(dir, name), string(body))

		sum := sha256.Sum256(body)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+name)
	}

	sort.Strings(lines)
	writeFile(t, filepath.Join(dir, sumsName), strings.Join(lines, "\n")+"\n")

	if signed {
		writeFile(t, filepath.Join(dir, bundleName), "{}\n")
	}

	return dir, lines
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	return string(data)
}

// dataLines returns the lines of a checksums.txt that are not comments.
func dataLines(t *testing.T, path string) []string {
	t.Helper()

	var lines []string

	for _, line := range strings.Split(strings.TrimSpace(readFile(t, path)), "\n") {
		if !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}

	return lines
}

// offline returns dependencies that never leave the process: the signature
// verifies as verify says, upload-sarif@v4 resolves to pinnedSHA, and any git
// call fails the test.
func offline(t *testing.T, verify error) Deps {
	t.Helper()

	return Deps{
		Verify: func(context.Context, string, string) error { return verify },
		Resolve: func(_ context.Context, repository, ref string) (string, error) {
			if repository != "github/codeql-action" || ref != "v4" {
				return "", errors.New("unknown reference")
			}

			return pinnedSHA, nil
		},
		Git: func(_ context.Context, _ []string, args ...string) (string, error) {
			t.Errorf("git was called: %v", args)

			return "", errors.New("git is not available in this test")
		},
	}
}

func options(release, out string) Options {
	return Options{Source: filepath.Join(repo, "integrations", "scan-action"), Release: release, Out: out, DryRun: true}
}

// TestDryRunSnapshot: a dry run on a snapshot writes
// the tree with one checksum line per platform archive and no tag reference
// left in action.yml, and publishes nothing.
func TestDryRunSnapshot(t *testing.T) {
	release, lines := fakeRelease(t, snapshotVer, false)
	out := filepath.Join(t.TempDir(), "mirror")

	var log bytes.Buffer

	if err := Mirror(context.Background(), options(release, out), offline(t, errors.New("no signature")), &log); err != nil {
		t.Fatalf("Mirror: %v", err)
	}

	if diff := cmp.Diff(lines, dataLines(t, filepath.Join(out, sumsName))); diff != "" {
		t.Errorf("checksums.txt (-want +got):\n%s", diff)
	}

	action := readFile(t, filepath.Join(out, "action.yml"))
	if regexp.MustCompile(`@v[0-9]`).MatchString(action) {
		t.Errorf("action.yml still holds a tag reference")
	}

	if want := "uses: " + uploadSARIF + "@" + pinnedSHA + " # v4\n"; !strings.Contains(action, want) {
		t.Errorf("action.yml does not hold %q", want)
	}

	for _, name := range []string{"install.sh", "scan.sh", "README.md", "test/run_action.sh"} {
		if got, want := readFile(t, filepath.Join(out, name)), readFile(t, filepath.Join(repo, "integrations", "scan-action", name)); got != want {
			t.Errorf("%s differs from the source", name)
		}
	}

	if !strings.Contains(log.String(), "UNSIGNED SNAPSHOT") || !strings.Contains(log.String(), "nothing published") {
		t.Errorf("the log does not say unsigned snapshot and nothing published:\n%s", log.String())
	}
}

// TestChecksumsFromVerifiedInputOnly: no output
// exists unless the checksums come from a verified file.
func TestChecksumsFromVerifiedInputOnly(t *testing.T) {
	refused := errors.New("signature does not verify")

	tests := []struct {
		name    string
		version string
		signed  bool
		verify  error
		change  func(o *Options, lines []string) []string // returns the checksums.txt lines to write
		wantErr string
	}{
		{name: "release, signature verifies", version: "0.1.0", signed: true},
		{name: "release, signature does not verify", version: "0.1.0", signed: true, verify: refused, wantErr: "signature"},
		{name: "release, no bundle", version: "0.1.0", wantErr: "signature"},
		{name: "pre-release, no bundle", version: "0.1.0-rc.1", wantErr: "signature"},
		{name: "snapshot with a bundle that does not verify", version: snapshotVer, signed: true, verify: refused, wantErr: "signature"},
		{name: "snapshot outside a dry run", version: snapshotVer, wantErr: "dry run", change: func(o *Options, lines []string) []string {
			o.DryRun, o.Remote = false, "unused"

			return lines
		}},
		{name: "another version than asked", version: "0.1.0", signed: true, wantErr: "version", change: func(o *Options, lines []string) []string {
			o.Version = "0.1.1"

			return lines
		}},
		{name: "a platform is missing", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(_ *Options, lines []string) []string {
			return lines[1:]
		}},
		{name: "an archive is listed twice", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(_ *Options, lines []string) []string {
			return append(lines, lines[0])
		}},
		{name: "an unknown file is listed", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(_ *Options, lines []string) []string {
			return append(lines, strings.Repeat("a", 64)+"  secruna_0.1.0_plan9_amd64.tar.gz")
		}},
		{name: "two versions", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(_ *Options, lines []string) []string {
			lines[0] = strings.Replace(lines[0], "0.1.0", "0.1.1", 1)

			return lines
		}},
		{name: "a digest is not SHA-256", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(_ *Options, lines []string) []string {
			lines[0] = "zz" + lines[0][2:]

			return lines
		}},
		{name: "empty", version: "0.1.0", signed: true, wantErr: "checksums.txt", change: func(*Options, []string) []string { return nil }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			release, lines := fakeRelease(t, test.version, test.signed)
			opts := options(release, filepath.Join(t.TempDir(), "mirror"))

			if test.change != nil {
				lines = test.change(&opts, lines)
				writeFile(t, filepath.Join(release, sumsName), strings.Join(lines, "\n")+"\n")
			}

			err := Mirror(context.Background(), opts, offline(t, test.verify), &bytes.Buffer{})

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("Mirror: %v", err)
				}

				if diff := cmp.Diff(lines, dataLines(t, filepath.Join(opts.Out, sumsName))); diff != "" {
					t.Errorf("checksums.txt (-want +got):\n%s", diff)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("Mirror: got error %v, want one naming %q", err, test.wantErr)
			}

			if _, statErr := os.Lstat(opts.Out); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("the output directory exists after a refusal")
			}
		})
	}
}

// TestSnapshotArchivesMustMatch: an unsigned snapshot is accepted only when
// every archive beside checksums.txt has the listed digest.
func TestSnapshotArchivesMustMatch(t *testing.T) {
	for _, damage := range []string{"changed", "absent"} {
		t.Run(damage, func(t *testing.T) {
			release, _ := fakeRelease(t, snapshotVer, false)
			victim := filepath.Join(release, archiveNames(snapshotVer)[2])

			if damage == "absent" {
				if err := os.Remove(victim); err != nil {
					t.Fatalf("remove: %v", err)
				}
			} else {
				writeFile(t, victim, "other bytes")
			}

			opts := options(release, filepath.Join(t.TempDir(), "mirror"))
			if err := Mirror(context.Background(), opts, offline(t, nil), &bytes.Buffer{}); err == nil {
				t.Errorf("Mirror accepted a snapshot whose archive is %s", damage)
			}

			if _, statErr := os.Lstat(opts.Out); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("the output directory exists after a refusal")
			}
		})
	}
}

func TestPinUses(t *testing.T) {
	other := strings.Repeat("b", 40)
	resolve := func(_ context.Context, repository, ref string) (string, error) {
		switch repository + "@" + ref {
		case "github/codeql-action@v4":
			return pinnedSHA, nil
		case "acme/short@v1":
			return "0123abc", nil
		case "acme/upper@v1":
			return strings.ToUpper(other), nil
		default:
			return "", errors.New("no such tag")
		}
	}

	tests := []struct {
		name string
		in   string
		pins map[string]string
		want string // empty: refused
	}{
		{name: "tag", in: "      uses: " + uploadSARIF + "@v4\n", want: "      uses: " + uploadSARIF + "@" + pinnedSHA + " # v4\n"},
		{name: "list item with a comment", in: "    - uses: github/codeql-action@v4 # upload\n", want: "    - uses: github/codeql-action@" + pinnedSHA + " # v4\n"},
		{name: "already a commit", in: "      uses: acme/tool@" + other + " # v1.2.3\n", want: "      uses: acme/tool@" + other + " # v1.2.3\n"},
		{name: "a given pin wins over the resolver", in: "      uses: " + uploadSARIF + "@v4\n", pins: map[string]string{"github/codeql-action@v4": other}, want: "      uses: " + uploadSARIF + "@" + other + " # v4\n"},
		{name: "no uses line", in: "name: x\nruns:\n  using: composite\n", want: "name: x\nruns:\n  using: composite\n"},
		{name: "unknown tag", in: "      uses: acme/tool@v9\n"},
		{name: "resolver returns a short hash", in: "      uses: acme/short@v1\n"},
		{name: "resolver returns upper case", in: "      uses: acme/upper@v1\n"},
		{name: "given pin is not a commit", in: "      uses: " + uploadSARIF + "@v4\n", pins: map[string]string{"github/codeql-action@v4": "main"}},
		{name: "local action", in: "      uses: ./local\n"},
		{name: "container", in: "      uses: docker://alpine:3\n"},
		{name: "quoted", in: "      uses: \"" + uploadSARIF + "@v4\"\n"},
		{name: "no repository", in: "      uses: tool@v1\n"},
		{name: "text after the reference", in: "      uses: " + uploadSARIF + "@v4 extra\n"},
		{name: "a # without a blank before it is not a comment", in: "      uses: acme/tool@" + other + "# v1\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _, err := pinUses(context.Background(), []byte(test.in), test.pins, resolve)

			switch {
			case test.want == "" && err == nil:
				t.Errorf("pinUses accepted %q and returned %q", test.in, got)
			case test.want != "" && err != nil:
				t.Errorf("pinUses: %v", err)
			case test.want != "":
				if diff := cmp.Diff(test.want, string(got)); diff != "" {
					t.Errorf("action.yml (-want +got):\n%s", diff)
				}
			}
		})
	}
}

func TestParseLsRemote(t *testing.T) {
	other := strings.Repeat("c", 40)

	tests := []struct {
		name, out, want string
	}{
		{name: "lightweight tag", out: pinnedSHA + "\trefs/tags/v4\n", want: pinnedSHA},
		{name: "annotated tag: the commit, not the tag object", out: other + "\trefs/tags/v4\n" + pinnedSHA + "\trefs/tags/v4^{}\n", want: pinnedSHA},
		{name: "no such tag", out: ""},
		{name: "another tag only", out: pinnedSHA + "\trefs/tags/v40\n"},
		{name: "not a hash", out: "deadbeef\trefs/tags/v4\n"},
		{name: "the tag twice", out: pinnedSHA + "\trefs/tags/v4\n" + other + "\trefs/tags/v4\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseLsRemote(test.out, "v4")
			if (err == nil) != (test.want != "") || got != test.want {
				t.Errorf("parseLsRemote: got %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestActionTag(t *testing.T) {
	tests := []struct{ version, want string }{
		{"0.1.0", "v1.1.0"},
		{"0.12.3", "v1.12.3"},
		{"1.0.0", ""},
		{"0.1.0-rc.1", ""},
		{snapshotVer, ""},
		{"0.1", ""},
		{"", ""},
	}

	for _, test := range tests {
		got, err := actionTag(test.version)
		if (err == nil) != (test.want != "") || got != test.want {
			t.Errorf("actionTag(%q): got %q, %v; want %q", test.version, got, err, test.want)
		}
	}
}

// TestCosignVerifier runs the default verifier against a stand-in for cosign
// (this test binary): the identity and the issuer are passed, a failing or
// absent cosign is a refusal.
func TestCosignVerifier(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}

	release, _ := fakeRelease(t, "0.1.0", true)
	sums, bundle := filepath.Join(release, sumsName), filepath.Join(release, bundleName)

	t.Setenv(fakeCosign, "ok")

	if err := cosignVerifier(self)(context.Background(), sums, bundle); err != nil {
		t.Errorf("verification with the expected arguments: %v", err)
	}

	t.Setenv(fakeCosign, "fail")

	if err := cosignVerifier(self)(context.Background(), sums, bundle); err == nil {
		t.Errorf("a failing cosign was accepted")
	}

	if err := cosignVerifier(filepath.Join(release, "no-cosign"))(context.Background(), sums, bundle); err == nil {
		t.Errorf("an absent cosign was accepted")
	}
}

// git runs git for the test's own set-up and inspection.
func git(t *testing.T, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(context.Background(), "git", args...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

// TestPublishToScratchRepository publishes to a local bare repository: the
// version tag is created once and never moved, v1 follows the newest release,
// and main keeps its history.
func TestPublishToScratchRepository(t *testing.T) {
	scratch := filepath.Join(t.TempDir(), "scratch.git")
	git(t, "init", "-q", "--bare", scratch)

	deps := offline(t, nil)
	deps.Git = runGit

	publish := func(version string) error {
		release, _ := fakeRelease(t, version, true)
		opts := options(release, filepath.Join(t.TempDir(), "mirror"))
		opts.DryRun, opts.Remote, opts.CommitDate = false, scratch, "2026-01-01T00:00:00Z"

		return Mirror(context.Background(), opts, deps, &bytes.Buffer{})
	}
	ref := func(name string) string { return git(t, "-C", scratch, "rev-parse", name) }

	if err := publish("0.1.0"); err != nil {
		t.Fatalf("first publication: %v", err)
	}

	first := ref("refs/heads/main")
	if ref("refs/tags/v1.1.0") != first || ref("refs/tags/v1") != first {
		t.Errorf("after 0.1.0: v1.1.0 and v1 do not point at main")
	}

	files := strings.Split(git(t, "-C", scratch, "ls-tree", "-r", "--name-only", "refs/tags/v1.1.0"), "\n")
	for _, name := range []string{"action.yml", "checksums.txt", "install.sh", "scan.sh"} {
		if !slices.Contains(files, name) {
			t.Errorf("the tag v1.1.0 does not hold %s", name)
		}
	}

	if sums := git(t, "-C", scratch, "show", "refs/tags/v1.1.0:checksums.txt"); !strings.Contains(sums, "secruna_0.1.0_linux_amd64.tar.gz") {
		t.Errorf("checksums.txt of v1.1.0 does not list the 0.1.0 archives")
	}

	if err := publish("0.1.1"); err != nil {
		t.Fatalf("second publication: %v", err)
	}

	second := ref("refs/heads/main")
	if second == first || ref("refs/tags/v1.1.1") != second || ref("refs/tags/v1") != second {
		t.Errorf("after 0.1.1: v1.1.1 and v1 do not point at the new main")
	}

	if ref("refs/tags/v1.1.0") != first || ref("refs/heads/main~1") != first {
		t.Errorf("after 0.1.1: v1.1.0 moved or main lost its history")
	}

	if err := publish("0.1.0"); err == nil || !strings.Contains(err.Error(), "v1.1.0") {
		t.Errorf("publishing 0.1.0 again: got %v, want a refusal naming v1.1.0", err)
	}

	if ref("refs/tags/v1.1.0") != first || ref("refs/tags/v1") != second || ref("refs/heads/main") != second {
		t.Errorf("a refused publication changed the repository")
	}
}

func TestRun(t *testing.T) {
	release, lines := fakeRelease(t, snapshotVer, false)
	pin := "github/codeql-action@v4=" + pinnedSHA

	tests := []struct {
		name  string
		args  []string
		token string
		want  int
	}{
		{name: "dry run on a snapshot", args: []string{"--dry-run", "--release", release, "--pin", pin}, want: 0},
		{name: "refused: the pin is not a commit", args: []string{"--dry-run", "--release", release, "--pin", "github/codeql-action@v4=v4.0.0"}, want: 2},
		{name: "refused: no release directory", args: []string{"--dry-run", "--release", filepath.Join(release, "none"), "--pin", pin}, want: 1},
		{name: "usage: publication without a repository", args: []string{"--release", release, "--pin", pin}, token: "secret-token-value", want: 2},
		{name: "usage: publication without a token", args: []string{"--release", release, "--pin", pin, "--repository", "acme/scratch"}, want: 2},
		{name: "usage: a repository that is not owner/name", args: []string{"--release", release, "--pin", pin, "--repository", "https://example.com/x"}, token: "secret-token-value", want: 2},
		{name: "usage: unknown flag", args: []string{"--dry-run", "--force"}, want: 2},
		{name: "usage: stray argument", args: []string{"--dry-run", "extra"}, want: 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "mirror")
			args := append([]string{"--source", filepath.Join(repo, "integrations", "scan-action"), "--out", out}, test.args...)

			var stderr bytes.Buffer

			if got := run(context.Background(), args, test.token, &stderr); got != test.want {
				t.Fatalf("run: exit %d, want %d\n%s", got, test.want, stderr.String())
			}

			if strings.Contains(stderr.String(), "secret-token-value") {
				t.Errorf("the token is in the output")
			}

			if test.want != 0 {
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the output directory exists after exit %d", test.want)
				}

				return
			}

			if diff := cmp.Diff(lines, dataLines(t, filepath.Join(out, sumsName))); diff != "" {
				t.Errorf("checksums.txt (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTokenOnlyInReleaseEnvironment: the token of
// the action repository is named only in release.yml (the tag workflow), only
// in the job action-mirror, and that job runs in the environment release.
func TestTokenOnlyInReleaseEnvironment(t *testing.T) {
	dir := filepath.Join(repo, ".github", "workflows")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read the workflows: %v", err)
	}

	jobLine := regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)
	uses := 0

	for _, entry := range entries {
		job, environments := "", map[string]bool{}

		var jobs []string

		for _, line := range strings.Split(readFile(t, filepath.Join(dir, entry.Name())), "\n") {
			if match := jobLine.FindStringSubmatch(line); match != nil {
				job = match[1]
			}

			if strings.TrimSpace(line) == "environment: release" {
				environments[job] = true
			}

			if text, _, _ := strings.Cut(line, " #"); strings.Contains(text, "secrets."+tokenEnv) {
				jobs = append(jobs, job)
			}
		}

		for _, job := range jobs {
			uses++

			if entry.Name() != "release.yml" || job != "action-mirror" || !environments[job] {
				t.Errorf("%s: job %q reads %s (want only release.yml, job action-mirror, environment release)", entry.Name(), job, tokenEnv)
			}
		}
	}

	if uses != 1 {
		t.Errorf("secrets.%s is read %d times in the workflows, want once", tokenEnv, uses)
	}
}

// FuzzParseChecksums: no input panics, and an accepted input is exactly the
// five platform archives of the returned version.
func FuzzParseChecksums(f *testing.F) {
	digest := strings.Repeat("a", 64)

	var valid strings.Builder
	for _, name := range archiveNames("0.1.0") {
		valid.WriteString(digest + "  " + name + "\n")
	}

	f.Add([]byte(valid.String()))
	f.Add([]byte(digest + "  secruna_0.1.0_linux_amd64.tar.gz\n"))
	f.Add([]byte("# comment\n\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		version, sums, err := parseChecksums(data)
		if err != nil {
			return
		}

		want := archiveNames(version)
		if len(sums) != len(want) {
			t.Fatalf("accepted %d lines", len(sums))
		}

		for _, name := range want {
			if !commitHash.MatchString(sums[name][:40]) || len(sums[name]) != 64 {
				t.Fatalf("accepted a line without a SHA-256 for %s", name)
			}
		}
	})
}

// FuzzPinUses: no input panics, and in an accepted result every uses: line
// carries a full commit.
func FuzzPinUses(f *testing.F) {
	f.Add([]byte("      uses: " + uploadSARIF + "@v4\n"))
	f.Add([]byte("    - uses: ./local\nuses: a/b@" + pinnedSHA + " # v1\n"))
	f.Add([]byte("uses:\n  uses: \"a/b@v1\"\r\n"))

	pinnedLine := regexp.MustCompile(`@[0-9a-f]{40}(\s|$)`)
	resolve := func(context.Context, string, string) (string, error) { return pinnedSHA, nil }

	f.Fuzz(func(t *testing.T, data []byte) {
		out, _, err := pinUses(context.Background(), data, nil, resolve)
		if err != nil {
			return
		}

		for _, line := range strings.Split(string(out), "\n") {
			if anyUses.MatchString(line) && !pinnedLine.MatchString(line) {
				t.Fatalf("accepted a uses: line without a commit: %q", line)
			}
		}
	})
}
