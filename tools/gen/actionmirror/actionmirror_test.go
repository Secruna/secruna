// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

const (
	// repo is the repository root seen from this package.
	repo        = "../../.."
	snapshotVer = "0.1.0-SNAPSHOT-abc1234"
	pinnedSHA   = "0123456789abcdef0123456789abcdef01234567"
	fakeCosign  = "ACTIONMIRROR_FAKE_COSIGN"
	uploadSARIF = "github/codeql-action/upload-sarif"
)

// inheritedHome is the home directory of the person or runner that tests, read before TestMain replaces it.
var inheritedHome string //nolint:gochecknoglobals // written once by TestMain, before any test runs

// isolateHome gives this process and every process it starts a new, empty home directory and returns it: a scan in
// the home of an enrolled device uploads its result to the real Control.
func isolateHome() (string, error) {
	home, err := os.MkdirTemp("", "secruna-test-home-")
	if err != nil {
		return "", err
	}
	return home, errors.Join(os.Setenv("HOME", home), os.Setenv("USERPROFILE", home), os.Unsetenv("SECRUNA_HOME"))
}

// TestMain lets the test binary stand in for cosign: with ACTIONMIRROR_FAKE_COSIGN
// set it checks its arguments and exits as that mode says.
func TestMain(m *testing.M) {
	switch os.Getenv(fakeCosign) {
	case "":
		inheritedHome, _ = os.UserHomeDir()
		home, err := isolateHome()
		if err != nil {
			fmt.Fprintln(os.Stderr, "isolate the home directory:", err)
			os.Exit(1)
		}
		code := m.Run()
		if err := os.RemoveAll(home); err != nil {
			fmt.Fprintln(os.Stderr, "remove the home directory of the tests:", err)
			code = 1
		}
		os.Exit(code)
	case "ok":
		args := os.Args[1:]
		// The reusable signing workflow, the calling repository and the tag; never release.yml, which signed before.
		want := []string{
			"verify-blob", "--bundle", "", "--certificate-identity-regexp", `^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`,
			"--certificate-github-workflow-repository", "Secruna/secruna", "--certificate-github-workflow-ref", "refs/tags/v0.1.0",
			"--certificate-oidc-issuer", signerIssuer, "",
		}

		if len(args) != len(want) || !strings.HasSuffix(args[2], bundleName) || !strings.HasSuffix(args[11], sumsName) || strings.Contains(strings.Join(args, " "), "release.yml") {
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

// TestHomeIsNotInherited: no test of this package, and no process it starts, runs in the home directory of the
// person who tests.
func TestHomeIsNotInherited(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if home == inheritedHome {
		t.Fatal("the tests run in the inherited home directory; a scan on an enrolled device would upload its result")
	}
	if _, err := os.Stat(filepath.Join(home, ".secruna")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the home directory of the tests holds a .secruna directory (%v)", err)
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
// verifies as verify says, and any git call fails the test.
func offline(t *testing.T, verify error) Deps {
	t.Helper()

	return Deps{
		Verify: func(context.Context, string, string, string) error { return verify },
		Git: func(_ context.Context, _ []string, args ...string) (string, error) {
			t.Errorf("git was called: %v", args)

			return "", errors.New("git is not available in this test")
		},
	}
}

// testPins holds a pin for the one tag reference of the source action.yml.
func testPins() map[string]string { return map[string]string{"github/codeql-action@v4": pinnedSHA} }

func options(release, out string) Options {
	return Options{Source: filepath.Join(repo, "integrations", "scan-action"), Release: release, Out: out, DryRun: true, Pins: testPins()}
}

// sourceWithDefault copies the action source with the default of its version
// input set to version, as the release procedure does before a release.
var sourceDefault = regexp.MustCompile(`    default: "[0-9]+\.[0-9]+\.[0-9]+"`)

func sourceWithDefault(t *testing.T, version string) string {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "scan-action")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(repo, "integrations", "scan-action"))); err != nil {
		t.Fatalf("copy the source: %v", err)
	}

	path := filepath.Join(dir, "action.yml")
	action := readFile(t, path)

	defaults := sourceDefault.FindAllStringIndex(action, -1)
	if len(defaults) != 1 {
		t.Fatalf("the source action.yml does not hold the version default once")
	}

	at := defaults[0]
	writeFile(t, path, action[:at[0]]+`    default: "`+version+`"`+action[at[1]:])

	return dir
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
			opts.Source = sourceWithDefault(t, "0.1.0")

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

// TestVerifiedBytesAreTheBytesUsed: the signature is checked on a private copy
// against the identity of this release's tag, and the lines written are the
// verified bytes even when the release's file changes after the check.
func TestVerifiedBytesAreTheBytesUsed(t *testing.T) {
	release, lines := fakeRelease(t, "0.1.0", true)
	_, other := fakeRelease(t, "0.1.0", true)
	other[0] = strings.Repeat("f", 64) + other[0][64:]
	opts := options(release, filepath.Join(t.TempDir(), "mirror"))
	opts.Source = sourceWithDefault(t, "0.1.0")

	deps := offline(t, nil)
	deps.Verify = func(_ context.Context, sums, bundle, identity string) error {
		if filepath.Dir(sums) == filepath.Clean(release) || filepath.Dir(bundle) == filepath.Clean(release) {
			t.Errorf("cosign got the release's own files, not a private copy: %s %s", sums, bundle)
		}

		if identity != releaseIdentity("0.1.0") || identity != "refs/tags/v0.1.0" {
			t.Errorf("identity %q is not bound to the tag v0.1.0", identity)
		}

		// The release directory changes after the check: the change must not be used.
		writeFile(t, filepath.Join(release, sumsName), strings.Join(other, "\n")+"\n")

		return nil
	}

	if err := Mirror(context.Background(), opts, deps, &bytes.Buffer{}); err != nil {
		t.Fatalf("Mirror: %v", err)
	}

	if diff := cmp.Diff(lines, dataLines(t, filepath.Join(opts.Out, sumsName))); diff != "" {
		t.Errorf("checksums.txt is not the verified bytes (-want +got):\n%s", diff)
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
	pins := map[string]string{"github/codeql-action@v4": pinnedSHA, "acme/short@v1": "0123abc", "acme/upper@v1": strings.ToUpper(other)}

	tests := []struct {
		name string
		in   string
		want string // empty: refused
	}{
		{name: "tag", in: "      uses: " + uploadSARIF + "@v4\n", want: "      uses: " + uploadSARIF + "@" + pinnedSHA + " # v4\n"},
		{name: "list item with a comment", in: "    - uses: github/codeql-action@v4 # upload\n", want: "    - uses: github/codeql-action@" + pinnedSHA + " # v4\n"},
		{name: "already a commit", in: "      uses: acme/tool@" + other + " # v1.2.3\n", want: "      uses: acme/tool@" + other + " # v1.2.3\n"},
		{name: "no uses line", in: "name: x\nruns:\n  using: composite\n", want: "name: x\nruns:\n  using: composite\n"},
		{name: "a comment line that names uses:", in: "# uses: acme/tool@main\nname: x\n", want: "# uses: acme/tool@main\nname: x\n"},
		{name: "no pin: never asked of github.com", in: "      uses: acme/tool@v9\n"},
		{name: "a branch without a pin", in: "      uses: acme/tool@main\n"},
		{name: "pin is a short hash", in: "      uses: acme/short@v1\n"},
		{name: "pin in upper case", in: "      uses: acme/upper@v1\n"},
		{name: "local action", in: "      uses: ./local\n"},
		{name: "container", in: "      uses: docker://alpine:3\n"},
		{name: "quoted", in: "      uses: \"" + uploadSARIF + "@v4\"\n"},
		{name: "no repository", in: "      uses: tool@v1\n"},
		{name: "text after the reference", in: "      uses: " + uploadSARIF + "@v4 extra\n"},
		{name: "a # without a blank before it is not a comment", in: "      uses: acme/tool@" + other + "# v1\n"},
		{name: "two blanks after the dash", in: "    -  uses: acme/tool@main\n"},
		{name: "a blank before the colon", in: "      uses : acme/tool@main\n"},
		{name: "flow mapping", in: "    - {name: x, uses: acme/tool@main}\n"},
		{name: "flow mapping with a commit", in: "    - {name: x, uses: acme/tool@" + other + "}\n"},
		{name: "block scalar value", in: "      uses: >-\n        acme/tool@main\n"},
		{name: "quoted uses key", in: "      \"uses\": acme/tool@main\n"},
		{name: "uppercase uses key", in: "      USES: acme/tool@main\n"},
		{name: "multi-document YAML", in: "name: x\n---\nuses: acme/tool@main\n"},
		{name: "YAML alias", in: "a: &x\n  uses: acme/tool@main\nb: *x\n"},
		{name: "YAML merge key", in: "a: &x\n  k: v\nb:\n  <<: *x\n"},
		{name: "not YAML", in: "steps: [\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _, err := pinUses([]byte(test.in), pins)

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

// TestReadPins: the pins file holds owner/repository@tag=<commit> lines and
// comments; anything else, a repeated reference or an absent file is refused.
func TestReadPins(t *testing.T) {
	tests := []struct {
		name, text string
		want       map[string]string // nil: refused
	}{
		{name: "comments and blank lines only", text: "# pins\n\n", want: map[string]string{}},
		{name: "a pin", text: "github/codeql-action@v4=" + pinnedSHA + "\n", want: testPins()},
		{name: "a pin with a note", text: "github/codeql-action@v4=" + pinnedSHA + "  # v4.1.2, 2026-10-01\n", want: testPins()},
		{name: "short commit", text: "github/codeql-action@v4=0123abc\n"},
		{name: "a sub-action path", text: uploadSARIF + "@v4=" + pinnedSHA + "\n"},
		{name: "twice", text: "github/codeql-action@v4=" + pinnedSHA + "\ngithub/codeql-action@v4=" + strings.Repeat("c", 40) + "\n"},
		{name: "free text", text: "pin codeql to whatever v4 is\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pins.txt")
			writeFile(t, path, test.text)

			got, err := readPins(path)
			if test.want == nil {
				if err == nil {
					t.Errorf("readPins accepted %q", test.text)
				}

				return
			}

			if err != nil {
				t.Fatalf("readPins: %v", err)
			}

			if diff := cmp.Diff(test.want, got); diff != "" {
				t.Errorf("pins (-want +got):\n%s", diff)
			}
		})
	}

	if _, err := readPins(filepath.Join(t.TempDir(), "absent.txt")); err == nil {
		t.Errorf("an absent pins file was accepted")
	}

	if _, err := readPins(filepath.Join(repo, filepath.FromSlash(defaultPins))); err != nil {
		t.Errorf("the pins file of the repository: %v", err)
	}
}

// TestVersionDefaultMustMatchRelease: the tag that v0 moves to must install,
// without a version input, the release whose checksums it ships.
func TestVersionDefaultMustMatchRelease(t *testing.T) {
	tests := []struct {
		name, version string
		source        string // the version default of the source; "" leaves the source as it is
		signed        bool
		wantErr       bool
	}{
		{name: "release equals the default", version: "0.1.0", source: "0.1.0", signed: true},
		{name: "a later release with the old default", version: "0.1.1", source: "0.1.0", signed: true, wantErr: true},
		{name: "a later release with its own default", version: "0.1.1", source: "0.1.1", signed: true},
		{name: "a snapshot is only reported", version: snapshotVer},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			release, _ := fakeRelease(t, test.version, test.signed)
			opts := options(release, filepath.Join(t.TempDir(), "mirror"))

			if test.source != "" {
				opts.Source = sourceWithDefault(t, test.source)
			}

			err := Mirror(context.Background(), opts, offline(t, nil), &bytes.Buffer{})
			if !test.wantErr {
				if err != nil {
					t.Fatalf("Mirror: %v", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), "default") {
				t.Errorf("Mirror: got %v, want a refusal naming the default", err)
			}

			if _, statErr := os.Lstat(opts.Out); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("the output directory exists after a refusal")
			}
		})
	}

	for _, action := range []string{"inputs:\n  path:\n    default: .\n", "inputs:\n  version:\n    description: x\n", "inputs: ["} {
		if _, err := versionDefault([]byte(action)); err == nil {
			t.Errorf("versionDefault accepted %q", action)
		}
	}
}

// TestGoReleaserConfig ties parseChecksums and archiveNames to .goreleaser.yaml:
// the archive names, the five platforms, a checksums.txt of archives only and
// the snapshot version form. A new top-level key fails the test until someone
// has checked that it adds nothing to checksums.txt.
func TestGoReleaserConfig(t *testing.T) {
	type platform struct {
		Goos   string `yaml:"goos"`
		Goarch string `yaml:"goarch"`
	}

	var config struct {
		ProjectName string `yaml:"project_name"`
		Builds      []struct {
			Goos   []string   `yaml:"goos"`
			Goarch []string   `yaml:"goarch"`
			Ignore []platform `yaml:"ignore"`
		} `yaml:"builds"`
		Archives []struct {
			Formats         []string `yaml:"formats"`
			NameTemplate    string   `yaml:"name_template"`
			FormatOverrides []struct {
				Goos    string   `yaml:"goos"`
				Formats []string `yaml:"formats"`
			} `yaml:"format_overrides"`
		} `yaml:"archives"`
		Checksum map[string]any `yaml:"checksum"`
		Snapshot map[string]any `yaml:"snapshot"`
	}

	var keys map[string]any

	data := []byte(readFile(t, filepath.Join(repo, ".goreleaser.yaml")))
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatalf("parse .goreleaser.yaml: %v", err)
	}

	if err := yaml.Unmarshal(data, &keys); err != nil {
		t.Fatalf("parse .goreleaser.yaml: %v", err)
	}

	checked := []string{"archives", "before", "builds", "changelog", "checksum", "dist", "dockers", "env", "homebrew_casks", "metadata", "notarize", "project_name", "release", "snapshot", "version"}
	if diff := cmp.Diff(checked, slices.Sorted(maps.Keys(keys))); diff != "" {
		t.Errorf("top-level keys (-checked +got):\n%s", diff)
	}

	if config.ProjectName != "secruna" || len(config.Builds) != 1 || len(config.Archives) != 1 {
		t.Fatalf("want project secruna with one build and one archive set")
	}

	archive := config.Archives[0]
	if archive.NameTemplate != "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}" || !slices.Equal(archive.Formats, []string{"tar.gz"}) ||
		len(archive.FormatOverrides) != 1 || archive.FormatOverrides[0].Goos != "windows" || !slices.Equal(archive.FormatOverrides[0].Formats, []string{"zip"}) {
		t.Errorf("the archive names or formats of .goreleaser.yaml changed: %+v", archive)
	}

	var names []string

	for _, goos := range config.Builds[0].Goos {
		for _, goarch := range config.Builds[0].Goarch {
			if slices.Contains(config.Builds[0].Ignore, platform{goos, goarch}) {
				continue
			}

			ext := ".tar.gz"
			if goos == "windows" {
				ext = ".zip"
			}

			names = append(names, "secruna_"+snapshotVer+"_"+goos+"_"+goarch+ext)
		}
	}

	slices.Sort(names)

	if diff := cmp.Diff(slices.Sorted(slices.Values(archiveNames(snapshotVer))), names); diff != "" {
		t.Errorf("archive names (-tool +.goreleaser.yaml):\n%s", diff)
	}

	if diff := cmp.Diff(map[string]any{"name_template": sumsName, "algorithm": "sha256"}, config.Checksum); diff != "" {
		t.Errorf("checksum section (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff(map[string]any{"version_template": "{{ .Version }}-SNAPSHOT-{{ .ShortCommit }}"}, config.Snapshot); diff != "" {
		t.Errorf("snapshot section (-want +got); the dry run knows an unsigned snapshot by -SNAPSHOT-:\n%s", diff)
	}
}

func TestActionTag(t *testing.T) {
	tests := []struct{ version, want string }{
		{"0.1.0", "v0.1.0"},
		{"0.12.3", "v0.12.3"},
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

	if err := cosignVerifier(self)(context.Background(), sums, bundle, releaseIdentity("0.1.0")); err != nil {
		t.Errorf("verification with the expected arguments: %v", err)
	}

	if err := cosignVerifier(self)(context.Background(), sums, bundle, releaseIdentity("0.1.1")); err == nil {
		t.Errorf("the identity of another release was passed to cosign and accepted")
	}

	t.Setenv(fakeCosign, "fail")

	if err := cosignVerifier(self)(context.Background(), sums, bundle, releaseIdentity("0.1.0")); err == nil {
		t.Errorf("a failing cosign was accepted")
	}

	if err := cosignVerifier(filepath.Join(release, "no-cosign"))(context.Background(), sums, bundle, releaseIdentity("0.1.0")); err == nil {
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
// version tag is created once and never moved , v0 follows the newest release,
// and main keeps its history.
func TestPublishToScratchRepository(t *testing.T) {
	scratch := filepath.Join(t.TempDir(), "scratch.git")
	git(t, "init", "-q", "--bare", scratch)

	deps := offline(t, nil)
	deps.Git = runGit

	publish := func(version string) error {
		release, _ := fakeRelease(t, version, true)
		opts := options(release, filepath.Join(t.TempDir(), "mirror"))
		opts.Source = sourceWithDefault(t, version)
		opts.DryRun, opts.Remote, opts.CommitDate = false, scratch, "2026-01-01T00:00:00Z"

		return Mirror(context.Background(), opts, deps, &bytes.Buffer{})
	}
	ref := func(name string) string { return git(t, "-C", scratch, "rev-parse", name) }

	if err := publish("0.1.0"); err != nil {
		t.Fatalf("first publication: %v", err)
	}

	first := ref("refs/heads/main")
	if ref("refs/tags/v0.1.0") != first || ref("refs/tags/v0") != first {
		t.Errorf("after 0.1.0: v0.1.0 and v0 do not point at main")
	}

	files := strings.Split(git(t, "-C", scratch, "ls-tree", "-r", "--name-only", "refs/tags/v0.1.0"), "\n")
	for _, name := range []string{"action.yml", "checksums.txt", "install.sh", "scan.sh"} {
		if !slices.Contains(files, name) {
			t.Errorf("the tag v0.1.0 does not hold %s", name)
		}
	}

	if sums := git(t, "-C", scratch, "show", "refs/tags/v0.1.0:checksums.txt"); !strings.Contains(sums, "secruna_0.1.0_linux_amd64.tar.gz") {
		t.Errorf("checksums.txt of v0.1.0 does not list the 0.1.0 archives")
	}

	if err := publish("0.1.1"); err != nil {
		t.Fatalf("second publication: %v", err)
	}

	second := ref("refs/heads/main")
	if second == first || ref("refs/tags/v0.1.1") != second || ref("refs/tags/v0") != second {
		t.Errorf("after 0.1.1: v0.1.1 and v0 do not point at the new main")
	}

	if ref("refs/tags/v0.1.0") != first || ref("refs/heads/main~1") != first {
		t.Errorf("after 0.1.1: v0.1.0 moved or main lost its history")
	}

	if err := publish("0.1.0"); err == nil || !strings.Contains(err.Error(), "v0.1.0") {
		t.Errorf("publishing 0.1.0 again: got %v, want a refusal naming v0.1.0", err)
	}

	if ref("refs/tags/v0.1.0") != first || ref("refs/tags/v0") != second || ref("refs/heads/main") != second {
		t.Errorf("a refused publication changed the repository")
	}
}

// TestPublishTreeByteComparesAndPublishesTestedDir: publishing an already-tested
// directory verifies every file, mode and byte against the cosign-verified
// release inputs before pushing, and refuses any tampering without touching the
// action repository.
func TestPublishTreeByteComparesAndPublishesTestedDir(t *testing.T) {
	scratch := filepath.Join(t.TempDir(), "scratch.git")
	git(t, "init", "-q", "--bare", scratch)

	deps := offline(t, nil)
	deps.Git = runGit
	ref := func(name string) string { return git(t, "-C", scratch, "rev-parse", name) }

	// Build and publish 0.1.0 from the tested directory.
	release1, _ := fakeRelease(t, "0.1.0", true)
	tested1 := filepath.Join(t.TempDir(), "tested-0.1.0")
	buildOpts1 := options(release1, tested1)
	buildOpts1.Source = sourceWithDefault(t, "0.1.0")
	if err := Mirror(context.Background(), buildOpts1, deps, &bytes.Buffer{}); err != nil {
		t.Fatalf("dry run 0.1.0: %v", err)
	}

	pubOpts1 := buildOpts1
	pubOpts1.Out, pubOpts1.PublishTree, pubOpts1.DryRun = "", tested1, false
	pubOpts1.Remote, pubOpts1.CommitDate = scratch, "2026-01-01T00:00:00Z"
	if err := Mirror(context.Background(), pubOpts1, deps, &bytes.Buffer{}); err != nil {
		t.Fatalf("publish tested 0.1.0: %v", err)
	}

	first := ref("refs/heads/main")
	if ref("refs/tags/v0.1.0") != first || ref("refs/tags/v0") != first {
		t.Fatalf("after 0.1.0: v0.1.0 and v0 do not point at main")
	}

	// Build 0.1.1 and verify every form of tampering on the tested tree is refused.
	release2, _ := fakeRelease(t, "0.1.1", true)
	src2 := sourceWithDefault(t, "0.1.1")
	makeTested := func(t *testing.T) string {
		t.Helper()

		dir := filepath.Join(t.TempDir(), "tested-0.1.1")
		o := options(release2, dir)
		o.Source = src2
		if err := Mirror(context.Background(), o, deps, &bytes.Buffer{}); err != nil {
			t.Fatalf("dry run 0.1.1: %v", err)
		}

		return dir
	}

	tamperCases := []struct {
		name   string
		verify error
		dryRun bool
		tamper func(t *testing.T, dir string)
	}{
		{
			name: "modified action.yml byte",
			tamper: func(t *testing.T, dir string) {
				p := filepath.Join(dir, "action.yml")
				writeFile(t, p, readFile(t, p)+"\n# extra\n")
			},
		},
		{
			name: "extra file added",
			tamper: func(t *testing.T, dir string) {
				writeFile(t, filepath.Join(dir, "stray.txt"), "leftover")
			},
		},
		{
			name: "file removed",
			tamper: func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, "README.md")); err != nil {
					t.Fatalf("remove: %v", err)
				}
			},
		},
		{
			name: "symlink inserted",
			tamper: func(t *testing.T, dir string) {
				if err := os.Symlink(filepath.Join(dir, "README.md"), filepath.Join(dir, "link.md")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name:   "signature fails on publish",
			verify: errors.New("bad signature"),
		},
		{
			name:   "combined with dry run",
			dryRun: true,
		},
	}

	if runtime.GOOS != "windows" {
		tamperCases = append(tamperCases, struct {
			name   string
			verify error
			dryRun bool
			tamper func(t *testing.T, dir string)
		}{
			name: "mode changed",
			tamper: func(t *testing.T, dir string) {
				if err := os.Chmod(filepath.Join(dir, "install.sh"), 0o644); err != nil {
					t.Fatalf("chmod: %v", err)
				}
			},
		})
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := makeTested(t)
			if tc.tamper != nil {
				tc.tamper(t, dir)
			}

			o := options(release2, "")
			o.Source, o.PublishTree, o.DryRun = src2, dir, tc.dryRun
			o.Remote, o.CommitDate = scratch, "2026-01-01T00:00:00Z"

			d := offline(t, tc.verify)
			d.Git = runGit
			if err := Mirror(context.Background(), o, d, &bytes.Buffer{}); err == nil {
				t.Errorf("Mirror accepted tampered publish tree (%s)", tc.name)
			}

			if ref("refs/heads/main") != first || ref("refs/tags/v0") != first {
				t.Errorf("a refused publish-tree changed the repository")
			}
		})
	}

	// Untampered 0.1.1 tree publishes cleanly.
	cleanDir := makeTested(t)
	pubOpts2 := options(release2, "")
	pubOpts2.Source, pubOpts2.PublishTree, pubOpts2.DryRun = src2, cleanDir, false
	pubOpts2.Remote, pubOpts2.CommitDate = scratch, "2026-01-01T00:00:00Z"
	if err := Mirror(context.Background(), pubOpts2, deps, &bytes.Buffer{}); err != nil {
		t.Fatalf("publish clean tested 0.1.1: %v", err)
	}

	second := ref("refs/heads/main")
	if second == first || ref("refs/tags/v0.1.1") != second || ref("refs/tags/v0") != second {
		t.Errorf("after 0.1.1: v0.1.1 and v0 do not point at the new main")
	}
}

func TestRun(t *testing.T) {
	release, lines := fakeRelease(t, snapshotVer, false)
	pin := "github/codeql-action@v4=" + pinnedSHA
	repoPins := filepath.Join(repo, filepath.FromSlash(defaultPins))
	goodPins := filepath.Join(t.TempDir(), "pins.txt")
	writeFile(t, goodPins, pin+"  # v4.0.0, 2026-01-01\n")
	noPins := filepath.Join(t.TempDir(), "no-pin.txt")
	writeFile(t, noPins, "# no pin\n")

	tests := []struct {
		name  string
		args  []string
		token string
		want  int
	}{
		{name: "dry run on a snapshot with --pin", args: []string{"--dry-run", "--release", release, "--pins", repoPins, "--pin", pin}, want: 0},
		{name: "dry run on a snapshot with --pins file", args: []string{"--dry-run", "--release", release, "--pins", goodPins}, want: 0},
		{name: "refused: no pin in file or flag", args: []string{"--dry-run", "--release", release, "--pins", noPins}, want: 1},
		{name: "dry run with the repository pins", args: []string{"--dry-run", "--release", release, "--pins", repoPins}, want: 0},
		{name: "refused: absent pins file", args: []string{"--dry-run", "--release", release, "--pins", filepath.Join(release, "no-pins.txt")}, want: 1},
		{name: "refused: the pin is not a commit", args: []string{"--dry-run", "--release", release, "--pins", repoPins, "--pin", "github/codeql-action@v4=v4.0.0"}, want: 2},
		{name: "usage: duplicate --pin flag", args: []string{"--dry-run", "--release", release, "--pins", repoPins, "--pin", pin, "--pin", pin}, want: 2},
		{name: "usage: --publish-tree with --dry-run", args: []string{"--dry-run", "--publish-tree", release, "--release", release, "--pins", goodPins}, want: 2},
		{name: "refused: no release directory", args: []string{"--dry-run", "--release", filepath.Join(release, "none"), "--pins", repoPins, "--pin", pin}, want: 1},
		{name: "usage: publication without a repository", args: []string{"--release", release, "--pins", repoPins, "--pin", pin}, token: "secret-token-value", want: 2},
		{name: "usage: publication without a token", args: []string{"--release", release, "--pins", repoPins, "--pin", pin, "--repository", "acme/scratch"}, want: 2},
		{name: "usage: a repository that is not owner/name", args: []string{"--release", release, "--pins", repoPins, "--pin", pin, "--repository", "https://example.com/x"}, token: "secret-token-value", want: 2},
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

// TestRunVerifiesThroughCosign: the command line verifies a signed release
// with the cosign named by --cosign (this test binary standing in for it);
// a cosign that refuses, or none at all, refuses the release.
func TestRunVerifiesThroughCosign(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}

	release, lines := fakeRelease(t, "0.1.0", true)
	pin := "github/codeql-action@v4=" + pinnedSHA

	tests := []struct {
		name, mode, cosign string
		want               int
	}{
		{name: "cosign verifies", mode: "ok", cosign: self, want: 0},
		{name: "cosign refuses", mode: "fail", cosign: self, want: 1},
		{name: "no cosign", mode: "ok", cosign: filepath.Join(release, "no-cosign"), want: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(fakeCosign, test.mode)

			out := filepath.Join(t.TempDir(), "mirror")
			args := []string{
				"--dry-run", "--source", sourceWithDefault(t, "0.1.0"), "--out", out,
				"--release", release, "--version", "0.1.0", "--cosign", test.cosign, "--pins", "", "--pin", pin,
			}

			var stderr bytes.Buffer

			if got := run(context.Background(), args, "", &stderr); got != test.want {
				t.Fatalf("run: exit %d, want %d\n%s", got, test.want, stderr.String())
			}

			if test.want != 0 {
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the output directory exists after a refusal")
				}

				return
			}

			if diff := cmp.Diff(lines, dataLines(t, filepath.Join(out, sumsName))); diff != "" {
				t.Errorf("checksums.txt (-want +got):\n%s", diff)
			}
		})
	}
}

// TestReleaseWorkflowActionMirror checks the action-mirror job of release.yml:
// it reads reviewed pins from tools/gen/actionmirror/pins.txt, runs the
// mirrored action without overriding version:, and publishes the tested
// dist/action-mirror directory directly with --publish-tree. The tool is built
// before the step that holds the token, so that no Go toolchain runs with it.
func TestReleaseWorkflowActionMirror(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string            `yaml:"name"`
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
				Env  map[string]string `yaml:"env"`
				Run  string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}

	if err := yaml.Unmarshal([]byte(readFile(t, filepath.Join(repo, ".github", "workflows", "release.yml"))), &workflow); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}

	job, ok := workflow.Jobs["action-mirror"]
	if !ok {
		t.Fatalf("release.yml has no action-mirror job")
	}

	const tool = `"$RUNNER_TEMP/build/actionmirror"`

	var sawCompile, sawBuild, sawActionRun, sawPublish, sawScanTest bool

	goCommand := regexp.MustCompile(`(?m)(?:^|[\s;&|(/])go\s`)

	for _, step := range job.Steps {
		if _, holdsToken := step.Env[tokenEnv]; holdsToken {
			if goCommand.MatchString(step.Run) || step.Uses != "" {
				t.Errorf("the step with %s must run only the tool built before it:\n%s", tokenEnv, step.Run)
			}
		} else if strings.Contains(step.Run, "go build -trimpath -o "+tool+" ./tools/gen/actionmirror") {
			sawCompile = true
		}

		if strings.Contains(step.Run, "dist/action-mirror/test/scan_test.sh") {
			sawScanTest = true

			if step.Env["SCAN_TEST_TREE"] != "mirrored" {
				t.Errorf("scan_test.sh of the mirrored tree must run with SCAN_TEST_TREE=mirrored, got env %v", step.Env)
			}

			if !strings.Contains(step.Run, "SCAN_TEST_UPLOAD_COMMIT=") || !strings.Contains(step.Run, defaultPins) {
				t.Errorf("scan_test.sh of the mirrored tree must get the reviewed commit of %s:\n%s", defaultPins, step.Run)
			}
		}

		if strings.Contains(step.Run, tool+" --dry-run") {
			sawBuild = true

			if !strings.Contains(step.Run, "--pins "+defaultPins) || !strings.Contains(step.Run, "--out dist/action-mirror") {
				t.Errorf("build step must use --pins %s and --out dist/action-mirror:\n%s", defaultPins, step.Run)
			}

			if strings.Contains(step.Run, "--pin ") {
				t.Errorf("build step must not pass an ad-hoc --pin:\n%s", step.Run)
			}
		}

		if step.Uses == "./dist/action-mirror" {
			sawActionRun = true

			if _, explicitVersion := step.With["version"]; explicitVersion {
				t.Errorf("mirrored action test must omit version: so the default input is exercised")
			}
		}

		if strings.Contains(step.Run, tool+" --publish-tree") {
			sawPublish = true

			if !sawCompile || step.Env[tokenEnv] == "" {
				t.Errorf("publish step must hold %s and run the tool compiled by an earlier step", tokenEnv)
			}

			if !strings.Contains(step.Run, "--publish-tree dist/action-mirror") || !strings.Contains(step.Run, "--pins "+defaultPins) {
				t.Errorf("publish step must publish the tested tree with --publish-tree dist/action-mirror and --pins %s:\n%s", defaultPins, step.Run)
			}

			if strings.Contains(step.Run, "--out ") || strings.Contains(step.Run, "--pin ") {
				t.Errorf("publish step must not rebuild into --out or pass --pin:\n%s", step.Run)
			}
		}
	}

	if !sawCompile || !sawBuild || !sawActionRun || !sawPublish || !sawScanTest {
		t.Errorf("action-mirror steps missing: compile=%v build=%v actionRun=%v publish=%v scanTest=%v", sawCompile, sawBuild, sawActionRun, sawPublish, sawScanTest)
	}
}

// TestScanTestNeedsTheReviewedCommit: scan_test.sh checks a mirrored tree only
// against the one commit it is given; without a full commit it does not run.
func TestScanTestNeedsTheReviewedCommit(t *testing.T) {
	// A stub, never this test binary: the script would start the tests again.
	stub := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatalf("write the stub: %v", err)
	}

	script := filepath.ToSlash(filepath.Join(repo, "integrations", "scan-action", "test", "scan_test.sh"))

	for name, commit := range map[string]string{
		"absent": "", "tag": "v4", "short": pinnedSHA[:39], "pattern": "[0-9a-f]{40}", "two": pinnedSHA + "\n" + pinnedSHA,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), childTimeout)
			defer cancel()

			cmd := exec.CommandContext(ctx, "bash", script, filepath.ToSlash(stub))
			cmd.WaitDelay = time.Second
			cmd.Env = append(os.Environ(), "SCAN_TEST_TREE=mirrored", "SCAN_TEST_UPLOAD_COMMIT="+commit)

			out, err := cmd.CombinedOutput()

			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "SCAN_TEST_UPLOAD_COMMIT") {
				t.Errorf("want exit code 2 that names SCAN_TEST_UPLOAD_COMMIT, got %v:\n%.500s", err, out)
			}
		})
	}
}

// hostRunner maps the current Go host to the GitHub runner OS/arch and archive
// naming used by install.sh and .goreleaser.yaml.
func hostRunner(t *testing.T, version string) (runnerOS, runnerArch, archive, exe string) {
	t.Helper()

	var goos, ext string

	switch runtime.GOOS {
	case "linux":
		runnerOS, goos, ext, exe = "Linux", "linux", "tar.gz", "secruna"
	case "darwin":
		runnerOS, goos, ext, exe = "macOS", "darwin", "tar.gz", "secruna"
	case "windows":
		runnerOS, goos, ext, exe = "Windows", "windows", "zip", "secruna.exe"
	default:
		t.Fatalf("unsupported host OS %s", runtime.GOOS)
	}

	var goarch string

	switch runtime.GOARCH {
	case "amd64":
		runnerArch, goarch = "X64", "amd64"
	case "arm64":
		runnerArch, goarch = "ARM64", "arm64"
	default:
		t.Fatalf("unsupported host arch %s", runtime.GOARCH)
	}

	return runnerOS, runnerArch, "secruna_" + version + "_" + goos + "_" + goarch + "." + ext, exe
}

func packArchive(t *testing.T, archivePath, exeName string, binary []byte) {
	t.Helper()

	var buf bytes.Buffer

	if strings.HasSuffix(archivePath, ".zip") {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(exeName)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}

		if _, err := w.Write(binary); err != nil {
			t.Fatalf("zip write: %v", err)
		}

		if err := zw.Close(); err != nil {
			t.Fatalf("zip close: %v", err)
		}
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		hdr := &tar.Header{Name: exeName, Mode: 0o755, Size: int64(len(binary))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}

		if _, err := tw.Write(binary); err != nil {
			t.Fatalf("tar write: %v", err)
		}

		if err := tw.Close(); err != nil {
			t.Fatalf("tar close: %v", err)
		}

		if err := gw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
	}

	if err := os.WriteFile(archivePath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
}

// parseTimeoutOnly is the line of a file the scan could not read within the parse wall-time
// budget. Under --strict such a file fails the scan (exit 2) although nothing in the tree is
// wrong: on a loaded test machine a 26-line script once missed the 1 s budget.
const parseTimeoutOnly = "parse wall-time budget exceeded"

// scanStrict runs the strict scan of the mirrored tree. A run whose only fault is the parse
// wall-time budget is measured again, up to three runs in all; the budget itself is unchanged.
func scanStrict(bin, dir string) ([]byte, error) {
	var (
		out []byte
		err error
	)
	for range 3 {
		cmd := exec.CommandContext(context.Background(), bin, "scan", dir,
			"--strict", "--deterministic", "--min-severity", "info", "--fail-on", "low", "--format", "md")
		out, err = cmd.CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte(parseTimeoutOnly)) || !bytes.Contains(out, []byte("No findings were reported.")) {
			return out, err
		}
	}

	return out, err
}

// TestMirroredActionIntegration builds the real secruna CLI, mirrors a signed
// release (both 0.1.0 and a second release 0.1.1), scans the mirrored tree with
// secruna scan --strict, runs the mirrored composite action through
// test/run_action.sh WITHOUT passing version: (so install.sh uses action.yml's
// default version and verifies the filled checksums.txt), checks every output
// and the pinned upload-sarif commit, and publishes the tested tree directly.
func TestMirroredActionIntegration(t *testing.T) {
	exe := "secruna"
	if runtime.GOOS == "windows" {
		exe = "secruna.exe"
	}

	bin := filepath.Join(t.TempDir(), exe)
	build := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", bin, filepath.Join(repo, "cmd", "secruna"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build secruna: %v\n%s", err, out)
	}

	binBytes, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}

	scratch := filepath.Join(t.TempDir(), "scratch.git")
	git(t, "init", "-q", "--bare", scratch)

	deps := offline(t, nil)
	deps.Git = runGit

	for _, tc := range []struct {
		version string
		tag     string
		source  string
	}{
		{version: "0.1.0", tag: "v0.1.0", source: sourceWithDefault(t, "0.1.0")},
		{version: "0.1.1", tag: "v0.1.1", source: sourceWithDefault(t, "0.1.1")},
	} {
		t.Run("release "+tc.version, func(t *testing.T) {
			runnerOS, runnerArch, hostArchive, exeName := hostRunner(t, tc.version)

			// Build a release directory whose host archive contains the real secruna CLI.
			releaseDir := t.TempDir()
			var sumLines []string

			for _, name := range archiveNames(tc.version) {
				archivePath := filepath.Join(releaseDir, name)
				if name == hostArchive {
					packArchive(t, archivePath, exeName, binBytes)
				} else {
					writeFile(t, archivePath, "placeholder "+name)
				}

				digest, err := hashFile(archivePath)
				if err != nil {
					t.Fatalf("hash %s: %v", name, err)
				}

				sumLines = append(sumLines, digest+"  "+name)
			}

			sort.Strings(sumLines)
			writeFile(t, filepath.Join(releaseDir, sumsName), strings.Join(sumLines, "\n")+"\n")
			writeFile(t, filepath.Join(releaseDir, bundleName), "{}\n")

			// Mirror into mirrorDir inside a fresh git work tree (as dist/action-mirror is in release.yml).
			gitRoot := t.TempDir()
			git(t, "init", "-q", gitRoot)
			mirrorDir := filepath.Join(gitRoot, "action-mirror")
			buildOpts := options(releaseDir, mirrorDir)
			buildOpts.Source, buildOpts.Version = tc.source, tc.version
			if err := Mirror(context.Background(), buildOpts, deps, &bytes.Buffer{}); err != nil {
				t.Fatalf("Mirror dry run: %v", err)
			}

			// 1. Scan the mirrored tree with the real CLI; nothing above info.
			if out, err := scanStrict(bin, mirrorDir); err != nil {
				t.Fatalf("secruna scan on mirrored tree failed: %v\n%s", err, out)
			}

			// 2. Copy the high-finding fixture into a fresh git work tree.
			fixtureDir := filepath.Join(t.TempDir(), "fixture-high")
			if err := os.CopyFS(fixtureDir, os.DirFS(filepath.Join(repo, "testdata", "fixtures", "scan-action", "high"))); err != nil {
				t.Fatalf("copy fixture: %v", err)
			}

			git(t, "init", "-q", fixtureDir)

			// 3. Offline curl shim serving releaseDir/<hostArchive> at https://assets.example.test/v<version>/<hostArchive>.
			shimDir := filepath.Join(t.TempDir(), "shim")
			if err := os.MkdirAll(shimDir, 0o750); err != nil {
				t.Fatalf("mkdir shim: %v", err)
			}

			wantURL := "https://assets.example.test/v" + tc.version + "/" + hostArchive
			shimScript := "#!/usr/bin/env bash\nset -euo pipefail\n" +
				"args=\" $* \"\n" +
				"for flag in ' --proto =https ' ' --proto-redir =https ' ' --tlsv1.2 ' ' -fsSL '; do\n" +
				"  [[ $args == *\"$flag\"* ]] || { printf 'curl shim: missing %s\\n' \"$flag\" >&2; exit 2; }\n" +
				"done\n" +
				"url=${!#}\n" +
				"[[ $url == '" + wantURL + "' ]] || { printf 'curl shim: unexpected url %s\\n' \"$url\" >&2; exit 22; }\n" +
				"out=\n" +
				"while (($# > 0)); do\n" +
				"  if [[ $1 == -o ]]; then out=$2; shift; fi\n" +
				"  shift\n" +
				"done\n" +
				"cp '" + filepath.ToSlash(filepath.Join(releaseDir, hostArchive)) + "' \"$out\"\n"

			shimPath := filepath.Join(shimDir, "curl")
			if err := os.WriteFile(shimPath, []byte(shimScript), 0o755); err != nil {
				t.Fatalf("write curl shim: %v", err)
			}

			// 4. Run the mirrored action WITHOUT version: so the default version path is tested end-to-end.
			runWork := filepath.Join(t.TempDir(), "run")
			runnerTemp := filepath.Join(t.TempDir(), "temp")
			if err := os.MkdirAll(runnerTemp, 0o750); err != nil {
				t.Fatalf("mkdir temp: %v", err)
			}

			summaryFile := filepath.Join(t.TempDir(), "summary.md")
			writeFile(t, summaryFile, "")

			actCmd := exec.CommandContext(context.Background(), "bash",
				filepath.ToSlash(filepath.Join(mirrorDir, "test", "run_action.sh")),
				filepath.ToSlash(mirrorDir),
				filepath.ToSlash(runWork),
				"path="+filepath.ToSlash(fixtureDir),
				"fail-on=critical",
				"format=sarif,json",
				"upload-sarif=true",
			)
			actCmd.Env = append(os.Environ(),
				"PATH="+shimDir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"RUNNER_OS="+runnerOS,
				"RUNNER_ARCH="+runnerArch,
				"RUNNER_TEMP="+filepath.ToSlash(runnerTemp),
				"GITHUB_STEP_SUMMARY="+filepath.ToSlash(summaryFile),
				"SECRUNA_ACTION_TEST=1",
				"SECRUNA_DOWNLOAD_BASE=https://assets.example.test",
			)
			if out, err := actCmd.CombinedOutput(); err != nil {
				t.Fatalf("run_action.sh failed: %v\n%s", err, out)
			}

			stepsText := readFile(t, filepath.Join(runWork, "steps"))
			for _, want := range []string{
				"Install secruna (pinned, checksum verified)\t0",
				"Scan\t0",
				"Upload SARIF\tnot run (uses)",
				"Fail on findings\t0",
			} {
				if !strings.Contains(stepsText, want) {
					t.Errorf("steps missing %q:\n%s", want, stepsText)
				}
			}

			usesText := readFile(t, filepath.Join(runWork, "uses"))
			if want := "uses=" + uploadSARIF + "@" + pinnedSHA; !slices.Contains(strings.Split(usesText, "\n"), want) {
				t.Errorf("uses does not carry pinned commit %q:\n%s", want, usesText)
			}

			outputs := map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(readFile(t, filepath.Join(runWork, "outputs"))), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					outputs[k] = v
				}
			}

			if outputs["exit-code"] != "0" {
				t.Errorf("exit-code = %q, want 0", outputs["exit-code"])
			}

			if n, err := strconv.Atoi(outputs["findings"]); err != nil || n < 1 {
				t.Errorf("findings = %q, want >= 1", outputs["findings"])
			}

			if outputs["sarif-file"] == "" || len(readFile(t, outputs["sarif-file"])) == 0 {
				t.Errorf("sarif-file %q is empty", outputs["sarif-file"])
			}

			if !strings.Contains(readFile(t, outputs["json-file"]), "SCN-601") {
				t.Errorf("json-file does not mention SCN-601")
			}

			if !strings.Contains(readFile(t, summaryFile), "SCN-601") {
				t.Errorf("GITHUB_STEP_SUMMARY does not mention SCN-601")
			}

			// 5. Publish that exact tested mirrorDir directly and verify tags.
			pubOpts := buildOpts
			pubOpts.Out, pubOpts.PublishTree, pubOpts.DryRun = "", mirrorDir, false
			pubOpts.Remote, pubOpts.CommitDate = scratch, "2026-01-01T00:00:00Z"
			if err := Mirror(context.Background(), pubOpts, deps, &bytes.Buffer{}); err != nil {
				t.Fatalf("publish tested tree: %v", err)
			}

			if got, want := git(t, "-C", scratch, "rev-parse", "refs/tags/"+tc.tag), git(t, "-C", scratch, "rev-parse", "refs/tags/v0"); got != want {
				t.Errorf("%s (%s) != v0 (%s)", tc.tag, got, want)
			}
		})
	}
}

var (
	// expression is one ${{ }}; a quoted string inside it may hold the closing braces.
	expression = regexp.MustCompile(`(?s)\$\{\{((?:'[^']*'|[^'])*?)\}\}`)
	// wholeSecrets matches the context secrets used other than as secrets.NAME: secrets[...], toJSON(secrets), secrets.*.
	wholeSecrets = regexp.MustCompile(`(?i)\bsecrets\b\s*(?:$|[^.\s]|\.\s*\*)`)
)

// wholeSecretReads returns each place of a workflow that reads the secrets by
// index or as a whole, or that hands all of them to a reusable workflow. It reads
// the YAML tree, so that quoting, comments and line breaks hide nothing.
func wholeSecretReads(text string) ([]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("parse the workflow: %w", err)
	}

	var found []string

	var walk func(node *yaml.Node, key string)
	walk = func(node *yaml.Node, key string) {
		switch node.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				walk(node.Content[i], "")
				walk(node.Content[i+1], strings.ToLower(node.Content[i].Value))
			}
		case yaml.ScalarNode:
			var parts []string
			for _, match := range expression.FindAllStringSubmatch(node.Value, -1) {
				parts = append(parts, match[1])
			}

			if key == "if" {
				parts = append(parts, node.Value) // an if: is an expression without ${{ }} too
			}

			if slices.ContainsFunc(parts, wholeSecrets.MatchString) || (key == "secrets" && strings.EqualFold(strings.TrimSpace(node.Value), "inherit")) {
				found = append(found, fmt.Sprintf("line %d: %s", node.Line, node.Value))
			}
		case yaml.AliasNode:
			if node.Alias.Kind == yaml.ScalarNode { // a mapping or sequence is read where its anchor is
				walk(node.Alias, key)
			}
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, child := range node.Content {
				walk(child, key)
			}
		}
	}
	walk(&doc, "")

	return found, nil
}

// TestWholeSecretReads: every form that reaches a secret without writing
// secrets.NAME is found, and the named form is not.
func TestWholeSecretReads(t *testing.T) {
	const job = "jobs:\n  extra:\n    "

	for name, tc := range map[string]struct {
		text string
		want int
	}{
		"named":                  {job + "env:\n      A: ${{ secrets.ACTION_MIRROR_TOKEN }}", 0},
		"passed by name":         {job + "secrets:\n      A: ${{ secrets.A }}", 0},
		"word outside":           {job + "name: all secrets [x] ${{ github.ref }}", 0},
		"comment":                {job + "name: x # secrets: inherit, ${{ toJSON(secrets) }}", 0},
		"index":                  {job + "env:\n      A: ${{ secrets['ACTION_MIRROR_TOKEN'] }}", 1},
		"index with blank":       {job + "env:\n      A: ${{ SECRETS [ 'ACTION_MIRROR_TOKEN' ] }}", 1},
		"computed index":         {job + "env:\n      A: ${{ secrets[format('{0}_TOKEN', 'ACTION_MIRROR')] }}", 1},
		"toJSON":                 {job + "env:\n      A: ${{ toJSON(secrets) }}", 1},
		"object filter":          {job + "env:\n      A: ${{ join(secrets.*, ',') }}", 1},
		"after quoted braces":    {job + "env:\n      A: ${{ format('}}{0}', toJSON(secrets)) }}", 1},
		"second on the line":     {job + "env:\n      A: ${{ github.ref }}${{ toJSON(secrets) }}", 1},
		"over two lines":         {job + "steps:\n      - run: |\n          echo ${{ toJSON(\n            secrets) }}", 1},
		"if without braces":      {job + "if: contains(toJSON(secrets), 'x')", 1},
		"inherit":                {job + "secrets: inherit", 1},
		"inherit quoted":         {job + "secrets: \"inherit\" # all of them", 1},
		"inherit in a flow map":  {"jobs: {extra: {uses: ./x.yml, secrets: inherit}}", 1},
		"inherit by alias":       {job + "name: &all inherit\n    secrets: *all", 1},
		"inherit on a next line": {job + "secrets:\n      inherit", 1},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := wholeSecretReads(tc.text)
			if err != nil {
				t.Fatalf("wholeSecretReads: %v", err)
			}

			if len(got) != tc.want {
				t.Errorf("found %q, want %d", got, tc.want)
			}
		})
	}

	if _, err := wholeSecretReads("jobs: ["); err == nil {
		t.Errorf("a workflow that does not parse was accepted")
	}
}

// TestTokenOnlyInReleaseEnvironment: the token of the action repository is
// named only in release.yml (the tag workflow) and in the reusable signing
// workflow that it calls, only in jobs of the environment
// release; its value is read once, by the job action-mirror, and the job
// release of the signing workflow only tests that it is set. The job that
// calls the signing workflow names the secret once, to pass it: that job has
// no environment, so the value it passes is empty, and the signing workflow
// declares the name. No workflow reads the secrets by index or
// as a whole, which would hand any job every secret of its environment.
func TestTokenOnlyInReleaseEnvironment(t *testing.T) {
	dir := filepath.Join(repo, ".github", "workflows")
	signing := filepath.Join(repo, "tools", "release-workflows", ".github", "workflows", "build-sign.yml")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read the workflows: %v", err)
	}

	files := []string{signing}
	for _, entry := range entries {
		files = append(files, filepath.Join(dir, entry.Name()))
	}

	jobLine := regexp.MustCompile(`^  ["']?([A-Za-z0-9_-]+)["']?:\s*(?:#.*)?$`)
	presence := "${{ secrets." + tokenEnv + " != '' }}"
	token := strings.ToLower(tokenEnv)
	passed, declared := "      "+tokenEnv+": ${{ secrets."+tokenEnv+" }}", "      "+tokenEnv+":"
	reads, presenceChecks, passes := 0, 0, 0

	for _, file := range files {
		job, environments, name := "", map[string]bool{}, filepath.Base(file)

		type mention struct {
			job, line string
		}

		var mentions []mention

		text := readFile(t, file)

		wholeReads, err := wholeSecretReads(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		for _, read := range wholeReads {
			t.Errorf("%s reads the secrets by index or as a whole: %s", name, read)
		}

		for _, line := range strings.Split(text, "\n") {
			if match := jobLine.FindStringSubmatch(line); match != nil {
				job = match[1]
			}

			if strings.TrimSpace(line) == "environment: release" {
				environments[job] = true
			}

			if strings.Contains(strings.ToLower(line), token) {
				mentions = append(mentions, mention{job, line})
			}
		}

		for _, m := range mentions {
			switch {
			case file == signing && m.job == "workflow_call" && m.line == declared:
				continue // the declaration of the secret's name
			case name == "release.yml" && m.job == "build-sign" && !environments[m.job] && m.line == passed:
				passes++

				continue
			}

			if (name != "release.yml" && file != signing) || !environments[m.job] {
				t.Errorf("%s: job %q names %s outside the environment release", name, m.job, tokenEnv)

				continue
			}

			switch {
			case file == signing && m.job == "release" && strings.Contains(m.line, presence):
				presenceChecks++
			case file == signing:
				t.Errorf("build-sign.yml: job %q may only test that %s is set: %s", m.job, tokenEnv, strings.TrimSpace(m.line))
			case m.job != "action-mirror":
				t.Errorf("release.yml: job %q names %s (want only action-mirror)", m.job, tokenEnv)
			case strings.Contains(strings.ToLower(m.line), "secrets."+token):
				reads++
			}
		}
	}

	if reads != 1 {
		t.Errorf("secrets.%s is read %d times in the workflows, want once", tokenEnv, reads)
	}

	if passes != 1 {
		t.Errorf("the job build-sign of release.yml passes %s by name %d times, want once", tokenEnv, passes)
	}

	if presenceChecks != 1 {
		t.Errorf("job release tests %d times that %s is set before the release is published, want once", presenceChecks, tokenEnv)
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

// FuzzPinUses: no input panics, and in an accepted result an independent YAML
// AST walk confirms valid single-document YAML with no aliases or merge keys
// and every uses entry carrying a full 40-character lowercase commit.
func FuzzPinUses(f *testing.F) {
	f.Add([]byte("      uses: " + uploadSARIF + "@v4\n"))
	f.Add([]byte("    - uses: ./local\nuses: a/b@" + pinnedSHA + " # v1\n"))
	f.Add([]byte("uses:\n  uses: \"a/b@v1\"\r\n"))
	f.Add([]byte("    -  uses: a/b@main\n"))
	f.Add([]byte("      uses : a/b@main\n"))
	f.Add([]byte("    - {name: x, uses: a/b@main}\n"))
	f.Add([]byte("      uses: >-\n        a/b@main\n"))
	f.Add([]byte("name: x\n---\nuses: a/b@main\n"))

	pins := map[string]string{"github/codeql-action@v4": pinnedSHA, "a/b@v1": pinnedSHA}
	pinnedValue := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$`)

	var checkYAML func(t *testing.T, n *yaml.Node)
	checkYAML = func(t *testing.T, n *yaml.Node) {
		t.Helper()

		if n == nil {
			return
		}

		if n.Kind == yaml.AliasNode {
			t.Fatalf("accepted YAML alias on line %d", n.Line)
		}

		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Kind == yaml.ScalarNode && k.Value == "<<" {
					t.Fatalf("accepted YAML merge key on line %d", k.Line)
				}

				if k.Kind == yaml.ScalarNode && strings.EqualFold(k.Value, "uses") {
					if v.Kind != yaml.ScalarNode || !pinnedValue.MatchString(v.Value) {
						t.Fatalf("accepted unpinned uses entry on line %d: kind=%v value=%q", k.Line, v.Kind, v.Value)
					}
				}

				checkYAML(t, k)
				checkYAML(t, v)
			}

			return
		}

		for _, c := range n.Content {
			checkYAML(t, c)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		out, _, err := pinUses(data, pins)
		if err != nil {
			return
		}

		dec := yaml.NewDecoder(bytes.NewReader(out))

		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}

			t.Fatalf("accepted invalid YAML: %v", err)
		}

		var extra yaml.Node
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			t.Fatalf("accepted multi-document YAML")
		}

		checkYAML(t, &doc)
	})
}
