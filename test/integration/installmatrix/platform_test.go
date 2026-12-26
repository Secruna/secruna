// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package installmatrix

import (
	"debug/macho"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// build compiles cmd/secruna for a platform as a release does (no cgo).
func build(t *testing.T, env ...string) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna")
	args := append([]string{"CGO_ENABLED=0"}, env...)
	args = append(args, "../../../tools/go", "build", "-o", bin, "../../../cmd/secruna")

	cmd := exec.CommandContext(t.Context(), "env", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/secruna %v: %v\n%s", env, err, out)
	}

	return bin
}

// minimumMacOS returns the oldest macOS a Mach-O file declares, as otool -l
// prints it: field minos of the load command LC_BUILD_VERSION (0x32).
func minimumMacOS(t *testing.T, path string) string {
	t.Helper()

	file, err := macho.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = file.Close() }()

	for _, load := range file.Loads {
		raw := load.Raw()
		if len(raw) >= 16 && file.ByteOrder.Uint32(raw) == 0x32 {
			minos := file.ByteOrder.Uint32(raw[12:])

			return fmt.Sprintf("%d.%d", minos>>16, minos>>8&0xff)
		}
	}

	t.Fatalf("%s has no LC_BUILD_VERSION", path)

	return ""
}

// TestMacOSFloor checks the oldest macOS that the darwin binaries declare
// (NFR-0.3: macOS 13): the binaries of this commit pass the check of the macOS
// cells, and a newer, missing, repeated or unreadable version fails it. No
// hosted runner has macOS 13, so nothing here runs the binary on it.
func TestMacOSFloor(t *testing.T) {
	t.Parallel()

	functions := stepScript(t, "cell", "The quick start, as functions")
	if !strings.Contains(stepScript(t, "cell", "macOS: the installed binary"), `check_macos_floor "$RUNNER_TEMP/qs-archive/.secruna/bin/secruna"`) {
		t.Fatal("the macOS cells do not check the oldest macOS of the installed binary")
	}

	line := func(version string) string { return "    minos " + version + "\n" }

	for _, tc := range []struct{ name, arch, otool, want string }{
		{name: "this commit, x86_64", arch: "amd64"},
		{name: "this commit, arm64", arch: "arm64"},
		{name: "older", otool: line("12.7")},
		{name: "floor", otool: line("13.0")},
		{name: "minor above the floor", otool: line("13.1"), want: "needs macOS 13.1, want 13.0 or older"},
		{name: "major above the floor", otool: line("14.0"), want: "needs macOS 14.0, want 13.0 or older"},
		{name: "no version", otool: "      cmd LC_SEGMENT_64\n", want: "declares no readable oldest macOS"},
		{name: "two versions", otool: line("12.0") + line("14.0"), want: "declares no readable oldest macOS"},
		{name: "not a version", otool: line("n/a"), want: "declares no readable oldest macOS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.arch != "" {
				tc.otool = line(minimumMacOS(t, build(t, "GOOS=darwin", "GOARCH="+tc.arch)))
			}

			temp, env := newCell(t, goodBinary)
			write(t, filepath.Join(temp, "otool.txt"), "      cmd LC_BUILD_VERSION\n"+tc.otool, 0o600)
			write(t, filepath.Join(temp, "fake", "otool"), "#!/bin/sh\n[ \"$1 $2\" = \"-l bin\" ] || exit 9\ncat \"$RUNNER_TEMP/otool.txt\"\n", 0o700)

			out, err := runScript(t, functions+"\n. \"$RUNNER_TEMP/qs.sh\"\ncheck_macos_floor bin\n", env)
			if (err == nil) != (tc.want == "") || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
		})
	}
}

// TestDraftDownload checks the token of the release download: the job itself
// stays at contents: read, a caller's draft_token takes its place, and a
// release that the token cannot see stops the cell.
func TestDraftDownload(t *testing.T) {
	t.Parallel()

	const step = "Harness: download the release"

	var workflow struct {
		Jobs map[string]struct {
			Permissions map[string]string
			Steps       []struct {
				Name string
				Env  map[string]string
			}
		}
	}

	if err := yaml.Unmarshal([]byte(readRepositoryFile(t, ".github/workflows/install-matrix.yml")), &workflow); err != nil {
		t.Fatal(err)
	}

	cell := workflow.Jobs["cell"]
	if len(cell.Permissions) != 1 || cell.Permissions["contents"] != "read" {
		t.Errorf("permissions of the cell = %v, want contents: read only", cell.Permissions)
	}

	for _, s := range cell.Steps {
		want := ""
		if strings.HasPrefix(s.Name, step) {
			want = "${{ secrets.draft_token || github.token }}"
		}

		if s.Env["GH_TOKEN"] != want {
			t.Errorf("step %q: GH_TOKEN = %q, want %q", s.Name, s.Env["GH_TOKEN"], want)
		}
	}

	for token, visible := range map[string]bool{"caller": true, "job": false} {
		t.Run(token, func(t *testing.T) {
			t.Parallel()

			temp, env := newCell(t, goodBinary)
			write(t, filepath.Join(temp, "fake", "gh"), "#!/bin/sh\n[ \"$GH_TOKEN\" = caller ] || { echo 'release not found' >&2; exit 1; }\n: > \"$QS_SERVE/secruna.rb\"\n", 0o700)
			write(t, filepath.Join(temp, "fake", "go"), "#!/bin/sh\necho \"go $*\"\n", 0o700)

			out, err := runScript(t, stepScript(t, "cell", step), append(env,
				"GH_TOKEN="+token, "GITHUB_REPOSITORY=acme/app", "INPUT_VERSION=v"+releaseVersion, "QS_COSIGN=cosign"))
			if (err == nil) != visible || strings.Contains(out, "go run ./tools/gen/installci") != visible {
				t.Fatalf("err = %v, visible = %v\n%s", err, visible, out)
			}
		})
	}
}

// TestSampleRepoScan scans the risky fixture with the real CLI: prepared as
// the cell does, it reports SCN-601; below testdata it does not disturb the
// self-scan of the release, which does fail when its workflow is a workflow of
// the repository.
func TestSampleRepoScan(t *testing.T) {
	t.Parallel()

	const (
		fixture  = "testdata/fixtures/sample-repo"
		workflow = ".github/workflows/audit.yml"
	)

	bin := build(t)
	selfScan := releaseSelfScan(t)

	for _, tc := range []struct {
		name, script string
		files        map[string]string // path in the scanned tree: path in the repository
		want         bool              // SCN-601 and exit 1
	}{
		{
			name: "sample repository", script: `"$RUNNER_TEMP/secruna" scan .`, want: true,
			files: map[string]string{workflow: fixture + "/" + workflow, ".mcp.json": fixture + "/dot-mcp.json", ".claude/settings.json": fixture + "/dot-claude/settings.json"},
		},
		{
			name: "self-scan with the fixture", script: selfScan,
			files: map[string]string{
				".secruna/scan.yaml": ".secruna/scan.yaml", fixture + "/" + workflow: fixture + "/" + workflow,
				fixture + "/dot-mcp.json": fixture + "/dot-mcp.json", fixture + "/dot-claude/settings.json": fixture + "/dot-claude/settings.json",
			},
		},
		{
			name: "self-scan with the fixture's workflow at the root", script: selfScan, want: true,
			files: map[string]string{".secruna/scan.yaml": ".secruna/scan.yaml", workflow: fixture + "/" + workflow},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root, runner := t.TempDir(), t.TempDir()
			if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}

			for to, from := range tc.files {
				write(t, filepath.Join(root, to), readRepositoryFile(t, from), 0o600)
			}
			// A fixed date for the choice of the feed; the command line is the workflow's own.
			write(t, filepath.Join(runner, "secruna"), "#!/bin/sh\nexec \"$SECRUNA_TEST_BINARY\" \"$@\" --today 2026-12-03\n", 0o700)

			out, err := runScript(t, "cd \"$SCAN_ROOT\"\n"+tc.script, []string{
				"PATH=/usr/bin:/bin", "HOME=" + runner, "RUNNER_TEMP=" + runner, "SCAN_ROOT=" + root, "SECRUNA_TEST_BINARY=" + bin,
			})

			code := 0

			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}

			if tc.want != (code == 1) || !tc.want && code != 0 || strings.Contains(out, "· SCN-601 ") != tc.want {
				t.Fatalf("exit %d, want SCN-601 and exit 1: %v\n%s", code, tc.want, out)
			}
		})
	}
}

// releaseSelfScan returns the scan command of the job self-scan of release.yml.
func releaseSelfScan(t *testing.T) string {
	t.Helper()

	var workflow struct {
		Jobs map[string]struct{ Steps []struct{ Run string } }
	}

	if err := yaml.Unmarshal([]byte(readRepositoryFile(t, ".github/workflows/release.yml")), &workflow); err != nil {
		t.Fatal(err)
	}

	for _, step := range workflow.Jobs["self-scan"].Steps {
		if strings.HasPrefix(step.Run, `"$RUNNER_TEMP/secruna" scan .`) {
			return step.Run
		}
	}

	t.Fatal("release.yml: the job self-scan does not scan the repository")

	return ""
}
