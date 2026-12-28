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

// TestWindowsNetworkCut runs the step that cuts the network of the installed
// programs on Windows, with doubles for the firewall, cygpath and curl: a rule
// that does not cut, a firewall command that fails and a probe that has no
// network at all stop the cell. A program that no rule names is not scanned.
func TestWindowsNetworkCut(t *testing.T) {
	t.Parallel()

	functions := stepScript(t, "cell", "The quick start, as functions")
	script := functions + "\n" + stepScript(t, "cell", "Windows: cut the network") + "\n"

	for _, tc := range []struct{ name, powershell, curl, then, want string }{
		{name: "good"},
		{name: "firewall command fails", powershell: "exit 1", want: "the firewall refused the rule of archive"},
		{name: "rule without effect", powershell: "exit 0", want: "reaches the network under its firewall rule"},
		{name: "no network at all", curl: "exit 7", want: "the probe has no network before the rule"},
		{name: "scan of a named program", then: "install archive\nscan_sample archive \"$program\""},
		{name: "scan of another program", then: "install npm\nscan_sample archive \"$program\"", want: "no firewall rule names the program of archive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.powershell == "" {
				tc.powershell = `for last; do :; done; echo "$last" >> "$RUNNER_TEMP/rules"`
			}

			if tc.curl == "" {
				tc.curl = `! grep -qF -- "-Program '$0'" "$RUNNER_TEMP/rules" 2> /dev/null`
			}

			temp, env := newCell(t, goodBinary)
			write(t, filepath.Join(temp, "fake", "powershell"), "#!/bin/sh\n"+tc.powershell+"\n", 0o700)
			write(t, filepath.Join(temp, "fake", "cygpath"), "#!/bin/sh\nprintf '%s\\n' \"$2\"\n", 0o700)
			write(t, filepath.Join(temp, "fake", "curl"), "#!/bin/sh\nexit 0\n", 0o700)
			write(t, filepath.Join(temp, "windows", "System32", "curl.exe"), "#!/bin/sh\n"+tc.curl+"\n", 0o700)

			install := "install() { program=$(program_of \"$1\"); mkdir -p \"${program%/*}\"; cp \"$QS_SERVE/secruna\" \"$program\"; }\n"

			out, err := runScript(t, script+install+tc.then, append(env,
				"RUNNER_OS=Windows", "SYSTEMROOT="+filepath.Join(temp, "windows"), "QS_NPM=win32-x64"))
			if (err == nil) != (tc.want == "") || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}

			if tc.want != "" {
				return
			}

			rules := read(t, filepath.Join(temp, "rules"))
			for _, program := range []string{"qs-archive/.secruna/bin/secruna.exe", "qs-npm/node_modules/@secruna/cli-win32-x64/bin/secruna.exe"} {
				if !strings.Contains(rules, "-Direction Outbound -Action Block -Profile Any -Program '"+filepath.Join(temp, program)+"'") {
					t.Errorf("no outbound rule blocks %s\n%s", program, rules)
				}
			}
		})
	}
}

// TestUnprivilegedQuickStart runs the step that repeats the quick start as a
// user without sudo: the archive and npm channels work, and a user that can use
// sudo, a wrong exit code and a wrong version stop the cell.
func TestUnprivilegedQuickStart(t *testing.T) {
	t.Parallel()

	functions := stepScript(t, "cell", "The quick start, as functions")
	step := stepScript(t, "cell", "Linux: the quick start as a user without sudo")

	for _, tc := range []struct{ name, old, replacement, sudoer, want string }{
		{name: "good"},
		{name: "user with sudo", sudoer: "yes", want: "the user can use sudo"},
		{name: "scan finds nothing", old: "exit 1", replacement: "exit 0", want: "the scan as a user without sudo gave 0"},
		{name: "another version", old: "1.2.3", replacement: "1.2.4", want: "want 'secruna 1.2.3 ...'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			temp, env := newCell(t, strings.Replace(goodBinary, tc.old, tc.replacement, 1))
			home := filepath.Join(temp, "home")
			// The user has a clean environment: the doubles find the served files beside themselves.
			for _, name := range []string{"curl", "npx"} {
				write(t, filepath.Join(temp, "fake", name), "#!/bin/sh\nQS_SERVE='"+filepath.Join(temp, "serve")+"'\n"+doubles()[name]+"\n", 0o700)
			}

			write(t, filepath.Join(temp, "fake", "getent"), "#!/bin/sh\necho 'qs-user:x:1:1::"+home+":/bin/bash'\n", 0o700)
			write(t, filepath.Join(temp, "fake", "sudo"), `#!/bin/sh
temp='`+temp+`'
echo "sudo $1 $2" >> "$temp/sudo.log"
case $1 in
useradd) mkdir "$temp/home" ;;
cp) shift; exec cp "$@" ;;
chown) ;;
-u) [ "$2" = qs-user ] || exit 9; shift 3; exec "$@" ;;
-n) [ -e "$temp/sudoer" ] ;;
*) exit 9 ;;
esac
`, 0o700)
			write(t, filepath.Join(temp, "sample", "README.md"), "sample\n", 0o600)
			write(t, filepath.Join(temp, "tls", "cert.pem"), "certificate\n", 0o600)

			if tc.sudoer != "" {
				write(t, filepath.Join(temp, "sudoer"), tc.sudoer, 0o600)
			}

			out, err := runScript(t, functions+"\n"+step, env)
			if (err == nil) != (tc.want == "") || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}

			if tc.want != "" {
				return
			}

			if _, err := os.Stat(filepath.Join(home, "archive", ".secruna", "bin", "secruna")); err != nil {
				t.Error(err)
			}

			if trace := read(t, filepath.Join(home, "tmp", "trace")); !strings.Contains(trace, "@secruna/cli=1.2.3") {
				t.Errorf("npm did not install the exact version: %s", trace)
			}
			// After the control, nothing that the user runs calls sudo.
			if _, after, _ := strings.Cut(read(t, filepath.Join(temp, "sudo.log")), "sudo -n true\n"); strings.Contains(after, "sudo -n") || strings.Contains(after, "unshare") {
				t.Errorf("the quick start called sudo:\n%s", after)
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
