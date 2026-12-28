// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package installmatrix

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

const releaseVersion = "1.2.3"

func readRepositoryFile(t *testing.T, rel string) string {
	t.Helper()

	content, err := os.ReadFile("../../../" + rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}

	return string(content)
}

// stepScript returns the script of the one step of a job of install-matrix.yml
// whose name starts with prefix.
func stepScript(t *testing.T, job, prefix string) string {
	t.Helper()

	var workflow struct {
		Jobs map[string]struct{ Steps []struct{ Name, Run string } }
	}

	if err := yaml.Unmarshal([]byte(readRepositoryFile(t, ".github/workflows/install-matrix.yml")), &workflow); err != nil {
		t.Fatal(err)
	}

	var found []string

	for _, step := range workflow.Jobs[job].Steps {
		if strings.HasPrefix(step.Name, prefix) {
			found = append(found, step.Run)
		}
	}

	if len(found) != 1 || found[0] == "" {
		t.Fatalf("install-matrix.yml, job %s: %d steps %q with a script, want one", job, len(found), prefix)
	}

	return found[0]
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return string(content)
}

func sha256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))

	return hex.EncodeToString(sum[:])
}

func runScript(t *testing.T, script string, env []string) (string, error) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", script)
	cmd.Dir = t.TempDir()
	cmd.Env = env

	out, err := cmd.CombinedOutput()

	return string(out), err
}

// doubles stand in for the commands that need a network, root or a clock: curl
// serves the files of $QS_SERVE, sudo accepts only the network cut, date
// advances by fixed steps and npx runs the served binary. mktemp keeps the
// scratch directory of the installer inside the cell, not in /tmp.
func doubles() map[string]string {
	return map[string]string{
		"uname": `case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 9 ;; esac`,
		"date":  `n=$(cat "$RUNNER_TEMP/clock" 2> /dev/null || echo 100); echo "$n"; echo $((n + ${STEP:-7})) > "$RUNNER_TEMP/clock"`,
		"mktemp": `[ $# -eq 2 ] && [ "$1" = -d ] || exit 9
exec /usr/bin/mktemp -d "$RUNNER_TEMP/${2##*/}"`,
		"curl": `out= url=
while [ $# -gt 0 ]; do
  case $1 in
  -o) out=$2; shift ;;
  -fsSLO) out=remote ;;
  http://127.0.0.1:8480/* | https://127.0.0.1:8443/*) url=$1 ;;
  http*) echo "curl: $1 is not the local server" >&2; exit 7 ;;
  esac
  shift
done
[ "$out" != remote ] || out=${url##*/}
path=${url#*://*/}
cp "$QS_SERVE/$path" "$out"`,
		"sudo": `[ "$1 $2 $3" = "unshare --net --" ] || exit 9
shift 3
while [ "$1" != -- ]; do shift; done
shift
echo cut >> "$RUNNER_TEMP/trace"
exec "$@"`,
		"npm": `dep=$(sed -n 's/.*"devDependencies":{"\(@secruna\/cli\)":"\([^"]*\)"}}$/\1=\2/p' package.json)
echo "npm $* registry=$npm_config_registry $dep" >> "$RUNNER_TEMP/trace"`,
		"npx": `[ "$1 $2 $3" = "--offline --no-install secruna" ] || exit 9
shift 3
exec "$QS_SERVE/secruna" "$@"`,
	}
}

func tarGz(t *testing.T, name, content string) string {
	t.Helper()

	var archive bytes.Buffer

	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)

	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}

	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return archive.String()
}

// newCell prepares a scratch Linux runner that serves a release whose binary
// is a shell script. It returns the directory and the environment of a step.
func newCell(t *testing.T, binary string) (string, []string) {
	t.Helper()

	temp := t.TempDir()
	serve := filepath.Join(temp, "serve")

	for name, body := range doubles() {
		write(t, filepath.Join(temp, "fake", name), "#!/bin/sh\n"+body+"\n", 0o700)
	}

	name, archive := "secruna_"+releaseVersion+"_linux_amd64.tar.gz", tarGz(t, "secruna", binary)
	installer := strings.NewReplacer("@VERSION@", releaseVersion, "@CHECKSUMS@", sha256Hex(archive)+"  "+name, "@HELPER@", "true").
		Replace(readRepositoryFile(t, "integrations/ci/install-ci.sh.tmpl"))

	write(t, filepath.Join(serve, "secruna"), binary, 0o700)
	write(t, filepath.Join(serve, "v"+releaseVersion, name), archive, 0o600)
	write(t, filepath.Join(serve, "v"+releaseVersion, "install-ci.sh"), installer, 0o600)

	return temp, []string{
		"PATH=" + filepath.Join(temp, "fake") + ":/usr/bin:/bin", "HOME=" + temp, "RUNNER_TEMP=" + temp, "RUNNER_OS=Linux",
		"GITHUB_OUTPUT=" + filepath.Join(temp, "output"), "QS_KEY=linux_x64", "QS_PLATFORM=linux x86_64", "QS_MODE=release",
		"QS_VERSION=" + releaseVersion, "QS_EXE=", "QS_GOOS=linux", "QS_GOARCH=amd64", "QS_NPM=linux-x64", "QS_OFFLINE=unshare --net",
		"QS_SERVE=" + serve, "QS_SAMPLE=" + filepath.Join(temp, "sample"), "QS_BASE=http://127.0.0.1:8480",
		"SECRUNA_CI_INSTALL_TEST=1", "SECRUNA_DOWNLOAD_BASE=https://127.0.0.1:8443",
	}
}

// goodBinary behaves as the matrix expects of secruna: its version, and a scan
// of the sample repository that reports SCN-601 and exits 1.
const goodBinary = `#!/bin/sh
case "$1" in
version) echo "secruna 1.2.3 (commit 0)" ;;
scan) echo "SCN-601 $2"; exit 1 ;;
*) exit 2 ;;
esac
`

// TestCellRehearsal runs the quick-start steps of a Linux cell in order: both
// channels install, run under the network cut and write their rows; a wrong
// binary or time stops the cell.
func TestCellRehearsal(t *testing.T) {
	t.Parallel()

	steps := []string{
		stepScript(t, "cell", "The quick start, as functions"),
		stepScript(t, "cell", "Quick start: release installer"),
		stepScript(t, "cell", "Quick start: npm"),
		stepScript(t, "cell", "Quick start time of the cell"),
		stepScript(t, "cell", "Rows of this cell"),
	}

	for _, tc := range []struct{ name, old, replacement, step, want string }{
		{name: "good"},
		{name: "scan finds nothing", old: "exit 1", replacement: "exit 0", want: "want exit 1"},
		{name: "scan fails", old: "exit 1", replacement: "exit 3", want: "want exit 1"},
		{name: "report without the rule", old: "SCN-601", replacement: "SCN-000", want: "does not name SCN-601"},
		{name: "another version", old: "1.2.3", replacement: "1.2.4", want: "want 'secruna 1.2.3 ...'"},
		{name: "version fails", old: `echo "secruna 1.2.3 (commit 0)"`, replacement: "exit 4", want: "secruna version failed"},
		{name: "300 seconds", step: "STEP=75", want: "the quick start of the cell took 300 s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			binary := strings.Replace(goodBinary, tc.old, tc.replacement, 1)
			if tc.old != "" && binary == goodBinary {
				t.Fatalf("the binary does not contain %q", tc.old)
			}

			temp, env := newCell(t, binary)
			if tc.step != "" {
				env = append(env, tc.step)
			}

			var (
				log strings.Builder
				err error
			)

			for _, step := range steps {
				var out string

				out, err = runScript(t, step, env)
				log.WriteString(out)

				if err != nil {
					break
				}
			}

			if tc.want != "" {
				if err == nil || !strings.Contains(log.String(), tc.want) {
					t.Fatalf("err = %v, want a failure that says %q\n%s", err, tc.want, log.String())
				}

				return
			}

			if err != nil {
				t.Fatalf("%v\n%s", err, log.String())
			}

			want := "linux_x64<<ROWS_END\n| linux x86_64 | archive | 7 | 1 | unshare --net |\n| linux x86_64 | npm | 7 | 1 | unshare --net |\nROWS_END\n"
			if diff := cmp.Diff(want, read(t, filepath.Join(temp, "output"))); diff != "" {
				t.Errorf("rows (-want +got):\n%s", diff)
			}

			// Version and scan of each channel run under the network cut; npm installs the
			// exact version from the local registry.
			want = "cut\ncut\nnpm install --ignore-scripts registry=http://127.0.0.1:8480/npm/ @secruna/cli=1.2.3\ncut\ncut\n"
			if diff := cmp.Diff(want, read(t, filepath.Join(temp, "trace"))); diff != "" {
				t.Errorf("trace (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTable checks the table of the release notes: a missing or surplus row or
// a failed cell fails the job, and a cell without rows is not assessed.
func TestTable(t *testing.T) {
	t.Parallel()

	script := stepScript(t, "table", "The table of the release notes")
	rows := func(platform string, channels ...string) string {
		var out strings.Builder
		for _, channel := range channels {
			out.WriteString("| " + platform + " | " + channel + " | 7 | 1 | cut |\n")
		}

		return out.String()
	}
	head := "| Platform | Channel | Install seconds | Scan exit code | Network during scan |\n|---|---|---|---|---|\n"
	linux, macos, windows := rows("linux", "archive", "npm"), rows("macOS", "archive", "npm", "cask"), rows("Windows", "archive", "npm")
	full := head + linux + linux + macos + macos + windows

	for _, tc := range []struct{ name, variable, value, table, want string }{
		{name: "complete", table: full},
		{name: "failed cell", variable: "CELLS", value: "failure", table: full, want: "a matrix cell did not succeed (failure)"},
		{name: "no result", variable: "CELLS", table: full, want: "a matrix cell did not succeed ()"},
		{
			name: "no rows", variable: "ROWS_WINDOWS_X64", want: "WINDOWS_X64: 0 rows, want 2",
			table: head + linux + linux + macos + macos + "| WINDOWS_X64 | all | - | not assessed | - |\n",
		},
		{
			name: "no cask row", variable: "ROWS_MACOS_X64", value: linux, want: "MACOS_X64: 2 rows, want 3",
			table: head + linux + linux + macos + linux + windows,
		},
		{
			name: "surplus row", variable: "ROWS_LINUX_X64", value: macos, want: "LINUX_X64: 3 rows, want 2",
			table: head + macos + linux + macos + macos + windows,
		},
		{name: "public release without image rows", variable: "RELEASE_MODE", value: "public", table: full, want: "LINUX_X64: 2 rows, want 3"},
		{name: "snapshot without image rows", variable: "INPUT_VERSION", value: "snapshot", table: full, want: "LINUX_ARM64: 2 rows, want 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			temp := t.TempDir()
			env := []string{
				"PATH=/usr/bin:/bin", "RUNNER_TEMP=" + temp, "GITHUB_OUTPUT=" + temp + "/output", "GITHUB_STEP_SUMMARY=" + temp + "/summary",
				"INPUT_VERSION=v1.2.3", "RELEASE_MODE=private", "CELLS=success", "ROWS_LINUX_X64=" + linux, "ROWS_LINUX_ARM64=" + linux,
				"ROWS_MACOS_ARM64=" + macos, "ROWS_MACOS_X64=" + macos, "ROWS_WINDOWS_X64=" + windows,
			}

			if tc.variable != "" {
				env = append(env, tc.variable+"="+tc.value) // the last value of a name counts
			}

			out, err := runScript(t, script, env)
			if (err == nil) != (tc.want == "") || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}

			for file, want := range map[string]string{"install-matrix.md": tc.table, "summary": tc.table, "output": "table<<TABLE_END\n" + tc.table + "TABLE_END\n"} {
				if diff := cmp.Diff(want, read(t, filepath.Join(temp, file))); diff != "" {
					t.Errorf("%s (-want +got):\n%s", file, diff)
				}
			}
		})
	}
}

// TestReleaseFiles checks the comparison of a release with its signed
// checksums.txt: every archive, the SHA-256 values of the cask, one SBOM per
// archive and, except for the signed darwin binaries, the installed binary
// against the list that the independent rebuild compared.
func TestReleaseFiles(t *testing.T) {
	t.Parallel()

	functions := stepScript(t, "cell", "The quick start, as functions")
	if !strings.Contains(stepScript(t, "cell", "The files of the release"), `check_files "$QS_SERVE" "$RUNNER_TEMP/secruna.rb"`) ||
		!strings.Contains(stepScript(t, "cell", "The installed binary"), `check_unsigned "$QS_SERVE/checksums-unsigned.txt" "$RUNNER_TEMP/qs-archive/.secruna/bin/secruna$QS_EXE"`) {
		t.Fatal("the cell does not check the files of the release")
	}

	const sbom = `{"spdxVersion":"SPDX-2.3"}`

	archive := func(target string) string { return "secruna_" + releaseVersion + "_" + target }
	files := map[string]string{"bin": "linux/amd64", "checksums.txt": "", "checksums-unsigned.txt": ""}

	for _, target := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"} {
		name, _, _ := strings.Cut(target, ".")
		platform := strings.Replace(name, "_", "/", 1)
		files[archive(target)] = target
		files[archive(target)+".spdx.json"] = sbom
		files["checksums.txt"] += sha256Hex(target) + "  " + archive(target) + "\n"
		files["checksums-unsigned.txt"] += sha256Hex(platform) + "  " + platform + "\n"
	}

	intel, arm := sha256Hex("darwin_amd64.tar.gz"), sha256Hex("darwin_arm64.tar.gz")
	files["cask"] = "sha256 \"" + intel + "\"\nsha256 \"" + arm + "\"\n"

	for _, tc := range []struct{ name, file, old, replacement, env, want string }{
		{name: "good"},
		{name: "changed archive", file: archive("linux_arm64.tar.gz"), old: "linux", replacement: "changed", want: "secruna_1.2.3_linux_arm64.tar.gz differs from checksums.txt"},
		{name: "archive not listed", file: "checksums.txt", old: "windows_amd64", replacement: "windows_386", want: "checksums.txt does not list secruna_1.2.3_windows_amd64.zip once"},
		{name: "archive listed twice", file: "checksums.txt", old: "darwin_arm64", replacement: "darwin_amd64", want: "checksums.txt does not list secruna_1.2.3_darwin_amd64.tar.gz once"},
		{name: "cask without an architecture", file: "cask", old: intel, replacement: arm, want: "secruna.rb has no SHA-256 of secruna_1.2.3_darwin_amd64.tar.gz"},
		{name: "cask with another sum", file: "cask", old: "sha256 ", replacement: "sha256 \"" + strings.Repeat("0", 64) + "\"\nsha256 ", want: "secruna.rb names a SHA-256 that is not in checksums.txt"},
		{name: "empty SBOM", file: archive("windows_amd64.zip.spdx.json"), old: sbom, want: "no SPDX SBOM of secruna_1.2.3_windows_amd64.zip"},
		{name: "snapshot without SBOM", file: archive("windows_amd64.zip.spdx.json"), old: sbom, env: "QS_MODE=snapshot"},
		{name: "another binary", file: "bin", old: "linux", replacement: "changed", want: "the installed binary differs from checksums-unsigned.txt"},
		{name: "binary not listed", file: "checksums-unsigned.txt", old: "linux/amd64", replacement: "linux/386", want: "checksums-unsigned.txt does not list linux/amd64 once"},
		{name: "signed darwin binary", file: "bin", old: "linux", replacement: "signed", env: "QS_GOOS=darwin", want: ""},
		{name: "darwin not listed", file: "checksums-unsigned.txt", old: "darwin/amd64", replacement: "darwin/386", env: "QS_GOOS=darwin", want: "checksums-unsigned.txt does not list darwin/amd64 once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			temp, env := newCell(t, goodBinary)
			if tc.env != "" {
				env = append(env, tc.env)
			}

			for name, content := range files {
				if name == tc.file {
					changed := strings.Replace(content, tc.old, tc.replacement, 1)
					if changed == content {
						t.Fatalf("%s does not contain %q", name, tc.old)
					}

					content = changed
				}

				write(t, filepath.Join(temp, "release", name), content, 0o600)
			}

			script := functions + "\n. \"$RUNNER_TEMP/qs.sh\"\ncd \"$RUNNER_TEMP/release\"\ncheck_files . cask\ncheck_unsigned checksums-unsigned.txt bin\n"

			out, err := runScript(t, script, env)
			if (err == nil) != (tc.want == "") || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
		})
	}
}

// TestRegistryDocuments checks the local npm registry: one document per
// package, with the manifest from which npm picks the platform package and the
// integrity of the served tarball.
func TestRegistryDocuments(t *testing.T) {
	t.Parallel()

	_, rest, begin := strings.Cut(stepScript(t, "cell", "Harness: npm tarballs"), "<< 'JS'\n")
	program, _, end := strings.Cut(rest, "\nJS\n")

	if !begin || !end {
		t.Fatal("the harness has no registry program")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is needed on PATH: %v", err)
	}

	dir := t.TempDir()
	manifests := map[string]string{
		"cli":           `{"name":"@secruna/cli","version":"1.2.3","optionalDependencies":{"@secruna/cli-linux-x64":"1.2.3"}}`,
		"cli-linux-x64": `{"name":"@secruna/cli-linux-x64","version":"1.2.3","os":["linux"],"cpu":["x64"]}`,
	}

	for name, manifest := range manifests {
		write(t, filepath.Join(dir, "packages", name, "package.json"), manifest, 0o600)
		write(t, filepath.Join(dir, "serve", "secruna-"+name+"-1.2.3.tgz"), "tarball of "+name, 0o600)
	}

	run := func() (string, error) {
		cmd := exec.CommandContext(t.Context(), node, "-", filepath.Join(dir, "serve"), filepath.Join(dir, "packages"), "http://127.0.0.1:8480")
		cmd.Stdin = strings.NewReader(program)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	if out, err := run(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	for name, manifest := range manifests {
		var version map[string]any

		if err := json.Unmarshal([]byte(manifest), &version); err != nil {
			t.Fatal(err)
		}

		sum := sha512.Sum512([]byte("tarball of " + name))
		version["dist"] = map[string]any{
			"tarball":   "http://127.0.0.1:8480/secruna-" + name + "-1.2.3.tgz",
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}
		want := map[string]any{
			"name": "@secruna/" + name, "dist-tags": map[string]any{"latest": "1.2.3"}, "versions": map[string]any{"1.2.3": version},
		}

		var got map[string]any

		if err := json.Unmarshal([]byte(read(t, filepath.Join(dir, "serve", "npm", "@secruna", name))), &got); err != nil {
			t.Fatal(err)
		}

		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}

	if err := os.Remove(filepath.Join(dir, "serve", "secruna-cli-linux-x64-1.2.3.tgz")); err != nil {
		t.Fatal(err)
	}

	if out, err := run(); err == nil {
		t.Fatalf("a package without its tarball was accepted\n%s", out)
	}
}
