// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

func buildReproduceBinary(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "reproduce")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./cmd/reproduce")

	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/reproduce: %v: %s", err, out)
	}

	return bin
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
		"HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=Alice",
		"GIT_AUTHOR_EMAIL=alice@example.com",
		"GIT_COMMITTER_NAME=Alice",
		"GIT_COMMITTER_EMAIL=alice@example.com",
		"GIT_AUTHOR_DATE=2026-01-02T03:04:05Z",
		"GIT_COMMITTER_DATE=2026-01-02T03:04:05Z",
	}

	// Git diagnostics must not become part of a revision used by make or ldflags.
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("git %q: %v: %s", args, err, exitErr.Stderr)
		}
		t.Fatalf("git %q: %v", args, err)
	}

	return strings.TrimSpace(string(out))
}

func TestRunGitSeparatesDiagnostics(t *testing.T) {
	t.Parallel()

	out := runGit(t, t.TempDir(), "-c",
		"alias.fixture=!printf 'fixture diagnostic\\n' >&2; printf 'abcdef0\\n'", "fixture")
	if out != "abcdef0" {
		t.Fatalf("git stdout = %q, want only the revision", out)
	}
}

func writeFile(t *testing.T, dir, rel string, data []byte, mode os.FileMode) {
	t.Helper()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = root.Close() }()

	if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := root.WriteFile(rel, data, mode); err != nil {
		t.Fatal(err)
	}
}

func copyRepoFile(t *testing.T, src, dir, rel string, mode os.FileMode) {
	t.Helper()

	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}

	writeFile(t, dir, rel, data, mode)
}

func repoToolchain(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "toolchain" {
			return fields[1]
		}
	}

	t.Fatal("go.mod has no toolchain line")

	return ""
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}

	return -1
}

// Exercise the real Makefile `reproduce` target end to end with an offline
// docker double that executes the real container.sh and tools/pins.sh inside
// the cloned worktree.
func TestMakeReproduceTarget(t *testing.T) {
	t.Parallel()

	reproduceBin := buildReproduceBinary(t)
	toolchain := repoToolchain(t)
	wantImage := "docker.io/library/golang:" + strings.TrimPrefix(toolchain, "go") + "-bookworm"

	repo := t.TempDir()
	root := filepath.Join("..", "..", "..")

	copyRepoFile(t, filepath.Join(root, "Makefile"), repo, "Makefile", 0o644)
	copyRepoFile(t, filepath.Join(root, "tools", "pins.sh"), repo, filepath.Join("tools", "pins.sh"), 0o755)
	copyRepoFile(t, filepath.Join(root, "tools", "repo-checks", "reproduce", "container.sh"), repo, filepath.Join("tools", "repo-checks", "reproduce", "container.sh"), 0o755)
	writeFile(t, repo, "go.mod", []byte("module example.com/reproduce-test\n\ngo 1.27.0\n\ntoolchain "+toolchain+"\n"), 0o644)
	writeFile(t, repo, filepath.Join("tools", "pinned-tools.txt"), []byte("goreleaser example.com/goreleaser@v2.0.0\n"), 0o644)
	writeFile(t, repo, filepath.Join("integrations", "azure-devops", "package.json"), []byte(`{"packageManager":"pnpm@10.0.0"}`+"\n"), 0o644)
	writeFile(t, repo, ".gitignore", []byte("/bin\n/dist/\n/.cache/\n"), 0o644)

	runGit(t, repo, "init", "-q")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-q", "-m", "chore: initial fixture")
	runGit(t, repo, "tag", "-a", "v0.1.0", "-m", "release v0.1.0")
	shortCommit := runGit(t, repo, "rev-parse", "--short=7", "HEAD")

	sumsFile := filepath.Join(repo, "checksums-unsigned.txt")
	writeFile(t, repo, "checksums-unsigned.txt", []byte(reproduce.Format(wantSums())), 0o644)

	fakeBin := t.TempDir()

	// Fake go inside the container: verifies pins.sh flags and installs a fake
	// goreleaser that emits the five binaries in GoReleaser v2 dist layout.
	fakeGo := `#!/bin/sh
set -eu
[ "$*" = 'install example.com/goreleaser@v2.0.0' ]
[ "$GOTOOLCHAIN" = "` + toolchain + `" ]
[ "$GOFLAGS" = -mod=readonly ]
[ "${CGO_ENABLED:-}" = 0 ]
[ "$GOPROXY" = https://proxy.golang.org ]
[ "$GOSUMDB" = sum.golang.org ]
[ "$GOBIN" = "$PWD/bin" ]
cat > "$GOBIN/goreleaser" <<'SCRIPT'
#!/bin/sh
set -eu
mode_arg="$*"
mkdir -p \
	dist/release/secruna_darwin_amd64_v1 \
	dist/release/secruna_darwin_arm64_v8.0 \
	dist/release/secruna_linux_amd64_v1 \
	dist/release/secruna_linux_arm64_v8.0 \
	dist/release/secruna_windows_amd64_v1
printf '%s' 'darwin-amd64' > dist/release/secruna_darwin_amd64_v1/secruna
printf '%s' 'darwin-arm64' > dist/release/secruna_darwin_arm64_v8.0/secruna
if [ "${FAKE_TAMPER:-0}" = 1 ]; then
	printf '%s' 'linux-amd64 host-a.example.com' > dist/release/secruna_linux_amd64_v1/secruna
else
	printf '%s' 'linux-amd64' > dist/release/secruna_linux_amd64_v1/secruna
fi
printf '%s' 'linux-arm64' > dist/release/secruna_linux_arm64_v8.0/secruna
printf '%s' 'windows-amd64' > dist/release/secruna_windows_amd64_v1/secruna.exe
printf '%s\n' "$mode_arg" > dist/release/goreleaser-args.txt
SCRIPT
chmod +x "$GOBIN/goreleaser"
`
	fakeGoDir := t.TempDir()
	writeFile(t, fakeGoDir, "go", []byte(fakeGo), 0o755)

	// Fake docker: validates every docker run argument, asserts release tag on
	// detached clone when mode=release, and runs the mounted container.sh.
	fakeDocker := `#!/bin/sh
set -eu
[ "$1" = run ] || { echo "fake docker: want run, got $1" >&2; exit 9; }
shift
rm_flag=0
user_flag=0
home_ok=0
gopath_ok=0
xdg_ok=0
gocache_ok=0
gomodcache_ok=0
workdir=""
src_host=""
script_host=""
while [ $# -gt 0 ]; do
	case "$1" in
	--rm) rm_flag=1; shift ;;
	--user) user_flag=1; shift 2 ;;
	-e)
		case "$2" in
		HOME=/tmp) home_ok=1 ;;
		GOPATH=/tmp/go) gopath_ok=1 ;;
		XDG_CACHE_HOME=/tmp/.cache) xdg_ok=1 ;;
		GOCACHE=/tmp/go-build) gocache_ok=1 ;;
		GOMODCACHE=/tmp/go-mod) gomodcache_ok=1 ;;
		esac
		shift 2
		;;
	-v)
		case "$2" in
		*:/src) src_host=${2%:/src} ;;
		*:/reproduce.sh:ro) script_host=${2%:/reproduce.sh:ro} ;;
		esac
		shift 2
		;;
	-w) workdir="$2"; shift 2 ;;
	*) break ;;
	esac
done
image="$1"; sh_bin="$2"; script_arg="$3"; mode="$4"
[ "$rm_flag" -eq 1 ] && [ "$user_flag" -eq 1 ] && [ "$home_ok" -eq 1 ] && \
	[ "$gopath_ok" -eq 1 ] && [ "$xdg_ok" -eq 1 ] && [ "$gocache_ok" -eq 1 ] && [ "$gomodcache_ok" -eq 1 ] || {
	echo "fake docker: missing required isolation env/flags (gopath=$gopath_ok xdg=$xdg_ok)" >&2
	exit 10
}
[ "$workdir" = /src ] && [ "$image" = "` + wantImage + `" ] && [ "$sh_bin" = sh ] && [ "$script_arg" = /reproduce.sh ] || {
	echo "fake docker: unexpected args workdir=$workdir image=$image" >&2
	exit 11
}
[ -d "$src_host" ] && [ -f "$script_host" ] || { echo "fake docker: mounts missing" >&2; exit 12; }
if [ "$mode" = release ]; then
	tag=$(git -C "$src_host" describe --tags --exact-match)
	[ "$tag" = v0.1.0 ] || { echo "fake docker: expected tag v0.1.0, got $tag" >&2; exit 13; }
fi
cd "$src_host"
PATH="` + fakeGoDir + `:/usr/bin:/bin" HOME="$src_host" FAKE_TAMPER="${FAKE_TAMPER:-0}" sh "$script_host" "$mode"
`
	writeFile(t, fakeBin, "docker", []byte(fakeDocker), 0o755)

	runMake := func(extraEnv []string, withDocker bool, args ...string) (string, error) {
		pathEnv := "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
		if withDocker {
			pathEnv = fakeBin + ":" + pathEnv
		}

		makeArgs := append([]string{"reproduce", "GO=true", "REPRODUCE=" + reproduceBin}, args...)
		cmd := exec.CommandContext(t.Context(), "make", makeArgs...)
		cmd.Dir = repo
		// mktemp of the recipe writes below TMPDIR; /tmp may be read-only.
		cmd.Env = append([]string{"PATH=" + pathEnv, "HOME=" + repo, "TMPDIR=" + t.TempDir()}, extraEnv...)

		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	t.Run("snapshot identical", func(t *testing.T) {
		out, err := runMake(nil, true, "VERSION=0.0.0-SNAPSHOT-"+shortCommit, "CHECKSUMS="+sumsFile)
		if err != nil {
			t.Fatalf("make reproduce(snapshot) failed: %v\n%s", err, out)
		}

		if !strings.Contains(out, "5/5 identical") {
			t.Errorf("make reproduce(snapshot) output = %q, want 5/5 identical", out)
		}
	})

	t.Run("release tag identical", func(t *testing.T) {
		out, err := runMake(nil, true, "VERSION=v0.1.0", "CHECKSUMS="+sumsFile)
		if err != nil {
			t.Fatalf("make reproduce(release) failed: %v\n%s", err, out)
		}

		if !strings.Contains(out, "5/5 identical") {
			t.Errorf("make reproduce(release) output = %q, want 5/5 identical", out)
		}
	})

	t.Run("tampered binary fails naming target", func(t *testing.T) {
		out, err := runMake([]string{"FAKE_TAMPER=1"}, true, "VERSION=0.0.0-SNAPSHOT-"+shortCommit, "CHECKSUMS="+sumsFile)
		if code := exitCode(err); code == 0 {
			t.Fatalf("make reproduce(tampered) exited 0, want non-zero:\n%s", out)
		}

		if !strings.Contains(out, "DIFFERENT linux/amd64") || !strings.Contains(out, "4/5 identical") {
			t.Errorf("make reproduce(tampered) output = %q, want DIFFERENT linux/amd64 and 4/5 identical", out)
		}
	})

	for _, tc := range []struct {
		name       string
		env        []string
		withDocker bool
		args       []string
		wantErr    string
	}{
		{"missing version", nil, true, []string{"CHECKSUMS=" + sumsFile}, "VERSION=vX.Y.Z is required"},
		{"version from env only", []string{"VERSION=v0.1.0"}, true, []string{"CHECKSUMS=" + sumsFile}, "VERSION=vX.Y.Z is required"},
		{"missing checksums", nil, true, []string{"VERSION=v0.1.0", "CHECKSUMS=" + filepath.Join(repo, "absent.txt")}, "is absent or empty"},
		{"missing docker", nil, false, []string{"DOCKER=no-such-docker", "VERSION=v0.1.0", "CHECKSUMS=" + sumsFile}, "no-such-docker is required"},
		{"invalid version", nil, true, []string{"VERSION=latest", "CHECKSUMS=" + sumsFile}, "neither vX.Y.Z nor a snapshot version"},
		{"empty snapshot commit", nil, true, []string{"VERSION=0.0.0-SNAPSHOT-", "CHECKSUMS=" + sumsFile}, "must end in a commit hash"},
		{"flag injection in snapshot", nil, true, []string{"VERSION=0.0.0-SNAPSHOT---orphan", "CHECKSUMS=" + sumsFile}, "must end in a commit hash"},
		{"non-hex snapshot commit", nil, true, []string{"VERSION=0.0.0-SNAPSHOT-nothex!", "CHECKSUMS=" + sumsFile}, "invalid characters"},
		{"flag injection in tag", nil, true, []string{"VERSION=v0.1.0 --evil", "CHECKSUMS=" + sumsFile}, "invalid characters"},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			out, err := runMake(tc.env, tc.withDocker, tc.args...)
			if err == nil {
				t.Fatalf("make reproduce(%s) succeeded, want failure:\n%s", tc.name, out)
			}

			if !strings.Contains(out, tc.wantErr) {
				t.Errorf("make reproduce(%s) output = %q, want substring %q", tc.name, out, tc.wantErr)
			}
		})
	}
}

// Exercise the real Makefile targets release-sums, rebuild-compare and
// rebuild-negctl against real cross-compiled Go binaries.
func TestMakeRebuildTargets(t *testing.T) {
	t.Parallel()

	reproduceBin := buildReproduceBinary(t)
	toolchain := repoToolchain(t)

	goRootOut, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("go env GOROOT: %v", err)
	}

	goBin := filepath.Join(strings.TrimSpace(string(goRootOut)), "bin", "go")

	goCacheOut, err := exec.CommandContext(t.Context(), goBin, "env", "GOCACHE").Output()
	if err != nil {
		t.Fatalf("go env GOCACHE: %v", err)
	}

	goCache := strings.TrimSpace(string(goCacheOut))

	// The go and make children write below TMPDIR; /tmp may be read-only.
	scratch := t.TempDir()
	repo := t.TempDir()
	root := filepath.Join("..", "..", "..")

	copyRepoFile(t, filepath.Join(root, "Makefile"), repo, "Makefile", 0o644)
	writeFile(t, repo, "go.mod", []byte("module example.com/secruna-fixture\n\ngo 1.27.0\n\ntoolchain "+toolchain+"\n"), 0o644)
	writeFile(t, repo, filepath.Join("integrations", "azure-devops", "package.json"), []byte(`{"packageManager":"pnpm@10.0.0"}`+"\n"), 0o644)
	writeFile(t, repo, filepath.Join("cmd", "secruna", "main.go"), []byte(`package main

import "os"

var (
	version = "0.0.0-dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	_, _ = os.Stdout.WriteString(version + " " + commit + " " + date + "\n")
}
`), 0o644)

	runGit(t, repo, "init", "-q")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-q", "-m", "chore: fixture binary")
	fullCommit := runGit(t, repo, "rev-parse", "HEAD")

	// Cross-compile all five targets with the exact reproducibility flags of
	// .goreleaser.yaml into GoReleaser v2's dist/release directory layout.
	type buildTarget struct {
		goos, goarch, dir, bin string
	}

	for _, target := range []buildTarget{
		{"darwin", "amd64", "secruna_darwin_amd64_v1", "secruna"},
		{"darwin", "arm64", "secruna_darwin_arm64_v8.0", "secruna"},
		{"linux", "amd64", "secruna_linux_amd64_v1", "secruna"},
		{"linux", "arm64", "secruna_linux_arm64_v8.0", "secruna"},
		{"windows", "amd64", "secruna_windows_amd64_v1", "secruna.exe"},
	} {
		outPath := filepath.Join(repo, "dist", "release", target.dir, target.bin)
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.CommandContext(t.Context(), goBin, "build",
			"-trimpath", "-buildvcs=false", "-mod=readonly",
			"-ldflags", "-s -w -X main.version=0.0.0-SNAPSHOT -X main.commit="+fullCommit+" -X main.date=2026-01-02T03:04:05Z",
			"-o", outPath, "./cmd/secruna",
		)
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + filepath.Dir(goBin) + ":/usr/bin:/bin",
			"HOME=" + repo,
			"TMPDIR=" + scratch,
			"GOWORK=off",
			"GOTOOLCHAIN=local",
			"GOCACHE=" + goCache,
			"CGO_ENABLED=0",
			"GOOS=" + target.goos,
			"GOARCH=" + target.goarch,
		}

		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s/%s: %v: %s", target.goos, target.goarch, err, out)
		}
	}

	// GoReleaser's metadata.json, from which rebuild-negctl reads the version
	// and the commit of the build it relinks.
	writeFile(t, repo, filepath.Join("dist", "release", "metadata.json"),
		[]byte(`{"project_name":"secruna","version":"0.0.0-SNAPSHOT","commit":"`+fullCommit+`"}`+"\n"), 0o644)

	// Copy the prebuilt reproduce binary to .cache/bin/reproduce and run real
	// Makefile targets with GOTOOLCHAIN=local and a no-op reproduce-tool build.
	copyRepoFile(t, reproduceBin, repo, filepath.Join(".cache", "bin", "reproduce"), 0o755)

	runMake := func(target string, extra ...string) (string, error) {
		args := append([]string{target, "GOTOOLCHAIN=local", "GOCACHE=" + goCache, "REPRODUCE=" + reproduceBin}, extra...)
		cmd := exec.CommandContext(t.Context(), "make", args...)
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + filepath.Dir(goBin) + ":/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
			"HOME=" + repo,
			"TMPDIR=" + scratch,
		}

		out, err := cmd.CombinedOutput()

		return string(out), err
	}

	// 1. release-sums produces five hashes.
	out, err := runMake("release-sums", "GO=true")
	if err != nil {
		t.Fatalf("make release-sums: %v\n%s", err, out)
	}

	sumsPath := filepath.Join(repo, "dist", "release", "checksums-unsigned.txt")
	wantFile := filepath.Join(repo, "want-sums.txt")
	copyRepoFile(t, sumsPath, repo, "want-sums.txt", 0o644)

	// 2. rebuild-compare passes with 5/5 identical.
	out, err = runMake("rebuild-compare", "GO=true", "WANT="+wantFile)
	if err != nil || !strings.Contains(out, "5/5 identical") {
		t.Fatalf("make rebuild-compare: err=%v out=%q", err, out)
	}

	// 3. rebuild-negctl relinks linux/amd64 with the host name using the real
	// Go compiler, sees DIFFERENT linux/amd64 and 4/5 identical, and exits 0.
	// Use a wrapper for GO that skips rebuilding ./tools/repo-checks/reproduce
	// (already prebuilt in REPRODUCE) and forwards cmd/secruna builds to real go.
	goWrapperDir := t.TempDir()
	goWrapper := filepath.Join(goWrapperDir, "go-wrapper")
	writeFile(t, goWrapperDir, "go-wrapper", []byte(`#!/bin/sh
set -eu
for arg in "$@"; do
	case "$arg" in
	*tools/repo-checks/reproduce*) exit 0 ;;
	esac
done
exec "`+goBin+`" "$@"
`), 0o755)

	out, err = runMake("rebuild-negctl", "GO="+goWrapper, "WANT="+wantFile)
	if err != nil {
		t.Fatalf("make rebuild-negctl: %v\n%s", err, out)
	}

	if !strings.Contains(out, "DIFFERENT linux/amd64") || !strings.Contains(out, "4/5 identical") {
		t.Errorf("make rebuild-negctl output = %q, want DIFFERENT linux/amd64 and 4/5 identical", out)
	}

	// 4. rebuild-negctl must fail if another target also differs (not 4/5 identical).
	tamperedWant := filepath.Join(repo, "tampered-want.txt")
	wantBytes, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSuffix(string(wantBytes), "\n"), "\n")
	lines[0] = strings.Repeat("0", 64) + "  darwin/amd64"
	writeFile(t, repo, "tampered-want.txt", []byte(strings.Join(lines, "\n")+"\n"), 0o644)

	if out, err := runMake("rebuild-negctl", "GO="+goWrapper, "WANT="+tamperedWant); err == nil {
		t.Fatalf("make rebuild-negctl accepted a build where darwin/amd64 also differed:\n%s", out)
	}

	// 5. Missing WANT fails closed for both targets.
	for _, target := range []string{"rebuild-compare", "rebuild-negctl"} {
		if out, err := runMake(target, "GO=true"); err == nil {
			t.Fatalf("make %s without WANT succeeded:\n%s", target, out)
		}
	}

	// 6. The control must catch the host name, not any relink difference: a go
	// that drops the host name from main.date (so the host name never reaches
	// the binary) makes the host-name relink equal the release build, and
	// rebuild-negctl must fail.
	writeFile(t, goWrapperDir, "go-hostless", []byte(`#!/bin/sh
set -eu
for arg in "$@"; do
	shift
	case "$arg" in
	*tools/repo-checks/reproduce*) exit 0 ;;
	*main.date=*) arg=$(printf '%s' "$arg" | sed 's/main\.date=[^ ]*/main.date=2026-01-02T03:04:05Z/') ;;
	esac
	set -- "$@" "$arg"
done
exec "`+goBin+`" "$@"
`), 0o755)

	out, err = runMake("rebuild-negctl", "GO="+filepath.Join(goWrapperDir, "go-hostless"), "WANT="+wantFile)
	if err == nil {
		t.Fatalf("make rebuild-negctl passed although the host name does not change the binary:\n%s", out)
	}

	if !strings.Contains(out, "rebuild-negctl: the host name does not change linux/amd64") {
		t.Errorf("make rebuild-negctl output = %q, want the host name named as the missing difference", out)
	}
}
