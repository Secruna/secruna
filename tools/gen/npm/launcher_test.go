// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

// These tests run the generated packages with the Node.js and npm on PATH (the
// unit gate already needs Node.js for the Azure DevOps task), so a regression
// in the launcher or in the packed files fails the unit gate and not only the
// container test of a release.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// stubBinary stands in for the secruna binary: it prints its arguments, and
// "exit N" exits with N, "signal" ends itself with SIGTERM, "wait" prints
// "ready" and exits with 7 once a signal reaches it.
const stubBinary = `#!/bin/sh
printf 'args:%s\n' "$*"
case "${1:-}" in
exit) exit "$2" ;;
signal) kill -TERM $$ ;;
wait)
	trap 'got INT' INT
	trap 'got TERM' TERM
	trap 'got HUP' HUP
	got() { kill "$pid"; echo "got $1"; exit 7; }
	sleep 20 &
	pid=$!
	echo ready
	wait "$pid"
	;;
esac
exit 0
`

// stubDist is fakeDist with stubBinary as every platform's binary.
func stubDist(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	var sums []string

	for _, p := range platforms() {
		name := archiveName(testVersion, p)
		body := archiveBytes(t, p, map[string]string{p.binary(): stubBinary, "LICENSE": "l", "NOTICE": "n", "THIRD_PARTY_NOTICES": "t"})
		writeFile(t, filepath.Join(dir, name), string(body))

		sum := sha256.Sum256(body)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+name)
	}

	sort.Strings(sums)
	writeFile(t, filepath.Join(dir, "checksums.txt"), strings.Join(sums, "\n")+"\n")

	return dir
}

// installed lays out the generated launcher and the named platform packages
// as npm installs them and returns the application directory.
func installed(t *testing.T, keys ...string) string {
	t.Helper()

	opts := options(t, stubDist(t))
	if err := Generate(opts); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	app := t.TempDir()

	for _, name := range append([]string{"cli"}, prefixed(keys)...) {
		if err := os.CopyFS(filepath.Join(app, "node_modules", "@secruna", name), os.DirFS(filepath.Join(opts.Out, name))); err != nil {
			t.Fatalf("copy %s: %v", name, err)
		}
	}

	return app
}

func prefixed(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, "cli-"+k)
	}

	return out
}

type launch struct {
	stdout, stderr string
	code           int
	signal         syscall.Signal
}

// runLauncher runs the installed launcher; preload, if set, is a script
// given to node -r (to present another platform).
func runLauncher(t *testing.T, app, preload string, args ...string) launch {
	t.Helper()

	nodeArgs := []string{}
	if preload != "" {
		writeFile(t, filepath.Join(app, "preload.cjs"), preload)
		nodeArgs = append(nodeArgs, "-r", "./preload.cjs")
	}

	nodeArgs = append(nodeArgs, filepath.Join("node_modules", "@secruna", "cli", "bin", "secruna.js"))
	cmd := exec.CommandContext(t.Context(), lookTool(t, "node"), append(nodeArgs, args...)...)
	cmd.Dir = app
	cmd.Env = append(os.Environ(), "NODE_OPTIONS=")

	var stdout, stderr strings.Builder

	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("start node: %v", err)
	}

	got := launch{stdout: stdout.String(), stderr: stderr.String(), code: cmd.ProcessState.ExitCode()}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		got.signal = ws.Signal()
	}

	return got
}

func presentPlatform(osName, arch string) string {
	return "Object.defineProperty(process, 'platform', { value: '" + osName + "' });\n" +
		"Object.defineProperty(process, 'arch', { value: '" + arch + "' });\n"
}

func TestLauncherPassesTheBinaryExitCodeThrough(t *testing.T) {
	t.Parallel()

	app := installed(t, hostPlatform(t).npmKey())

	// 2 is also the launcher's own failure code: the launcher stays silent
	// on stderr when the binary itself exits 2.
	for _, code := range []int{0, 1, 2, 3, 42, 125} {
		t.Run("exit "+strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()

			got := runLauncher(t, app, "", "exit", strconv.Itoa(code))
			want := launch{stdout: "args:exit " + strconv.Itoa(code) + "\n", code: code}

			if diff := cmp.Diff(want, got, cmp.AllowUnexported(launch{})); diff != "" {
				t.Errorf("launcher (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("signal", func(t *testing.T) {
		t.Parallel()

		got := runLauncher(t, app, "", "signal")
		if got.signal != syscall.SIGTERM {
			t.Errorf("launcher ended with exit %d, signal %v; want SIGTERM (stderr %q)", got.code, got.signal, got.stderr)
		}
	})
}

// A signal sent to the Node.js process alone (a supervisor, kill <pid>)
// reaches the binary, and the launcher ends with the binary's exit code
// instead of leaving it running.
func TestLauncherForwardsSignalsToTheBinary(t *testing.T) {
	t.Parallel()

	app := installed(t, hostPlatform(t).npmKey())

	for name, sig := range map[string]syscall.Signal{"INT": syscall.SIGINT, "TERM": syscall.SIGTERM, "HUP": syscall.SIGHUP} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), lookTool(t, "node"), filepath.Join("node_modules", "@secruna", "cli", "bin", "secruna.js"), "wait")
			cmd.Dir = app
			cmd.Env = append(os.Environ(), "NODE_OPTIONS=")

			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}

			if err := cmd.Start(); err != nil {
				t.Fatalf("start node: %v", err)
			}

			out := bufio.NewReader(stdout)
			for line := ""; line != "ready\n"; {
				if line, err = out.ReadString('\n'); err != nil {
					t.Fatalf("the binary did not get ready: %v", err)
				}
			}

			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}

			rest, err := io.ReadAll(out)
			if err != nil {
				t.Fatal(err)
			}

			_ = cmd.Wait() // the exit code is compared below

			if code := cmd.ProcessState.ExitCode(); code != 7 || string(rest) != "got "+name+"\n" {
				t.Errorf("launcher after SIG%s = %v, output %q; want exit 7 and %q", name, cmd.ProcessState, rest, "got "+name+"\n")
			}
		})
	}
}

func TestLauncherFailsClosedWithExitTwo(t *testing.T) {
	t.Parallel()

	host := hostPlatform(t)

	for _, tc := range []struct {
		name, preload, want string
		keys                []string
		breakBinary         bool
	}{
		{name: "missing platform package", want: "the package @secruna/cli-" + host.npmKey() + " is not installed"},
		{name: "other platform package only", keys: []string{otherKey(host)}, want: "is not installed"},
		{name: "unsupported platform", preload: presentPlatform("aix", "ppc64"), keys: []string{host.npmKey()}, want: "the platform aix-ppc64 is not supported"},
		{
			name: "start of the binary throws", keys: []string{host.npmKey()}, want: "cannot run ",
			preload: "require('node:child_process').spawn = () => { throw Object.assign(new Error('x'), { code: 'ENOEXEC' }); };\n",
		},
		{name: "binary cannot start", keys: []string{host.npmKey()}, breakBinary: true, want: "cannot run "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			app := installed(t, tc.keys...)
			if tc.breakBinary {
				bin := filepath.Join(app, "node_modules", "@secruna", "cli-"+host.npmKey(), "bin", host.binary())
				if err := os.Chmod(bin, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			got := runLauncher(t, app, tc.preload, "version")
			if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, tc.want) {
				t.Errorf("launcher = exit %d, stdout %q, stderr %q; want exit 2, no stdout, stderr with %q", got.code, got.stdout, got.stderr, tc.want)
			}
		})
	}
}

func TestLauncherResolvesTheWindowsBinary(t *testing.T) {
	t.Parallel()

	// The win32-x64 package carries bin/secruna.exe; here it is the shell stub,
	// so the launcher's lookup and pass-through run on this host.
	app := installed(t, "win32-x64")
	got := runLauncher(t, app, presentPlatform("win32", "x64"), "exit", "7")

	want := launch{stdout: "args:exit 7\n", code: 7}
	if diff := cmp.Diff(want, got, cmp.AllowUnexported(launch{})); diff != "" {
		t.Errorf("launcher as win32-x64 (-want +got):\n%s", diff)
	}
}

func TestNpmPackListsOnlyTheShippedFiles(t *testing.T) {
	t.Parallel()

	npm := lookTool(t, "npm")
	opts := options(t, fakeDist(t))

	if err := Generate(opts); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	dirs := append([]string{"cli"}, platformDirs()...)
	for _, dir := range dirs {
		t.Run(dir, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), npm, "pack", "--dry-run", "--json", "--ignore-scripts", "--offline", filepath.Join(opts.Out, dir))
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "npm_config_cache="+t.TempDir(), "npm_config_update_notifier=false", "NODE_OPTIONS=")

			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("npm pack: %v", err)
			}

			var packed []struct {
				Files []struct{ Path string }
			}
			if err := json.Unmarshal(out, &packed); err != nil || len(packed) != 1 {
				t.Fatalf("npm pack --json: %v, %d entries; output %q", err, len(packed), out)
			}

			var got []string
			for _, f := range packed[0].Files {
				got = append(got, f.Path)
			}

			sort.Strings(got)

			bin := "bin/secruna"
			switch {
			case dir == "cli":
				bin = "bin/secruna.js"
			case strings.HasPrefix(dir, "cli-win32-"):
				bin = "bin/secruna.exe"
			}

			want := []string{"LICENSE", "README.md", bin, "package.json"}
			sort.Strings(want)

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("npm pack %s (-want +got):\n%s", dir, diff)
			}
		})
	}
}

func otherKey(host platform) string {
	for _, p := range platforms() {
		if p.npmKey() != host.npmKey() {
			return p.npmKey()
		}
	}

	return ""
}
