// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGo stands in for tools/go: it logs every call and creates the --out
// directory of a fixture generator, so run.sh runs without a toolchain.
const fakeGo = `#!/bin/sh
printf '%s\n' "$*" >> "$GO_LOG"
case "$1" in
env) echo linux ;;
test) echo 'goos: linux' ;;
run) case "$2" in ./tools/gen/*) mkdir -p "$6" ;; esac ;;
esac
exit 0
`

// runScript runs a copy of run.sh in a fresh work tree with the stand-in
// toolchain and returns the tree, the logged go calls, the output and the
// exit code.
func runScript(t *testing.T, args ...string) (root, calls, output string, code int) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(base, "tree")
	script, err := os.ReadFile("run.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"tools/repo-checks/bench/run.sh": string(script), "tools/go": fakeGo} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(base, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(base, "go.log")
	cmd := exec.CommandContext(t.Context(), "sh", append([]string{"tools/repo-checks/bench/run.sh"}, args...)...)
	cmd.Dir = root
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TMPDIR=" + filepath.Join(base, "tmp"), "GO_LOG=" + log}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return root, string(data), string(out), code
}

// go test runs each package in its own directory, so a relative fixture path
// cannot be scanned there: every path that run.sh hands to go is absolute.
// Fixtures inside the work tree would also enter the copy of the structure
// check's generated-files rule, so the default lies outside the tree and a
// directory inside the tree is refused before anything is generated.
func TestRunScriptFixtureDirectory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		dir  func(root string) string
	}{
		{"default", []string{"m1"}, func(root string) string { return filepath.Join(filepath.Dir(root), "tmp", "secruna-bench") }},
		{"relative outside the tree", []string{"m1", "../bench"}, func(root string) string { return filepath.Join(filepath.Dir(root), "bench") }},
		{"negctl default", []string{"negctl"}, func(root string) string { return filepath.Join(filepath.Dir(root), "tmp", "secruna-bench") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, calls, output, code := runScript(t, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, output)
			}
			want := tc.dir(root)
			if !strings.Contains(calls, "-args "+want+"/bench-10k") {
				t.Fatalf("go test did not get the absolute fixture %s:\n%s", want, calls)
			}
			for _, line := range strings.Split(strings.TrimSpace(calls), "\n") {
				for _, field := range strings.Fields(line) {
					if strings.Contains(field, "bench-10k") || strings.Contains(field, "bench-user") || strings.HasSuffix(field, ".txt") && !strings.HasPrefix(field, "bench/") {
						if !filepath.IsAbs(field) || strings.HasPrefix(field, root+"/") {
							t.Errorf("path %q is relative or inside the work tree: %s", field, line)
						}
					}
				}
			}
		})
	}
	// Negative control: the former default, .cache/bench, and any other
	// directory inside the work tree are refused before go runs.
	for _, dir := range []string{".cache/bench", "sub/../.cache/bench"} {
		t.Run("inside the tree "+dir, func(t *testing.T) {
			t.Parallel()
			root, calls, output, code := runScript(t, "m1", dir)
			if code != 2 || calls != "" || !strings.Contains(output, "inside the work tree") {
				t.Fatalf("exit %d, go calls %q, output %q", code, calls, output)
			}
			if _, err := os.Stat(filepath.Join(root, ".cache", "bench", "bench-10k")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("a fixture was generated inside the tree: %v", err)
			}
		})
	}
}
