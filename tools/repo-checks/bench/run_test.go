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
//
// The tests run in parallel, and a sibling test that forks while this one
// still holds tools/go open for writing hands that descriptor to its child
// until the child calls exec. Linux then refuses to run tools/go with
// "Text file busy" (golang/go#22315). That says nothing about run.sh, so
// such a run is repeated in a new work tree.
func runScript(t *testing.T, args ...string) (root, calls, output string, code int) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		root, calls, output, code = runScriptOnce(t, args...)
		if !strings.Contains(output, "Text file busy") || attempt == 5 {
			return root, calls, output, code
		}
	}
}

func runScriptOnce(t *testing.T, args ...string) (root, calls, output string, code int) {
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

// TestAffectedScript: bench-scan is left out only for a change whose every path
// is documentation or a client integration, which the measured binary never
// reads. Anything else measures, a path that the script does not know and an
// empty diff included; a base that git cannot read is an error, not an answer.
func TestAffectedScript(t *testing.T) {
	t.Parallel()

	script, err := filepath.Abs("affected.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change []string // shell commands in the repository
		want   string
	}{
		{"documentation", []string{"echo b >docs/a.md", "echo b >README.md", "echo b >integrations/a.sh"}, "run=false\n"},
		{"scan", []string{"echo b >internal/a.go"}, "run=true\n"},
		{"scan and documentation", []string{"echo b >internal/a.go", "echo b >docs/a.md"}, "run=true\n"},
		{"unknown path", []string{"mkdir new", "echo b >new/a"}, "run=true\n"},
		{"a name that only starts like documentation", []string{"mkdir docsx", "echo b >docsx/a.md"}, "run=true\n"},
		{"nested Markdown outside docs", []string{"echo b >internal/a.md"}, "run=true\n"},
		{"moved out of the scan", []string{"git mv internal/a.go docs/a.go"}, "run=true\n"},
		{"deleted from the scan", []string{"git rm -q internal/a.go"}, "run=true\n"},
		{"a path that git quotes", []string{"echo b >'docs/\u00fc.md'"}, "run=false\n"},
		{"no change", nil, "run=true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			sh := func(command string) (string, error) {
				cmd := exec.CommandContext(t.Context(), "sh", "-c", command)
				cmd.Dir = dir
				cmd.Env = []string{
					"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1",
					"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com",
					"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
				}
				out, err := cmd.Output()
				return string(out), err
			}
			setup := append([]string{
				"git init -q", "mkdir docs internal integrations",
				"for f in docs/a.md README.md integrations/a.sh internal/a.go; do echo a >$f; done",
				"git add -A", "git commit -q -m base", "git tag base",
			}, tc.change...)
			for _, command := range append(setup, "git add -A", "git commit -q --allow-empty -m change") {
				if _, err := sh(command); err != nil {
					t.Fatalf("%s: %v", command, err)
				}
			}
			if got, err := sh("sh '" + script + "' base"); err != nil || got != tc.want {
				t.Errorf("affected.sh = %q, %v; want %q", got, err, tc.want)
			}
			for _, args := range []string{"no-such-base", "", "--help"} {
				if got, err := sh("sh '" + script + "' " + args); err == nil || got != "" {
					t.Errorf("affected.sh %q = %q, %v; want an error and no answer", args, got, err)
				}
			}
		})
	}
}

// TestBenchScanSteps: the measurement and the negative control of the job
// bench-scan run unless affected.sh answered false. The step has no answer on a
// release tag, and the label check does not depend on it.
func TestBenchScanSteps(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../.github/workflows/bench.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, job, ok := strings.Cut(string(raw), "\n  bench-scan:\n")
	if job, _, _ = strings.Cut(job, "\n  bench-org-300:\n"); !ok || job == "" {
		t.Fatal("bench.yml has no job bench-scan before bench-org-300")
	}
	for _, want := range []string{
		"id: affected\n        if: ${{ github.event_name == 'pull_request' }}\n",
		"run: tools/repo-checks/bench/affected.sh \"$BASE_SHA\" >> \"$GITHUB_OUTPUT\"\n",
		"if: ${{ steps.affected.outputs.run != 'false' }}\n        run: tools/repo-checks/bench/run.sh ci \"$RUNNER_TEMP/bench\"\n",
		"if: ${{ !cancelled() && steps.affected.outputs.run != 'false' }}\n        run: tools/repo-checks/bench/run.sh negctl \"$RUNNER_TEMP/bench\"\n",
	} {
		if strings.Count(job, want) != 1 {
			t.Errorf("the job bench-scan lacks %q", want)
		}
	}
	if n := strings.Count(job, "steps.affected"); n != 2 {
		t.Errorf("%d steps depend on affected.sh, want 2", n)
	}
}
