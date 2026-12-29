// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fuzzlist

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	fuzzA = "package a\n\nimport \"testing\"\n\nfunc FuzzA(f *testing.F) {}\n\nfunc FuzzB(f *testing.F) {}\n"
	fuzzC = "package b\n\nimport \"testing\"\n\nfunc FuzzA(f *testing.F) {}\n"

	matrixRunner = "${{ matrix.runner }}"

	smokeStepProblem   = ".github/workflows/ci.yml job fuzz-smoke: no step fuzzes the matrix target for 60s and prints its execution count"
	nightlyStepProblem = ".github/workflows/fuzz-nightly.yml job fuzz: no step fuzzes the matrix target for 10m and prints its execution count"

	// fuzzStep is the step of both jobs with %s for the fuzz time.
	fuzzStep = `    steps:
      - name: Fuzz
        env:
          TARGET: ${{ matrix.target }}
          PACKAGE: ${{ matrix.package }}
        run: |
          set -euo pipefail
          go test -run '^$' -fuzz "^${TARGET}\$" -fuzztime %s -fuzzminimizetime 200x "$PACKAGE" 2>&1 | tee "$RUNNER_TEMP/fuzz.log"
          grep -E '^fuzz: elapsed: .*execs: [0-9]+' "$RUNNER_TEMP/fuzz.log" | tail -n 1
`
)

// nightly is a nightly workflow whose job fuzz runs on jobRunner and names
// the three targets of base, each on ubuntu-24.04, and the extra entries.
func nightly(jobRunner string, extra ...string) string {
	entries := []string{
		"{ target: FuzzA, package: ./a, runner: ubuntu-24.04 }",
		"{ target: FuzzB, package: ./a, runner: ubuntu-24.04 }",
		"{ target: FuzzA, package: ./b, runner: ubuntu-24.04 }",
	}

	return "name: fuzz-nightly\npermissions: {}\njobs:\n  fuzz:\n    runs-on: '" + jobRunner + "'\n" +
		"    strategy:\n      matrix:\n        include:\n          - " + strings.Join(append(entries, extra...), "\n          - ") + "\n" +
		fmt.Sprintf(fuzzStep, "10m")
}

// ci is a ci workflow whose job fuzz-smoke names FuzzA of ./a and the extra
// entries; another job's matrix is not the smoke matrix.
func ci(extra ...string) string {
	return "name: ci\npermissions: {}\njobs:\n  other:\n    strategy:\n      matrix:\n        include:\n" +
		"          - { target: FuzzNowhere, package: ./x }\n  fuzz-smoke:\n    runs-on: ubuntu-24.04\n" +
		"    strategy:\n      matrix:\n        include:\n          - " +
		strings.Join(append([]string{"{ target: FuzzA, package: ./a }"}, extra...), "\n          - ") + "\n" +
		fmt.Sprintf(fuzzStep, "60s")
}

// tree writes files (slash paths) under a fresh directory and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()

	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

// base is a clean tree: three targets in two packages, all in the nightly
// matrix, FuzzA of ./a in the smoke matrix.
func base() map[string]string {
	return map[string]string{
		"a/a_test.go":   fuzzA,
		"b/b_test.go":   fuzzC,
		nightlyWorkflow: nightly(matrixRunner),
		ciWorkflow:      ci(),
	}
}

func with(files map[string]string, name, content string) map[string]string {
	files[name] = content

	return files
}

// Every Fuzz function of the source must be named by the nightly matrix, a
// matrix entry must name an existing function (go test -fuzz matching nothing
// passes), and the smoke job must name every required target.
func TestCheck(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		files    map[string]string
		required []string
		want     []string
	}{
		{name: "clean", files: base(), required: []string{"./a FuzzA"}},
		{
			name:     "separate implementations need compatible runners",
			files:    with(with(base(), "a/a_test.go", "//go:build linux\n\n"+fuzzA), "a/a_darwin_test.go", fuzzA),
			required: []string{"./a FuzzA"},
			want: []string{
				"./a FuzzA: no compatible nightly runner for source build constraints",
				"./a FuzzB: no compatible nightly runner for source build constraints",
			},
		},
		{
			name:     "a function missing from the nightly matrix",
			files:    with(base(), "c/c_test.go", "package c\n\nimport \"testing\"\n\nfunc FuzzNew(f *testing.F) {}\n"),
			required: []string{"./a FuzzA"},
			want:     []string{"./c FuzzNew: a fuzz function that the matrix of .github/workflows/fuzz-nightly.yml does not name"},
		},
		{
			name:     "same name in another package counts separately",
			files:    with(base(), "b/b_test.go", "package b\n\nimport \"testing\"\n\nfunc FuzzA(f *testing.F) {}\n\nfunc FuzzB(f *testing.F) {}\n"),
			required: []string{"./a FuzzA"},
			want:     []string{"./b FuzzB: a fuzz function that the matrix of .github/workflows/fuzz-nightly.yml does not name"},
		},
		{
			name:     "a stale nightly entry",
			files:    with(base(), nightlyWorkflow, nightly(matrixRunner, "{ target: FuzzGone, package: ./a, runner: ubuntu-24.04 }")),
			required: []string{"./a FuzzA"},
			want:     []string{"./a FuzzGone: .github/workflows/fuzz-nightly.yml names a fuzz function that does not exist"},
		},
		{
			name:     "a stale smoke entry",
			files:    with(base(), ciWorkflow, ci("{ target: FuzzB, package: ./b }")),
			required: []string{"./a FuzzA"},
			want:     []string{"./b FuzzB: .github/workflows/ci.yml job fuzz-smoke names a fuzz function that does not exist"},
		},
		{
			name:     "a required target missing from the smoke job",
			files:    base(),
			required: []string{"./a FuzzA", "./a FuzzB"},
			want:     []string{"./a FuzzB: a required target that .github/workflows/ci.yml job fuzz-smoke does not name"},
		},
		{
			name:     "a required target in another package does not count",
			files:    with(base(), ciWorkflow, ci("{ target: FuzzA, package: ./b }")),
			required: []string{"./b FuzzB", "./a FuzzA"},
			want:     []string{"./b FuzzB: a required target that .github/workflows/ci.yml job fuzz-smoke does not name"},
		},
		{
			name: "a matrix outside the nightly job fuzz does not schedule",
			files: with(with(base(), "c/c_test.go", "package c\n\nimport \"testing\"\n\nfunc FuzzNew(f *testing.F) {}\n"),
				nightlyWorkflow, nightly(matrixRunner)+"  report:\n    strategy:\n      matrix:\n        include:\n"+
					"          - { target: FuzzNew, package: ./c, runner: ubuntu-24.04 }\n"),
			required: []string{"./a FuzzA"},
			want:     []string{"./c FuzzNew: a fuzz function that the matrix of .github/workflows/fuzz-nightly.yml does not name"},
		},
		{
			name:     "the smoke job fuzzes for less than 60s",
			files:    with(base(), ciWorkflow, strings.Replace(ci(), "-fuzztime 60s", "-fuzztime 1s", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{smokeStepProblem},
		},
		{
			name:     "the nightly job fuzzes for less than 10m",
			files:    with(base(), nightlyWorkflow, strings.Replace(nightly(matrixRunner), "-fuzztime 10m", "-fuzztime 1s", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{nightlyStepProblem},
		},
		{
			name:     "the smoke step does not fuzz",
			files:    with(base(), ciWorkflow, strings.Replace(ci(), ` -fuzz "^${TARGET}\$"`, "", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{smokeStepProblem},
		},
		{
			name:     "the smoke step does not print the execution count",
			files:    with(base(), ciWorkflow, strings.Replace(ci(), "grep -E '^fuzz: elapsed", "# grep -E '^fuzz: elapsed", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{smokeStepProblem},
		},
		{
			name:     "the nightly step can mask a failure",
			files:    with(base(), nightlyWorkflow, strings.Replace(nightly(matrixRunner), "set -euo pipefail", "set -eu", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{nightlyStepProblem},
		},
		{
			name:     "a skipped smoke step",
			files:    with(base(), ciWorkflow, strings.Replace(ci(), "      - name: Fuzz\n", "      - name: Fuzz\n        if: false\n", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{smokeStepProblem},
		},
		{
			name:     "the step fuzzes another package than the matrix names",
			files:    with(base(), nightlyWorkflow, strings.Replace(nightly(matrixRunner), "PACKAGE: ${{ matrix.package }}", "PACKAGE: ./a", 1)),
			required: []string{"./a FuzzA"},
			want:     []string{nightlyStepProblem},
		},
		{
			name: "bin, dist and vendor are skipped at the root only",
			files: with(with(with(with(base(),
				"bin/x_test.go", fuzzC), "dist/x_test.go", fuzzC), "vendor/x_test.go", fuzzC),
				"a/bin/x_test.go", "package bin\n\nimport \"testing\"\n\nfunc FuzzNew(f *testing.F) {}\n"),
			required: []string{"./a FuzzA"},
			want:     []string{"./a/bin FuzzNew: a fuzz function that the matrix of .github/workflows/fuzz-nightly.yml does not name"},
		},
		{
			name:     "testdata is not a target",
			files:    with(base(), "a/testdata/x_test.go", fuzzC),
			required: []string{"./a FuzzA"},
		},
		{
			name: "methods and lower-case names are not targets",
			files: with(base(),
				"a/m_test.go", "package a\n\nimport \"testing\"\n\ntype T struct{}\n\nfunc (T) FuzzM(f *testing.F) {}\n\nfunc Fuzzy(f *testing.F) {}\n"),
			required: []string{"./a FuzzA"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := check(tree(t, tc.files), tc.required)
			if err != nil {
				t.Fatalf("check: %v", err)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("problems (-want +got):\n%s", diff)
			}
		})
	}
}

// A check that cannot read its inputs has not passed: no fuzz function, a
// missing or unparsable workflow, or an empty matrix exit with code 2.
func TestCannotRun(t *testing.T) {
	t.Parallel()

	noFuzz := base()
	delete(noFuzz, "a/a_test.go")
	delete(noFuzz, "b/b_test.go")

	noNightly := base()
	delete(noNightly, nightlyWorkflow)

	noCI := base()
	delete(noCI, ciWorkflow)

	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{"no fuzz function", noFuzz},
		{"no nightly workflow", noNightly},
		{"no ci workflow", noCI},
		{"unparsable nightly workflow", with(base(), nightlyWorkflow, "jobs: [\n")},
		{"empty nightly matrix", with(base(), nightlyWorkflow, "permissions: {}\njobs:\n  fuzz:\n    runs-on: ubuntu-24.04\n")},
		{"no nightly job fuzz", with(base(), nightlyWorkflow, strings.Replace(nightly(matrixRunner), "  fuzz:", "  other:", 1))},
		{"no smoke job", with(base(), ciWorkflow, "permissions: {}\njobs:\n  test:\n    runs-on: ubuntu-24.04\n")},
		{"unparsable go file", with(base(), "a/bad_test.go", "package a\nfunc FuzzX(\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := Main(context.Background(), []string{"-root", tree(t, tc.files)}, &stdout, &stderr)
			if code != kit.ExitCannotRun || !strings.HasPrefix(stderr.String(), "fuzzlist: ") {
				t.Errorf("Main = %d, stderr %q; want %d and a reason", code, stderr.String(), kit.ExitCannotRun)
			}
		})
	}
}

// Main reports a violation with exit code 1 and a clean tree with 0, and
// prints the number of targets either way.
func TestMainExitCodes(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	missing := with(base(), "c/c_test.go", "package c\n\nimport \"testing\"\n\nfunc FuzzNew(f *testing.F) {}\n")
	if code := Main(context.Background(), []string{"-root", tree(t, missing)}, &stdout, &stderr); code != kit.ExitViolation {
		t.Errorf("Main over a missing target = %d, want %d; stderr %q", code, kit.ExitViolation, stderr.String())
	}

	// Main requires Smoke(), which the fixture's smoke job does not name: 1 + 12 problems.
	if !strings.Contains(stdout.String(), "./c FuzzNew") || !strings.Contains(stdout.String(), "fuzzlist: 4 fuzz functions, 13 problems") {
		t.Errorf("stdout = %q, want the problem and the summary", stdout.String())
	}

	if code := Main(context.Background(), []string{"x"}, &stdout, &stderr); code != kit.ExitCannotRun {
		t.Errorf("Main(x) = %d, want %d", code, kit.ExitCannotRun)
	}
}

// The repository itself: every fuzz function is scheduled nightly and the
// smoke job names the twelve targets of scan-engine.md §13.4.
func TestRepository(t *testing.T) {
	t.Parallel()

	got, err := check(filepath.Join("..", "..", ".."), Smoke())
	if err != nil {
		t.Fatalf("check: %v", err)
	}

	if len(got) > 0 {
		t.Errorf("the repository's fuzz schedule has problems:\n%s", strings.Join(got, "\n"))
	}
}

// The smoke targets are the twelve parser targets of scan-engine.md §13.4,
// each in its package: replacing one in Smoke() and in ci.yml fails here.
func TestSmokeTargets(t *testing.T) {
	t.Parallel()

	want := []string{
		"./internal/scan/parse FuzzJSONC",
		"./internal/scan/parse FuzzClaudeJSON",
		"./internal/scan/parse FuzzTOML",
		"./internal/scan/parse FuzzYAMLWorkflow",
		"./internal/scan/parse FuzzFrontMatter",
		"./internal/scan/parse FuzzShell",
		"./internal/scan/parse FuzzLines",
		"./internal/scan/discover/gitindex FuzzGitIndex",
		"./internal/scan/discover FuzzLooseObject",
		"./internal/scan/parse FuzzGHAExpression",
		"./pkg/mcpid FuzzMCPID",
		"./internal/scan/rules FuzzRuleFile",
	}

	if diff := cmp.Diff(want, Smoke()); diff != "" {
		t.Errorf("Smoke() (-want +got):\n%s", diff)
	}
}

// Build constraints must not hide unscheduled functions on another runner.
func TestBuildContexts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, file, prefix, runner, jobRunner, want string
	}{
		{name: "unscheduled darwin", file: "only_darwin_test.go", want: "does not name"},
		{name: "unscheduled windows", file: "only_windows_test.go", want: "does not name"},
		{name: "not linux", prefix: "//go:build !linux\n\n", want: "does not name"},
		{name: "darwin on ubuntu", file: "only_darwin_test.go", runner: "ubuntu-24.04", want: "incompatible runner"},
		{name: "darwin on macos", file: "only_darwin_test.go", runner: "macos-15"},
		{name: "windows on windows", file: "only_windows_test.go", runner: "windows-2025"},
		{name: "unknown runner", runner: "unknown", want: "unknown runner"},
		{name: "runner field ignored by job", file: "only_darwin_test.go", runner: "macos-15", jobRunner: "ubuntu-24.04", want: "incompatible runner"},
		{name: "missing runner", runner: "ubuntu-24.04", jobRunner: "", want: "unknown runner"},
		{name: "custom tag", prefix: "//go:build integration\n\n", want: "no supported build context"},
		// Refused on every host, also on one that has cgo switched on.
		{name: "cgo only", prefix: "//go:build cgo\n\n", want: "no supported build context"},
		{name: "unsupported architecture", file: "only_linux_arm64_test.go", want: "no supported build context"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := base()
			file := tc.file
			if file == "" {
				file = "other_test.go"
			}
			files["c/"+file] = tc.prefix + "package c\nimport \"testing\"\nfunc FuzzOther(f *testing.F) {}\n"
			if tc.runner != "" {
				jobRunner := matrixRunner
				if tc.jobRunner != "" || tc.name == "missing runner" {
					jobRunner = tc.jobRunner
				}
				files[nightlyWorkflow] = nightly(jobRunner, "{ target: FuzzOther, package: ./c, runner: "+tc.runner+" }")
			}
			problems, err := check(tree(t, files), []string{"./a FuzzA"})
			result := strings.Join(problems, "\n")
			if err != nil {
				result += err.Error()
			}
			if tc.want == "" && result != "" || tc.want != "" && !strings.Contains(result, tc.want) {
				t.Fatalf("check = %q; want %q", result, tc.want)
			}
		})
	}
}
