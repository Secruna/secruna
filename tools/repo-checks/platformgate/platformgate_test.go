// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package platformgate_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/platformgate"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// repoRoot is the repository root seen from this package directory. The gate
// tests read the real .github/workflow-policy.yaml, so that a change to the
// list platform_paths is a change to the tested behaviour.
const repoRoot = "../../.."

func TestPlatformPathsOfTheRepository(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(workflows.PolicyFile)))
	if err != nil {
		t.Fatalf("read %s: %v", workflows.PolicyFile, err)
	}

	got, err := platformgate.PlatformPaths(string(content))
	if err != nil {
		t.Fatalf("PlatformPaths: %v", err)
	}

	want := []string{"internal/platform/**", "**/*_windows.go", "**/*_darwin.go", "**/*_unix.go", ".gitattributes"}
	if !slices.Equal(got, want) {
		t.Errorf("platform_paths = %q, want %q", got, want)
	}
}

func TestPlatformPathsReadsOnlyItsOwnKey(t *testing.T) {
	t.Parallel()

	governance := `allowed_actions:
  - actions/checkout

platform_paths:
  # comment
  - "internal/platform/**"
  - '**/*_windows.go' # quoted
  - .gitattributes

environments:
  - names
`

	got, err := platformgate.PlatformPaths(governance)
	if err != nil {
		t.Fatalf("PlatformPaths: %v", err)
	}

	if want := []string{"internal/platform/**", "**/*_windows.go", ".gitattributes"}; !slices.Equal(got, want) {
		t.Errorf("PlatformPaths = %q, want %q", got, want)
	}
}

func TestPlatformPathsRefusesABadPattern(t *testing.T) {
	t.Parallel()

	if _, err := platformgate.PlatformPaths("platform_paths:\n  - \"internal/[platform/**\"\n"); err == nil {
		t.Errorf("PlatformPaths accepted a malformed pattern")
	}
}

func TestMatch(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		pattern, name string
		want          bool
	}{
		{"internal/platform/**", "internal/platform/paths/paths.go", true},
		{"internal/platform/**", "internal/platform/README.md", true},
		{"internal/platform/**", "internal/platformx/a.go", false},
		{"internal/platform/**", "pkg/internal/platform/a.go", false},
		{"**/*_windows.go", "cmd/secruna/main_windows.go", true},
		{"**/*_windows.go", "main_windows.go", true},
		{"**/*_windows.go", "cmd/secruna/main_windows_test.go", false},
		{"**/*_darwin.go", "internal/guard/hook/x_darwin.go", true},
		{"**/*_unix.go", "a/b/c/d_unix.go", true},
		{"**/*_unix.go", "a/b/unix.go", false},
		{".gitattributes", ".gitattributes", true},
		{".gitattributes", "web/.gitattributes", false},
	} {
		if got := platformgate.Match(test.pattern, test.name); got != test.want {
			t.Errorf("Match(%q, %q) = %v, want %v", test.pattern, test.name, got, test.want)
		}
	}
}

func TestGate(t *testing.T) {
	t.Parallel()

	const (
		platform = "testdata/files-platform.json"
		outside  = "testdata/files-outside.json"
		renamed  = "testdata/files-rename-paginated.json"
		label    = `["bug","platform-matrix"]`
		noLabel  = `["bug"]`
	)

	for _, test := range []struct {
		name string
		args []string
		want int
	}{
		// A platform path needs the label and both platform jobs green.
		{"platform path, no label", []string{"-event", "pull_request", "-labels", noLabel, "-files", platform, "-changed-files", "1", "-macos", "skipped", "-windows", "skipped"}, kit.ExitViolation},
		{"platform path, label, both green", []string{"-event", "pull_request", "-labels", label, "-files", platform, "-changed-files", "1", "-macos", "success", "-windows", "success"}, kit.ExitClean},
		{"platform path, label, windows red", []string{"-event", "pull_request", "-labels", label, "-files", platform, "-changed-files", "1", "-macos", "success", "-windows", "failure"}, kit.ExitViolation},
		{"outside the platform paths, no label", []string{"-event", "pull_request", "-labels", noLabel, "-files", outside, "-changed-files", "2", "-macos", "skipped", "-windows", "skipped"}, kit.ExitClean},

		// The label asks for both jobs, whatever the paths.
		{"outside, label, macos red", []string{"-event", "pull_request", "-labels", label, "-files", outside, "-changed-files", "2", "-macos", "failure", "-windows", "success"}, kit.ExitViolation},
		{"platform path, label, cancelled", []string{"-event", "pull_request", "-labels", label, "-files", platform, "-changed-files", "1", "-macos", "success", "-windows", "cancelled"}, kit.ExitViolation},
		{"platform path, label, no results", []string{"-event", "pull_request", "-labels", label, "-files", platform, "-changed-files", "1"}, kit.ExitViolation},
		{"no labels at all", []string{"-event", "pull_request", "-labels", "[]", "-files", platform, "-changed-files", "1", "-macos", "skipped", "-windows", "skipped"}, kit.ExitViolation},

		// The repository variable PLATFORMS_ON_EVERY_PR stands in for the label.
		{"variable, both green", []string{"-event", "pull_request", "-labels", noLabel, "-every-pr", "true", "-files", platform, "-changed-files", "1", "-macos", "success", "-windows", "success"}, kit.ExitClean},
		{"variable, macos red", []string{"-event", "pull_request", "-labels", noLabel, "-every-pr", "true", "-files", outside, "-changed-files", "2", "-macos", "failure", "-windows", "success"}, kit.ExitViolation},
		{"variable not exactly true", []string{"-event", "pull_request", "-labels", noLabel, "-every-pr", "TRUE", "-files", platform, "-changed-files", "1", "-macos", "skipped", "-windows", "skipped"}, kit.ExitViolation},

		// Schedule, dispatch and release call: both jobs always run and must pass.
		{"schedule, both green", []string{"-event", "schedule", "-macos", "success", "-windows", "success"}, kit.ExitClean},
		{"schedule, skipped", []string{"-event", "schedule", "-macos", "skipped", "-windows", "success"}, kit.ExitViolation},
		{"dispatch, labels null", []string{"-event", "workflow_dispatch", "-labels", "null", "-macos", "success", "-windows", "failure"}, kit.ExitViolation},

		// Renamed files count with their previous name; the API answer may be several pages.
		{"renamed away from a platform path", []string{"-event", "pull_request", "-labels", noLabel, "-files", renamed, "-changed-files", "2", "-macos", "skipped", "-windows", "skipped"}, kit.ExitViolation},

		// Fail closed: what the gate cannot read is not a pass.
		{"count differs from the pull request", []string{"-event", "pull_request", "-labels", noLabel, "-files", outside, "-changed-files", "3", "-macos", "skipped", "-windows", "skipped"}, kit.ExitCannotRun},
		{"changed-files missing", []string{"-event", "pull_request", "-labels", noLabel, "-files", outside, "-macos", "skipped", "-windows", "skipped"}, kit.ExitCannotRun},
		{"files missing", []string{"-event", "pull_request", "-labels", noLabel, "-changed-files", "0", "-macos", "skipped", "-windows", "skipped"}, kit.ExitCannotRun},
		{"files not JSON", []string{"-event", "pull_request", "-labels", noLabel, "-files", "testdata/files-not-json.json", "-changed-files", "1"}, kit.ExitCannotRun},
		{"files absent", []string{"-event", "pull_request", "-labels", noLabel, "-files", "testdata/no-such-file.json", "-changed-files", "1"}, kit.ExitCannotRun},
		{"labels not JSON", []string{"-event", "pull_request", "-labels", "platform-matrix", "-files", outside, "-changed-files", "2"}, kit.ExitCannotRun},
		{"event missing", []string{"-labels", noLabel, "-files", outside, "-changed-files", "2"}, kit.ExitCannotRun},
		{"positional argument", []string{"-event", "schedule", "-macos", "success", "-windows", "success", "extra"}, kit.ExitCannotRun},
	} {
		var stdout, stderr bytes.Buffer

		args := append([]string{"-root", repoRoot}, test.args...)
		if got := platformgate.Main(context.Background(), args, &stdout, &stderr); got != test.want {
			t.Errorf("%s: exit %d, want %d\nstdout: %s\nstderr: %s", test.name, got, test.want, stdout.String(), stderr.String())
		}
	}
}

// Without the list platform_paths the gate has nothing to compare against: it
// cannot run, it does not pass.
func TestGateWithoutPlatformPathsCannotRun(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(workflows.PolicyFile)), []byte("allowed_actions:\n  - actions/checkout\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Abs("testdata/files-outside.json")
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	args := []string{"-root", root, "-event", "pull_request", "-labels", "[]", "-files", files, "-changed-files", "2", "-macos", "skipped", "-windows", "skipped"}
	if got := platformgate.Main(context.Background(), args, &stdout, &stderr); got != kit.ExitCannotRun {
		t.Errorf("exit %d, want %d; stderr: %s", got, kit.ExitCannotRun, stderr.String())
	}
}

// The plan decides whether the macOS and Windows jobs run; the gate uses the
// same decision.
func TestPlan(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"-event", "pull_request", "-labels", `["platform-matrix"]`}, "run=true\n"},
		{[]string{"-event", "pull_request", "-labels", `["bug"]`}, "run=false\n"},
		{[]string{"-event", "pull_request", "-labels", `[]`, "-every-pr", "true"}, "run=true\n"},
		{[]string{"-event", "schedule", "-labels", `[]`}, "run=true\n"},
		{[]string{"-event", "workflow_dispatch"}, "run=true\n"},
	} {
		var stdout, stderr bytes.Buffer

		args := append([]string{"-plan"}, test.args...)
		if code := platformgate.Main(context.Background(), args, &stdout, &stderr); code != kit.ExitClean || stdout.String() != test.want {
			t.Errorf("plan %q: exit %d, stdout %q; want 0 and %q (stderr %q)", test.args, code, stdout.String(), test.want, stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	if code := platformgate.Main(context.Background(), []string{"-plan", "-event", "pull_request", "-labels", "{"}, &stdout, &stderr); code != kit.ExitCannotRun || stdout.Len() != 0 {
		t.Errorf("plan with unreadable labels: exit %d, stdout %q; want 2 and no output", code, stdout.String())
	}
}

func TestCheckRunners(t *testing.T) {
	t.Parallel()

	const (
		ci        = "jobs:\n  test:\n    name: test (linux)\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make build # windows amd64 too\n"
		platforms = "permissions: {}\njobs:\n  macos:\n    runs-on: macos-15\n  windows:\n    runs-on: windows-2025\n" +
			"  report:\n    runs-on: ubuntu-24.04\n    permissions:\n      issues: write\n"
	)

	if problems := platformgate.CheckRunners(ci, platforms); len(problems) != 0 {
		t.Errorf("clean workflows: %q", problems)
	}

	quoted := strings.NewReplacer("macos-15", `"macos-15"`, "windows-2025", "'windows-2025'").Replace(platforms)
	if problems := platformgate.CheckRunners(ci, quoted); len(problems) != 0 {
		t.Errorf("quoted GitHub-hosted labels: %q", problems)
	}

	for _, test := range []struct {
		name, ci, platforms, want string
	}{
		{"macos in ci", strings.Replace(ci, "ubuntu-24.04", "macos-15", 1), platforms, "ci.yml"},
		{"windows in a ci matrix", ci + "    strategy:\n      matrix:\n        include:\n          - runner: windows-2025\n", platforms, "ci.yml"},
		{"windows-latest in a ci list", strings.Replace(ci, "ubuntu-24.04", "[ubuntu-24.04, windows-latest]", 1), platforms, "ci.yml"},
		{"self-hosted in platforms", ci, strings.Replace(platforms, "macos-15", "[self-hosted, macOS]", 1), "self-hosted"},
		{"Self-Hosted in platforms", ci, strings.Replace(platforms, "windows-2025", "[Self-Hosted, windows]", 1), "self-hosted"},
		{"PC label alone in platforms", ci, strings.Replace(platforms, "macos-15", "secruna-ephemeral", 1), "GitHub-hosted"},
		{"PC labels without self-hosted", ci, strings.Replace(platforms, "macos-15", "[linux, x64, secruna-ephemeral]", 1), "GitHub-hosted"},
		{"runner group in flow form", ci, strings.Replace(platforms, "macos-15", "{group: pc-runners}", 1), "GitHub-hosted"},
		{"runner group in block form", ci, strings.Replace(platforms, "runs-on: windows-2025", "runs-on:\n      group: pc-runners", 1), "GitHub-hosted"},
		{"runner from an expression", ci, strings.Replace(platforms, "macos-15", "${{ vars.RUNNER }}", 1), "GitHub-hosted"},
		{"quoted unknown label", ci, strings.Replace(platforms, "macos-15", `"secruna-ephemeral"`, 1), "GitHub-hosted"},
		{"issues: write on another job", ci, strings.Replace(platforms, "  macos:\n", "  macos:\n    permissions:\n      issues: write\n", 1), "issues: write"},
		{"issues: write at top level", ci, "permissions:\n  issues: write\n" + platforms, "issues: write"},
	} {
		problems := platformgate.CheckRunners(test.ci, test.platforms)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), test.want) {
			t.Errorf("%s: problems %q, want one that mentions %q", test.name, problems, test.want)
		}
	}
}

// The repository's own ci.yml and platforms.yml keep the placement of ADR 0026
// item 6.
func TestRunnersOfTheRepository(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := platformgate.RunnersMain(context.Background(), []string{"-root", repoRoot}, &stdout, &stderr); code != kit.ExitClean {
		t.Errorf("RunnersMain = %d, want 0\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}
}
