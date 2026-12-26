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

	// The last four are the command files that build Windows-only behaviour
	// at run time (by runtime.GOOS, not by file suffix) and the Windows smoke
	// test itself: a change to them must run the Windows job.
	want := []string{
		"internal/platform/**", "**/*_windows.go", "**/*_darwin.go", "**/*_unix.go", ".gitattributes",
		"internal/cli/windows_smoke_test.go", "internal/cli/guard_pause*.go", "internal/cli/guard_trust*.go",
		"internal/cli/guard_remove*.go",
	}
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

// An entry the parser cannot read must not end the list quietly: the gate
// would run with the patterns before it only.
func TestPlatformPathsRefusesAnUnreadableEntry(t *testing.T) {
	t.Parallel()

	for _, governance := range []string{
		"platform_paths:\n  - \"internal/platform/**\"\n  - two words\n  - \"**/*_windows.go\"\n",
		"platform_paths:\n  - \"internal/platform/**\"\n  -\"**/*_windows.go\"\n",
		"platform_paths:\n  - \"internal/platform/**\"\n  internal/x/**\n",
		"platform_paths: [\"internal/platform/**\"]\n",
	} {
		if got, err := platformgate.PlatformPaths(governance); err == nil {
			t.Errorf("PlatformPaths(%q) = %q, want an error", governance, got)
		}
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
		{"internal/cli/guard_pause*.go", "internal/cli/guard_pause.go", true},
		{"internal/cli/guard_pause*.go", "internal/cli/guard_pause_test.go", true},
		{"internal/cli/guard_pause*.go", "internal/cli/guard.go", false},
		{"internal/cli/guard_trust*.go", "pkg/internal/cli/guard_trust.go", false},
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
		{"workflow_call, both green", []string{"-event", "workflow_call", "-labels", noLabel, "-macos", "success", "-windows", "success"}, kit.ExitClean},
		{"workflow_call, skipped", []string{"-event", "workflow_call", "-labels", noLabel, "-macos", "skipped", "-windows", "skipped"}, kit.ExitViolation},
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
		{"labels too long", []string{"-event", "pull_request", "-labels", `["` + strings.Repeat("a", 64<<10) + `"]`, "-files", outside, "-changed-files", "2"}, kit.ExitCannotRun},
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
		{[]string{"-event", "workflow_call", "-labels", `["bug"]`}, "run=true\n"},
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

	// The comments name what the rules refuse: the rules must read past them.
	const (
		ci = "jobs:\n  test:\n    name: test (linux)\n    runs-on: ubuntu-24.04 # was macos-15\n    steps:\n      - run: make build # windows amd64 too\n"

		gate = "  gate:\n    needs: [plan, macos, windows]\n    if: always()\n    runs-on: ubuntu-24.04\n    steps:\n" +
			"      - env:\n          MACOS: ${{ needs.macos.result }}\n          WINDOWS: ${{ needs.windows.result }}\n" +
			"        run: >-\n          tools/go run ./tools/repo-checks platform-gate\n          -macos \"$MACOS\" -windows \"$WINDOWS\"\n"

		platforms = "permissions: {}\njobs:\n  macos:\n    runs-on: macos-15 # never self-hosted\n    # issues: write is for report only\n  windows:\n    runs-on: windows-2025\n" +
			gate + "  report:\n    runs-on: ubuntu-24.04\n    permissions:\n      issues: write\n"
	)

	if problems := platformgate.CheckRunners(ci, platforms); len(problems) != 0 {
		t.Errorf("clean workflows: %q", problems)
	}

	quoted := strings.NewReplacer("macos-15", `"macos-15"`, "windows-2025", "'windows-2025'").Replace(platforms)
	if problems := platformgate.CheckRunners(ci, quoted); len(problems) != 0 {
		t.Errorf("quoted GitHub-hosted labels: %q", problems)
	}

	moreNeeds := strings.Replace(platforms, "[plan, macos, windows]", "[plan, macos, windows, determinism]", 1)
	if problems := platformgate.CheckRunners(ci, moreNeeds); len(problems) != 0 {
		t.Errorf("gate that needs more jobs: %q", problems)
	}

	// Only the step that runs the gate must be unconditional.
	otherStep := strings.Replace(platforms, "      - env:\n", "      - if: needs.plan.outputs.run == 'true'\n        run: test \"$DETERMINISM\" = success\n      - env:\n", 1)
	if problems := platformgate.CheckRunners(ci, otherStep); len(problems) != 0 {
		t.Errorf("a condition on another step of the gate: %q", problems)
	}

	// The block of a runner key ends at the next key or list item.
	afterBlock := ci + "    strategy:\n      matrix:\n        include:\n          - os:\n              - linux\n          - name: not windows\n"
	if problems := platformgate.CheckRunners(afterBlock, platforms); len(problems) != 0 {
		t.Errorf("a platform word after the block of a runner key: %q", problems)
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

		// Runner forms that runnerImage alone does not see.
		{"macOS label in a ci flow list", strings.Replace(ci, "ubuntu-24.04", "[self-hosted, macOS]", 1), platforms, "ci.yml"},
		{"macOS label in a ci block list", strings.Replace(ci, "runs-on: ubuntu-24.04", "runs-on:\n      - self-hosted\n      - macOS", 1), platforms, "ci.yml"},
		{"Windows label in a ci runner group", strings.Replace(ci, "runs-on: ubuntu-24.04", "runs-on:\n      group: g\n      labels: [Windows]", 1), platforms, "ci.yml"},
		{"windows os in a ci matrix block list", ci + "    strategy:\n      matrix:\n        os:\n          - windows\n", platforms, "ci.yml"},
		{"macOS label in a ci list at the indentation of its key", strings.Replace(ci, "runs-on: ubuntu-24.04", "runs-on:\n    - self-hosted\n    - macOS", 1), platforms, "ci.yml"},
		{"macOS label in a ci flow list over two lines", strings.Replace(ci, "runs-on: ubuntu-24.04", "runs-on: [self-hosted,\n      macOS]", 1), platforms, "ci.yml"},
		{"macOS label under a quoted ci key", strings.Replace(ci, "runs-on: ubuntu-24.04", `"runs-on": macOS`, 1), platforms, "ci.yml"},
		{"windows os in a ci flow mapping", ci + "    strategy:\n      matrix:\n        include: [{arch: x64, os: windows}]\n", platforms, "ci.yml"},
		{"PC label under a quoted key in platforms", ci, strings.Replace(platforms, "runs-on: macos-15", `"runs-on": secruna-ephemeral`, 1), "GitHub-hosted"},
		{"PC label in a flow mapping in platforms", ci, platforms + "  extra: {runs-on: secruna-ephemeral}\n", "GitHub-hosted"},

		// Other ways to grant issues: write.
		{"write-all on another job", ci, strings.Replace(platforms, "  macos:\n", "  macos:\n    permissions: write-all\n", 1), "write-all"},
		{"write-all at top level", ci, strings.Replace(platforms, "permissions: {}", "permissions: write-all", 1), "write-all"},
		{"write-all on report", ci, strings.Replace(platforms, "    permissions:\n      issues: write\n", "    permissions: write-all\n", 1), "write-all"},
		{"issues: write in a flow mapping", ci, strings.Replace(platforms, "  macos:\n", "  macos:\n    permissions: { issues: write }\n", 1), "issues: write"},
		{"issues: write with a quoted key", ci, strings.Replace(platforms, "  macos:\n", "  macos:\n    permissions:\n      \"issues\": 'write'\n", 1), "issues: write"},

		{"issues: write on a job with a quoted name", ci, platforms + "  \"extra\":\n    runs-on: ubuntu-24.04\n    permissions:\n      issues: write\n", "issues: write"},
		{"permissions of report through an alias", ci, strings.Replace(strings.Replace(platforms, "    permissions:\n      issues: write\n", "    permissions: &p\n      issues: write\n", 1), "  macos:\n", "  macos:\n    permissions: *p\n", 1), "alias"},

		// The wiring of the job gate is what keeps it fail-closed.
		{"gate without if: always()", ci, strings.Replace(platforms, "    if: always()\n", "", 1), "gate"},
		{"gate without needs on windows", ci, strings.Replace(platforms, "[plan, macos, windows]", "[plan, macos]", 1), "gate"},
		{"gate with a hard-coded result", ci, strings.Replace(platforms, `-macos "$MACOS" -windows "$WINDOWS"`, "-macos success -windows success", 1), "gate"},
		{"gate with an overriding flag", ci, strings.Replace(platforms, `-macos "$MACOS" -windows "$WINDOWS"`+"\n", `-macos "$MACOS" -windows "$WINDOWS"`+"\n          -macos success\n", 1), "gate"},
		{"gate with a constant result", ci, strings.Replace(platforms, "MACOS: ${{ needs.macos.result }}", "MACOS: success", 1), "gate"},
		{"gate with continue-on-error", ci, strings.Replace(platforms, "    if: always()\n", "    if: always()\n    continue-on-error: true\n", 1), "gate"},
		{"gate step with a condition", ci, strings.Replace(platforms, "      - env:\n", "      - if: needs.plan.outputs.run == 'true'\n        env:\n", 1), "gate"},
		{"gate step with a condition after its command", ci, strings.Replace(platforms, `-windows "$WINDOWS"`+"\n", `-windows "$WINDOWS"`+"\n        if: false\n", 1), "gate"},
		{"gate step that ignores the exit code", ci, strings.Replace(platforms, `-windows "$WINDOWS"`+"\n", `-windows "$WINDOWS"`+"\n          || true\n", 1), "gate"},
		{"no gate job", ci, strings.Replace(platforms, gate, "", 1), "gate"},
	} {
		problems := platformgate.CheckRunners(test.ci, test.platforms)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), test.want) {
			t.Errorf("%s: problems %q, want one that mentions %q", test.name, problems, test.want)
		}
	}
}

// The runner of every job is resolved from the parsed YAML: what no single line
// shows is refused, and what cannot be resolved is refused too.
func TestCheckRunnersResolvesTheRunner(t *testing.T) {
	t.Parallel()

	const (
		runsOn = "runs-on: ubuntu-24.04"
		ci     = "jobs:\n  test:\n    " + runsOn + "\n"
		matrix = "jobs:\n  test:\n    runs-on: ${{ matrix.image }}\n    strategy:\n      matrix:\n"

		platforms = "jobs:\n  macos:\n    runs-on: macos-15\n  gate:\n    needs: [plan, macos, windows]\n    if: always()\n    runs-on: ubuntu-24.04\n    steps:\n" +
			"      - env:\n          MACOS: ${{ needs.macos.result }}\n          WINDOWS: ${{ needs.windows.result }}\n" +
			"        run: >-\n          tools/go run ./tools/repo-checks platform-gate\n          -macos \"$MACOS\" -windows \"$WINDOWS\"\n"
	)

	withRunner := func(runner string) string { return strings.Replace(ci, runsOn, runner, 1) }

	for name, content := range map[string]string{
		"one label":               ci,
		"the ephemeral runner":    withRunner("runs-on: [self-hosted, linux, x64, secruna-ephemeral]"),
		"a list over two lines":   withRunner("runs-on: [self-hosted, linux,\n      x64, secruna-ephemeral]"),
		"the LINUX_RUNNER switch": withRunner(`runs-on: ${{ fromJSON(github.event.pull_request.head.repo.fork && '"ubuntu-24.04"' || vars.LINUX_RUNNER || '"ubuntu-24.04"') }}`),
		"a matrix key":            matrix + "        image: [ubuntu-24.04, ubuntu-24.04-arm]\n",
		"a matrix include":        matrix + "        include:\n          - image: ubuntu-24.04\n          - image: ubuntu-24.04-arm\n",
		"an alias":                "x: &r ubuntu-24.04\n" + withRunner("runs-on: *r"),
	} {
		if problems := platformgate.CheckRunners(content, platforms); len(problems) != 0 {
			t.Errorf("ci.yml with %s: %q", name, problems)
		}
	}

	for name, content := range map[string]string{
		"an alias of a macOS label":        "x: &r [self-hosted, macOS]\n" + withRunner("runs-on: *r"),
		"an escaped key":                   withRunner(`"runs\x2don": macOS`),
		"a label from another matrix key":  matrix + "        image: [ubuntu-24.04, macOS]\n",
		"a label from a matrix include":    matrix + "        image: [ubuntu-24.04]\n        include:\n          - image: Windows\n",
		"a computed matrix":                strings.TrimSuffix(matrix, "\n") + " ${{ fromJSON(vars.MATRIX) }}\n",
		"a computed matrix key":            matrix + "        image: ${{ fromJSON(vars.IMAGES) }}\n",
		"a computed matrix include":        matrix + "        image: [ubuntu-24.04]\n        include: ${{ fromJSON(vars.MORE) }}\n",
		"a computed matrix value":          matrix + "        image: [\"${{ vars.IMAGE }}\"]\n",
		"a matrix without the key":         matrix + "        arch: [amd64]\n",
		"no matrix":                        withRunner("runs-on: ${{ matrix.image }}"),
		"a variable":                       withRunner("runs-on: ${{ vars.RUNNER }}"),
		"an expression on its own line":    withRunner("runs-on: >-\n      ${{ fromJSON(vars.RUNNER) }}"),
		"an expression in a list":          withRunner("runs-on: [self-hosted, \"${{ vars.OS }}\"]"),
		"a runner group":                   withRunner("runs-on: {group: pc-runners}"),
		"an unknown label":                 withRunner("runs-on: pc-runner"),
		"an empty list":                    withRunner("runs-on: []"),
		"an empty runs-on":                 withRunner("runs-on:"),
		"a called workflow without runner": withRunner("uses: ./.github/workflows/other.yml"),
		"a job that is not a mapping":      "jobs:\n  test: text\n",
		"no jobs":                          "name: ci\n",
		"no content":                       "",
		"a syntax error":                   ci + "  \tx: [\n",
	} {
		problems := platformgate.CheckRunners(content, platforms)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), "ci.yml") {
			t.Errorf("ci.yml with %s: problems %q, want one of ci.yml", name, problems)
		}
	}

	for name, extra := range map[string]string{
		"an escaped key":    "  extra:\n    \"runs\\x2don\": pc-runner\n",
		"a called workflow": "  extra:\n    uses: ./.github/workflows/other.yml\n",
		"a syntax error":    "  \tx: [\n",
	} {
		problems := platformgate.CheckRunners(ci, platforms+extra)
		if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), "platforms.yml") {
			t.Errorf("platforms.yml with %s: problems %q, want one of platforms.yml", name, problems)
		}
	}

	// The report names the jobs in one order, whatever the order of the map.
	two := "jobs:\n  b:\n    runs-on: pc-runner\n  a:\n    runs-on: pc-runner\n"
	for range 20 {
		if problems := platformgate.CheckRunners(two, platforms); len(problems) != 2 || !strings.Contains(problems[0], "job a:") {
			t.Fatalf("problems %q, want job a before job b", problems)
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

// The gate reads the labels from the event payload, so removing the label must
// start a new run: a green gate of the labelled run would stay otherwise. Only
// a pull request cancels its older run: a cancelled weekly run opens no issue.
// The job report creates its label first: gh refuses an issue with a label that
// does not exist.
func TestPlatformsWorkflowOfTheRepository(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "platforms.yml"))
	if err != nil {
		t.Fatal(err)
	}

	content := string(raw)

	for _, want := range []string{
		"  pull_request:\n    types: [opened, synchronize, reopened, labeled, unlabeled]\n",
		"  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("platforms.yml does not contain %q", want)
		}
	}

	// A called run always runs the macOS and Windows jobs: in it, github.event_name
	// is the event of the caller, so the input marks the call. It has its own
	// concurrency group: a call from a pull request must not cancel, or be
	// cancelled by, the run of the pull request itself.
	for want, count := range map[string]int{
		"  workflow_call:\n    inputs:\n      all-platforms:\n":                                      1,
		"        type: boolean\n        default: true\n":                                             1,
		"\nenv:\n  EVENT_NAME: ${{ inputs.all-platforms && 'workflow_call' || github.event_name }} ": 1,
		" EVENT_NAME: ":            1,
		" -event \"$EVENT_NAME\" ": 2,
		"  group: platforms-${{ github.ref }}${{ inputs.all-platforms && '-call' || '' }}\n": 1,
	} {
		if got := strings.Count(content, want); got != count {
			t.Errorf("platforms.yml contains %q %d times, want %d", want, got, count)
		}
	}

	label := strings.Index(content, "gh label create platform ")
	if issue := strings.Index(content, "gh issue create "); label < 0 || issue < label {
		t.Errorf("platforms.yml: the label platform is not created before the issue (offsets %d, %d)", label, issue)
	}
}

// The saved API answer is bounded: a larger one is an error, not a shorter list.
func TestParseFilesRefusesAnOversizedAnswer(t *testing.T) {
	t.Parallel()

	answer := `[{"filename":"internal/platform/a.go"}]` + strings.Repeat(" ", 32<<20)
	if paths, _, err := platformgate.ParseFiles(strings.NewReader(answer)); err == nil {
		t.Errorf("ParseFiles accepted an answer over the limit: %q", paths)
	}
}

// ParseFiles never panics on the recorded answers and the malformed ones, and
// what it returns has a non-empty path for every file it counted.
func TestParseFilesProperty(t *testing.T) {
	t.Parallel()

	var inputs [][]byte

	for _, name := range []string{"files-platform.json", "files-outside.json", "files-rename-paginated.json", "files-not-json.json"} {
		content, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}

		inputs = append(inputs, content)
	}

	inputs = append(inputs,
		[]byte(`[{"filename":""}]`),
		[]byte(`[][][{"filename":"a"}]x`),
		[]byte(""),
		[]byte("["+strings.Repeat(`{"filename":"a"},`, 1000)+`{"filename":"b"}]`),
		[]byte(strings.Repeat("[", 10000)),
		[]byte(`[{"filename":"a","previous_filename":""}]`),
	)

	for _, content := range inputs {
		paths, count, err := platformgate.ParseFiles(bytes.NewReader(content))
		if err != nil {
			if paths != nil || count != 0 {
				t.Errorf("an error with a result: %q, %d", paths, count)
			}

			continue
		}

		if len(paths) < count || slices.Contains(paths, "") {
			t.Errorf("%d files, paths %q", count, paths)
		}
	}
}

// The labels are read before anything else: whatever they are, the plan
// either answers run=true or run=false, or cannot run.
func TestPlanLabelsProperty(t *testing.T) {
	t.Parallel()

	for _, labels := range []string{
		"", "null", "[]", `["platform-matrix"]`, `["a",1]`, "{", `"platform-matrix"`,
		`[null]`, `["platform-matrix","platform-matrix"]`, `[{"name":"platform-matrix"}]`,
		strings.Repeat("[", 10000), `["` + strings.Repeat("a", 70<<10) + `"]`,
	} {
		var stdout, stderr bytes.Buffer

		code := platformgate.Main(context.Background(), []string{"-plan", "-event", "pull_request", "-labels", labels}, &stdout, &stderr)

		switch {
		case code == kit.ExitCannotRun && stdout.Len() == 0:
		case code == kit.ExitClean && (stdout.String() == "run=true\n" || stdout.String() == "run=false\n"):
		default:
			t.Errorf("labels %.40q: exit %d, stdout %q", labels, code, stdout.String())
		}
	}
}
