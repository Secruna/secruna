// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Names of the steps of the CI job self-scan that the tests below execute.
const (
	stepGuard    = "The scan configuration is not widened (two exclusions, suppressions expire)"
	stepLabel    = "A pull request that changes a suppression needs the label gate-change-reviewed"
	stepRepo     = "Scan the repository; no finding at low or above, no SCN-6xx at all"
	stepNegative = "Negative control, an agent step on pull_request_target must fail the scan"
)

// selfScanStep returns the run script of the named step of the job self-scan.
func selfScanStep(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}

	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}

	for _, step := range workflow.Jobs["self-scan"].Steps {
		if step.Name == name {
			return step.Run
		}
	}

	t.Fatalf("the job self-scan has no step %q", name)

	return ""
}

// runStep runs script with bash -eu in dir with only the given environment
// and returns its combined output and exit code.
func runStep(t *testing.T, script, dir string, env ...string) (string, int) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-euc", script)
	cmd.Dir = dir
	cmd.Env = env

	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}

		return string(out), exit.ExitCode()
	}

	return string(out), 0
}

// writeExec writes an executable shell script.
func writeExec(t *testing.T, path, script string) {
	t.Helper()

	writeIntegrationFile(t, filepath.Dir(path), filepath.Base(path), script)
	if err := os.Chmod(path, 0o750); err != nil {
		t.Fatal(err)
	}
}

// scanLine matches the CLI invocation of a step, without its exit capture.
var scanLine = regexp.MustCompile(`"\$RUNNER_TEMP/secruna" scan \. [^|\n]*`)

// TestNegativeControlRunsTheRepositoryScan: the negative control runs the
// repository scan's exact command line and requires that the repository
// scan's SCN-6xx check fires, so the control proves what the real step does.
func TestNegativeControlRunsTheRepositoryScan(t *testing.T) {
	t.Parallel()

	repo, negative := selfScanStep(t, stepRepo), selfScanStep(t, stepNegative)

	want := scanLine.FindString(repo)
	if want == "" {
		t.Fatal("the repository step runs no scan of .")
	}
	// config.Load reads <unit>/.secruna/scan.yaml unless one of these replaces
	// it; a flag that narrows the scan would bypass the guard on that file.
	for _, flag := range []string{"--config", "--ignore-repo-config", "--baseline", "--rule", "--skip-rule"} {
		if strings.Contains(want, flag+" ") || strings.Contains(want, flag+"=") {
			t.Errorf("the repository scan passes %s, which the guard does not check", flag)
		}
	}
	if got := scanLine.FindString(negative); strings.TrimSpace(got) != strings.TrimSpace(want) {
		t.Errorf("negative control scan = %q, want the repository scan %q", got, want)
	}

	const grep = `grep -Eq '^### [A-Z]+ · SCN-6[0-9]{2} ' "$report"`
	for name, script := range map[string]string{"repository": repo, "negative control": negative} {
		if !strings.Contains(script, grep) {
			t.Errorf("the %s step lacks the SCN-6xx check %s", name, grep)
		}
	}
}

// TestRepositoryScanStepAnySCN6xx: the repository step fails on a SCN-6xx
// finding of any severity, including info, which --fail-on low does not
// catch; other info findings pass. The fake CLI writes the Markdown headings
// that the report template renders ("### INFO · SCN-708 · …").
func TestRepositoryScanStepAnySCN6xx(t *testing.T) {
	t.Parallel()

	script := selfScanStep(t, stepRepo)

	for _, tc := range []struct {
		heading string
		want    int
	}{
		{"### INFO · SCN-699 · Synthetic workflow finding", 1},
		{"### INFO · SCN-708 · Agent instructions file present", 0},
	} {
		runner, root := t.TempDir(), t.TempDir()
		writeExec(t, filepath.Join(runner, "secruna"),
			"#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in md=*) out=\"${a#md=}\";; esac; done\nprintf '%s\\n' \"$FAKE_HEADING\" > \"$out\"\n")

		out, code := runStep(t, script, root, "PATH="+os.Getenv("PATH"), "RUNNER_TEMP="+runner, "FAKE_HEADING="+tc.heading)
		if code != tc.want {
			t.Errorf("%s: exit %d, want %d\n%s", tc.heading, code, tc.want, out)
		}
		if tc.want == 1 && !strings.Contains(out, "a SCN-6xx finding on the repository's own workflows") {
			t.Errorf("%s: the step does not say why it failed\n%s", tc.heading, out)
		}
	}
}

// TestSelfScanStepsWithCLI executes the repository step and the negative
// control with the real CLI on a throw-away work tree: a clean tree passes,
// the fixture installed as a workflow fails the repository step, the control
// passes with the fixture and fails when the fixture is defused.
func TestSelfScanStepsWithCLI(t *testing.T) {
	t.Parallel()

	fixture, err := os.ReadFile(filepath.Join("testdata", "negative-control", "pr-target-agent.yml"))
	if err != nil {
		t.Fatal(err)
	}
	defused := strings.ReplaceAll(string(fixture), "pull_request_target", "push")

	bin := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), "../../../tools/go", "build", "-o", bin, "../../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name, step, workflow, fixture string
		want                          int
	}{
		{name: "repository, clean", step: stepRepo, want: 0},
		{name: "repository, fixture as a workflow", step: stepRepo, workflow: string(fixture), want: 1},
		{name: "negative control", step: stepNegative, fixture: string(fixture), want: 0},
		{name: "negative control, defused fixture", step: stepNegative, fixture: defused, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root, runner := t.TempDir(), t.TempDir()
			for _, dir := range []string{".git", ".github/workflows"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if tc.workflow != "" {
				writeIntegrationFile(t, root, ".github/workflows/pr-target-agent.yml", tc.workflow)
			}
			if tc.fixture != "" {
				writeIntegrationFile(t, root, "tools/repo-checks/selfscan/testdata/negative-control/pr-target-agent.yml", tc.fixture)
			}
			// Fix the date for feed selection while running the unmodified CI step.
			writeExec(t, filepath.Join(runner, "secruna"), "#!/bin/sh\nexec \"$SELFSCAN_TEST_BINARY\" \"$@\" --today 2026-12-03\n")

			out, code := runStep(t, selfScanStep(t, tc.step), root,
				"PATH="+os.Getenv("PATH"), "HOME="+runner, "RUNNER_TEMP="+runner, "SELFSCAN_TEST_BINARY="+bin)
			if code != tc.want {
				t.Fatalf("exit %d, want %d\n%s", code, tc.want, out)
			}
			if tc.step == stepNegative && tc.want == 0 && !strings.Contains(out, "SCN-601") {
				t.Errorf("the control passed without SCN-601\n%s", out)
			}
		})
	}
}

// fakeGo stands in for the go command: it records its arguments, prints
// FAKE_GO_OUT and exits with FAKE_GO_EXIT.
const fakeGo = "#!/bin/sh\necho \"$@\" > \"$FAKE_GO_LOG\"\nprintf '%s\\n' \"$FAKE_GO_OUT\"\nexit \"$FAKE_GO_EXIT\"\n"

// TestGuardStep: the step that runs TestRepositoryConfig passes only when
// that test ran and passed. go test exits 0 when -run matches no test and
// when the test is skipped, so the exit code alone would let the guard be
// deleted, renamed or skipped.
func TestGuardStep(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, goOut, goExit string
		want                int
	}{
		{name: "passed", goOut: "--- PASS: TestRepositoryConfig (0.00s)", goExit: "0", want: 0},
		{name: "failed", goOut: "--- FAIL: TestRepositoryConfig (0.00s)", goExit: "1", want: 1},
		{name: "deleted or renamed", goOut: "testing: warning: no tests to run", goExit: "0", want: 1},
		{name: "skipped", goOut: "--- SKIP: TestRepositoryConfig (0.00s)", goExit: "0", want: 1},
		{name: "another test passed", goOut: "--- PASS: TestRepositoryConfigOther (0.00s)", goExit: "0", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			bin := t.TempDir()
			log := filepath.Join(bin, "go.log")
			writeExec(t, filepath.Join(bin, "go"), fakeGo)

			out, code := runStep(t, selfScanStep(t, stepGuard), t.TempDir(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "RUNNER_TEMP="+bin,
				"FAKE_GO_LOG="+log, "FAKE_GO_OUT="+tc.goOut, "FAKE_GO_EXIT="+tc.goExit)
			if code != tc.want {
				t.Errorf("exit %d, want %d\n%s", code, tc.want, out)
			}
			if !strings.Contains(out, tc.goOut) {
				t.Errorf("the log lacks the output of go test\n%s", out)
			}

			args, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(args), "-run ^TestRepositoryConfig$ ./tools/repo-checks/selfscan") {
				t.Errorf("guard arguments = %q", args)
			}
		})
	}
}

// TestLabelStep executes the label step on a throw-away repository with two
// commits. A fake go stands in for the parsed-file gate
// (TestUnlabelledConfigHasNoSuppression, whose decision TestHasSuppression
// covers): the step must run it for every change of .secruna/scan.yaml
// without the label, whatever the YAML style, and fail when it fails or does
// not run.
func TestLabelStep(t *testing.T) {
	t.Parallel()

	script := selfScanStep(t, stepLabel)
	const resultLine = "--- PASS: TestUnlabelledConfigHasNoSuppression (0.00s)"
	const flow = "{schema: secruna.scan-config/v1, suppress: [{rule: SCN-601, path: a.yml, reason: a reason long enough, expires: 2027-01-31}]}\n"

	for _, tc := range []struct {
		name, second, labelled, goExit, goOut string
		wantRun                               bool
		want                                  int
	}{
		{name: "unchanged", second: "", labelled: "false", goExit: "1", want: 0},
		{name: "labelled", second: flow, labelled: "true", goExit: "1", want: 0},
		{name: "flow-style suppression, unlabelled", second: flow, labelled: "false", goExit: "1", wantRun: true, want: 1},
		{name: "label state unknown", second: flow, labelled: "", goExit: "1", wantRun: true, want: 1},
		{name: "change without suppression", second: header + allowedWalk, labelled: "false", goExit: "0", goOut: resultLine, wantRun: true, want: 0},
		{name: "gate deleted or renamed", second: flow, labelled: "false", goExit: "0", goOut: "testing: warning: no tests to run", wantRun: true, want: 1},
		{name: "gate skipped", second: flow, labelled: "false", goExit: "0", goOut: "--- SKIP: TestUnlabelledConfigHasNoSuppression (0.00s)", wantRun: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root, bin := t.TempDir(), t.TempDir()
			log := filepath.Join(bin, "go.log")
			writeExec(t, filepath.Join(bin, "go"), fakeGo)
			env := []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + bin,
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
				"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com",
				"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com",
				"LABELLED=" + tc.labelled, "FAKE_GO_LOG=" + log, "FAKE_GO_EXIT=" + tc.goExit,
				"FAKE_GO_OUT=" + tc.goOut, "RUNNER_TEMP=" + bin,
			}

			writeIntegrationFile(t, root, ".secruna/scan.yaml", header)
			second := "git add -A && git commit --quiet -m two --allow-empty\n"
			if tc.second != "" {
				second = "printf '%s' \"$SECOND\" > .secruna/scan.yaml\n" + second
			}
			if out, code := runStep(t, "git init --quiet --template= .\ngit add -A\ngit commit --quiet -m one\n"+second, root,
				append(env, "SECOND="+tc.second)...); code != 0 {
				t.Fatalf("prepare the repository: exit %d\n%s", code, out)
			}

			out, code := runStep(t, script, root, env...)
			if code != tc.want {
				t.Errorf("exit %d, want %d\n%s", code, tc.want, out)
			}

			args, err := os.ReadFile(log)
			if ran := err == nil; ran != tc.wantRun {
				t.Fatalf("gate ran = %v, want %v\n%s", ran, tc.wantRun, out)
			}
			if tc.wantRun && !strings.Contains(string(args), "-tags selfscanlabel") ||
				tc.wantRun && !strings.Contains(string(args), "TestUnlabelledConfigHasNoSuppression") {
				t.Errorf("gate arguments = %q", args)
			}
		})
	}
}
