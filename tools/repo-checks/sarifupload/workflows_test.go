// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	releaseWorkflow = "../../../.github/workflows/release.yml"
	uploadWorkflow  = "../../../.github/workflows/sarif-upload.yml"
	jobsStep        = "The jobs of the sarif-upload.yml runs on main of the last 8 days"
)

// jobNames is the value of needs: one name or a list of names.
type jobNames []string

func (n *jobNames) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*n = jobNames{node.Value}

		return nil
	}

	return node.Decode((*[]string)(n))
}

type workflowStep struct {
	Name            string `yaml:"name"`
	Run             string `yaml:"run"`
	ContinueOnError any    `yaml:"continue-on-error"`
}

type workflowJob struct {
	If              string            `yaml:"if"`
	Needs           jobNames          `yaml:"needs"`
	Environment     any               `yaml:"environment"`
	Permissions     map[string]string `yaml:"permissions"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Steps           []workflowStep    `yaml:"steps"`
}

func readWorkflow(t *testing.T, path string) string {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return string(content)
}

func workflowJobs(t *testing.T, content string) map[string]workflowJob {
	t.Helper()

	var workflow struct {
		Jobs map[string]workflowJob `yaml:"jobs"`
	}

	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		t.Fatal(err)
	}

	return workflow.Jobs
}

func stepNamed(t *testing.T, job workflowJob, name string) workflowStep {
	t.Helper()

	for _, step := range job.Steps {
		if step.Name == name {
			return step
		}
	}

	t.Fatalf("no step %q", name)

	return workflowStep{}
}

// runScript runs a step script as the runner does (bash -e), with the given
// command doubles before the system tools on PATH. RUNNER_TEMP is dir.
func runScript(t *testing.T, dir, script string, doubles map[string]string, env ...string) (string, error) {
	t.Helper()

	bin := t.TempDir()
	for name, content := range doubles {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "RUNNER_TEMP=" + dir}, env...)
	out, err := cmd.CombinedOutput()

	return string(out), err
}

// publishing reports whether a job of release.yml can publish: it names an
// environment or may write contents, packages, attestations or an identity token.
func publishing(job workflowJob) bool {
	for _, scope := range []string{"contents", "packages", "attestations", "id-token"} {
		if job.Permissions[scope] == "write" {
			return true
		}
	}

	return job.Environment != nil
}

var statusFunction = regexp.MustCompile(`(?i)\b(always|cancelled|failure|success)\s*\(`)

// waitProblems lists what lets a publishing job of release.yml run on a tag
// without a successful sarif-fresh. GitHub skips a job when a job it needs did
// not succeed, unless its condition calls a status function: such a condition
// must ask for the result itself.
func waitProblems(jobs map[string]workflowJob) []string {
	fresh, ok := jobs["sarif-fresh"]
	if !ok {
		return []string{"no job sarif-fresh"}
	}

	var problems []string

	if fresh.If != "github.event_name == 'push'" {
		problems = append(problems, "sarif-fresh does not run on every tag push")
	}

	checks, mayFail := false, fresh.ContinueOnError != nil

	for _, step := range fresh.Steps {
		checks = checks || strings.Contains(step.Run, "sarifupload/cmd/sarifupload fresh -jobs")
		mayFail = mayFail || step.ContinueOnError != nil
	}

	if !checks {
		problems = append(problems, "sarif-fresh does not run the check")
	}

	if mayFail {
		problems = append(problems, "sarif-fresh passes although a step failed")
	}

	for _, id := range slices.Sorted(maps.Keys(jobs)) {
		job := jobs[id]

		switch {
		case !publishing(job):
		case !slices.Contains(job.Needs, "sarif-fresh"):
			problems = append(problems, id+" does not need sarif-fresh")
		case statusFunction.MatchString(job.If) && !strings.Contains(job.If, "needs.sarif-fresh.result == 'success'"):
			problems = append(problems, id+" does not ask for the success of sarif-fresh")
		}
	}

	return problems
}

// Every publishing job of release.yml waits for sarif-fresh; each defect is a
// negative control.
func TestPublishingWaitsForFresh(t *testing.T) {
	t.Parallel()

	release := readWorkflow(t, releaseWorkflow)
	jobs := workflowJobs(t, release)

	var ids []string

	for _, id := range slices.Sorted(maps.Keys(jobs)) {
		if publishing(jobs[id]) {
			ids = append(ids, id)
		}
	}

	if diff := cmp.Diff([]string{"action-mirror", "build-sign", "cask-publish", "ciwrappers", "npm-publish"}, ids); diff != "" {
		t.Errorf("publishing jobs (-want +got):\n%s", diff)
	}

	if got := waitProblems(jobs); len(got) != 0 {
		t.Errorf("release.yml: %q, want no problem", got)
	}

	for _, tc := range []struct{ name, old, replacement, want string }{
		{"job removed", "\n  sarif-fresh:\n", "\n  other:\n", "no job sarif-fresh"},
		{"job limited to some tags", "  sarif-fresh:\n    if: github.event_name == 'push'\n", "  sarif-fresh:\n    if: github.ref == 'refs/tags/v1.0.0'\n", "sarif-fresh does not run on every tag push"},
		{"build does not need it", "claims, platforms, sarif-fresh]", "claims, platforms]", "build-sign does not need sarif-fresh"},
		{"channel does not need it", "platforms, sarif-fresh, build-sign]", "platforms, build-sign]", "npm-publish does not need sarif-fresh"},
		{"channel does not ask for the result", "needs.sarif-fresh.result == 'success'", "needs.sarif-fresh.result != 'cancelled'", "npm-publish does not ask for the success of sarif-fresh"},
		{"job may fail", "    name: sarif-fresh\n", "    name: sarif-fresh\n    continue-on-error: true\n", "sarif-fresh passes although a step failed"},
		{"step may fail", "      - name: " + jobsStep + "\n", "      - name: " + jobsStep + "\n        continue-on-error: true\n", "sarif-fresh passes although a step failed"},
		{"check removed", "sarifupload fresh -jobs", "sarifupload other -jobs", "sarif-fresh does not run the check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(release, tc.old) {
				t.Fatalf("release.yml does not contain %q", tc.old)
			}

			broken := strings.Replace(release, tc.old, tc.replacement, 1)
			if got := waitProblems(workflowJobs(t, broken)); !slices.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q among them", got, tc.want)
			}
		})
	}
}

// The doubles of the job list step. gh applies the --jq filter with jq, as the
// real one does with its own: it answers with the runs RUNS and the jobs of
// each run; FAIL names a request that fails. Any other call exits 2.
const (
	ghJobsDouble = `#!/usr/bin/env bash
set -eo pipefail
[ "$1 $2 $4 $#" = "api --paginate --jq 5" ] || exit 2
case "$3" in
  "repos/acme/secruna/actions/workflows/sarif-upload.yml/runs?branch=main&created=%3E%3D2026-11-23&per_page=100")
    [ "$FAIL" != runs ] || exit 1
    for id in $RUNS; do
      echo '{"workflow_runs":[{"id":'"$id"',"name":"sarif-upload","path":".github/workflows/sarif-upload.yml","event":"schedule","head_branch":"main","status":"completed"}]}'
    done ;;
  "repos/acme/secruna/actions/runs/1301/jobs?per_page=100")
    echo '{"jobs":[{"run_id":1301,"workflow_name":"sarif-upload","head_branch":"main","name":"replay","status":"completed","conclusion":"success","completed_at":"2026-11-29T03:31:00Z"},'
    echo '{"run_id":1301,"workflow_name":"sarif-upload","head_branch":"main","name":"upload","status":"completed","conclusion":"success","completed_at":"2026-11-29T03:52:00Z"}]}' ;;
  "repos/acme/secruna/actions/runs/1302/jobs?per_page=100")
    [ "$FAIL" != jobs ] || exit 1
    echo '{"jobs":[{"run_id":1302,"workflow_name":"sarif-upload","head_branch":"main","name":"upload","status":"completed","conclusion":"skipped","completed_at":"2026-11-30T03:31:01Z"}]}' ;;
  *) echo "unexpected request: $3" >&2; exit 2 ;;
esac | jq -c "$5"
`
	dateDouble = `#!/bin/sh
[ "$*" = "-u -d 8 days ago +%Y-%m-%d" ] || exit 2
echo 2026-11-23
`
)

// The step of sarif-fresh that reads the job list, run against recorded
// answers, and the check over the file it writes. A request that fails stops
// the step: a partial list is never checked.
func TestFreshJobListStep(t *testing.T) {
	t.Parallel()

	step := stepNamed(t, workflowJobs(t, readWorkflow(t, releaseWorkflow))["sarif-fresh"], jobsStep)
	doubles := map[string]string{"gh": ghJobsDouble, "date": dateDouble}

	for _, tc := range []struct {
		name, runs, fail string
		stepOK           bool
		wantCode         int
		wantOut          string
	}{
		{"a successful upload", "1302 1301", "", true, kit.ExitClean, "succeeded on main at 2026-11-29T03:52:00Z (run 1301)"},
		{"only a skipped upload", "1302", "", true, kit.ExitViolation, "(1 jobs read)"},
		{"no run", "", "", true, kit.ExitViolation, "(0 jobs read)"},
		{"the run list fails", "1301 1302", "runs", false, 0, ""},
		{"the jobs of a later run fail", "1301 1302", "jobs", false, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			out, err := runScript(t, dir, step.Run, doubles, "GITHUB_REPOSITORY=acme/secruna", "RUNS="+tc.runs, "FAIL="+tc.fail)
			if (err == nil) != tc.stepOK {
				t.Fatalf("step: err = %v, want ok = %v; output:\n%s", err, tc.stepOK, out)
			}

			jobs := filepath.Join(dir, "jobs.json")

			if !tc.stepOK {
				if _, err := os.Stat(jobs); !os.IsNotExist(err) {
					t.Errorf("the failed step left a job list (%v)", err)
				}

				return
			}

			code, stdout, stderr := runMain(t, "fresh", "-jobs", jobs, "-now", testNow)
			if code != tc.wantCode || !strings.Contains(stdout, tc.wantOut) {
				t.Errorf("fresh = %d, stdout %q, stderr %q; want %d and %q", code, stdout, stderr, tc.wantCode, tc.wantOut)
			}
		})
	}
}

// A failed nightly or manual run opens an issue that links to the run, from
// the only job that holds issues: write.
func TestFailedRunOpensAnIssue(t *testing.T) {
	t.Parallel()

	jobs := workflowJobs(t, readWorkflow(t, uploadWorkflow))

	job, ok := jobs["issue"]
	if !ok {
		t.Fatal("sarif-upload.yml has no job issue")
	}

	if diff := cmp.Diff(jobNames{"replay", "upload"}, job.Needs); diff != "" {
		t.Errorf("needs (-want +got):\n%s", diff)
	}

	if want := "failure() && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"; job.If != want {
		t.Errorf("if = %q, want %q", job.If, want)
	}

	for id, other := range jobs {
		want := map[string]string{"contents": "read"}

		switch id {
		case "issue":
			want = map[string]string{"issues": "write"}
		case "not-configured":
			want = map[string]string{}
		}

		if diff := cmp.Diff(want, other.Permissions); diff != "" {
			t.Errorf("permissions of %s (-want +got):\n%s", id, diff)
		}
	}

	step := stepNamed(t, job, "Open an issue")
	double := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$RUNNER_TEMP/arguments\"\nexit \"$STATUS\"\n"

	for _, status := range []int{0, 1} {
		dir := t.TempDir()

		out, err := runScript(t, dir, step.Run, map[string]string{"gh": double},
			fmt.Sprintf("STATUS=%d", status), "REPOSITORY=acme/secruna", "RUN_URL=https://example.com/runs/7")
		if (err == nil) != (status == 0) {
			t.Errorf("gh exits %d: err = %v; output:\n%s", status, err, out)
		}

		arguments, err := os.ReadFile(filepath.Join(dir, "arguments"))
		if err != nil {
			t.Fatal(err)
		}

		if got := string(arguments); !strings.HasPrefix(got, "issue\ncreate\n--repo\nacme/secruna\n") || !strings.Contains(got, "https://example.com/runs/7") {
			t.Errorf("gh arguments:\n%s", got)
		}
	}
}
