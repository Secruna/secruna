// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// testNow is the injected clock of the fresh mode: no test reads the real one.
const testNow = "2026-12-01T12:00:00Z"

// The fresh mode of release.yml job sarif-fresh (sdl.md §6 item 27) over
// recorded job lists of sarif-upload.yml: only a successful job upload on main
// within 7 days passes. Never passed, only skipped uploads and a success 8 days
// old are the negative controls and exit 1.
func TestFresh(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		jobs     string
		wantCode int
		wantOut  string
	}{
		{
			name:     "a success 2 days old passes",
			jobs:     "testdata/fresh-2-days-old.json",
			wantCode: kit.ExitClean,
			wantOut:  "sarifupload: fresh: job upload of sarif-upload succeeded on main at 2026-11-29T03:52:00Z (run 1301), within 7 days of 2026-12-01T12:00:00Z\n",
		},
		{
			name:     "never passed: failure, other branch, other workflow, in progress (negative control)",
			jobs:     "testdata/fresh-never-passed.json",
			wantCode: kit.ExitViolation,
			wantOut:  "sarifupload: fresh: no successful job upload of sarif-upload on main within 7 days of 2026-12-01T12:00:00Z (5 jobs read): release checklist item 27 is not met\n",
		},
		{
			name:     "only skipped uploads (negative control)",
			jobs:     "testdata/fresh-only-skipped.json",
			wantCode: kit.ExitViolation,
			wantOut:  "sarifupload: fresh: no successful job upload of sarif-upload on main within 7 days of 2026-12-01T12:00:00Z (6 jobs read): release checklist item 27 is not met\n",
		},
		{
			name:     "last success 8 days old (negative control)",
			jobs:     "testdata/fresh-8-days-old.json",
			wantCode: kit.ExitViolation,
			wantOut:  "sarifupload: fresh: no successful job upload of sarif-upload on main within 7 days of 2026-12-01T12:00:00Z (3 jobs read): release checklist item 27 is not met\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runMain(t, "fresh", "-jobs", test.jobs, "-now", testNow)
			if code != test.wantCode || stdout != test.wantOut {
				t.Errorf("fresh %s = %d\nstdout: %q\nstderr: %q\nwant %d and stdout %q", test.jobs, code, stdout, stderr, test.wantCode, test.wantOut)
			}
		})
	}
}

// Edge cases of the job list that must not count as a pass, and the boundary.
func TestFreshEdges(t *testing.T) {
	t.Parallel()

	const run = `{"id":9,"path":".github/workflows/sarif-upload.yml","event":"schedule","head_branch":"main"}`

	job := func(completed string) string {
		return `{"runs":[` + run + `],"jobs":[{"run_id":9,"workflow_name":"sarif-upload","head_branch":"main","name":"upload","status":"completed","conclusion":"success","completed_at":` + completed + `}]}`
	}

	// The good job, with another run than the one it names.
	withRun := func(old, replacement string) string {
		return strings.Replace(job(`"2026-11-30T12:00:00Z"`), run, strings.Replace(run, old, replacement, 1), 1)
	}

	tests := []struct {
		name     string
		content  string
		wantCode int
	}{
		{name: "no job at all", content: `{"runs":[],"jobs":[]}`, wantCode: kit.ExitViolation},
		{name: "manual run", content: withRun(`"schedule"`, `"workflow_dispatch"`), wantCode: kit.ExitClean},
		{name: "path with the ref of the run", content: withRun(`.yml"`, `.yml@main"`), wantCode: kit.ExitClean},
		{name: "another workflow file of the same name", content: withRun(`sarif-upload.yml`, `other.yml`), wantCode: kit.ExitViolation},
		{name: "run without a path", content: withRun(`"path"`, `"other"`), wantCode: kit.ExitViolation},
		{name: "run of another event", content: withRun(`"schedule"`, `"pull_request"`), wantCode: kit.ExitViolation},
		{name: "run of another branch", content: withRun(`"main"`, `"other"`), wantCode: kit.ExitViolation},
		{name: "job of a run that is not listed", content: withRun(`"id":9`, `"id":8`), wantCode: kit.ExitViolation},
		{name: "job and run without an id", content: strings.Replace(withRun(`"id":9,`, ``), `"run_id":9,`, ``, 1), wantCode: kit.ExitViolation},
		{name: "run list missing", content: strings.Replace(job(`"2026-11-30T12:00:00Z"`), `"runs"`, `"other"`, 1), wantCode: kit.ExitCannotRun},
		{name: "exactly 7 days old", content: job(`"2026-11-24T12:00:00Z"`), wantCode: kit.ExitClean},
		{name: "7 days and 1 second old", content: job(`"2026-11-24T11:59:59Z"`), wantCode: kit.ExitViolation},
		{name: "completed in the future", content: job(`"2026-12-01T12:00:01Z"`), wantCode: kit.ExitViolation},
		{name: "unparsable completion time", content: job(`"yesterday"`), wantCode: kit.ExitViolation},
		{name: "no completion time", content: job(`null`), wantCode: kit.ExitViolation},
		{name: "conclusion success, status queued", content: strings.Replace(job(`"2026-11-30T12:00:00Z"`), `"completed"`, `"queued"`, 1), wantCode: kit.ExitViolation},
		{name: "list missing", content: `{"runs":[],"total_count":3}`, wantCode: kit.ExitCannotRun},
		{name: "list null", content: `{"runs":[],"jobs":null}`, wantCode: kit.ExitCannotRun},
		{name: "not JSON", content: `<html>rate limited</html>`, wantCode: kit.ExitCannotRun},
		{name: "empty file", content: ``, wantCode: kit.ExitCannotRun},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "jobs.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if code, stdout, stderr := runMain(t, "fresh", "-jobs", path, "-now", testNow); code != test.wantCode {
				t.Errorf("fresh over %s = %d, want %d\nstdout: %q\nstderr: %q", test.content, code, test.wantCode, stdout, stderr)
			}
		})
	}
}

// A job list at the limit is read; one job more fails closed and names the
// limit: a flooded list never decides.
func TestFreshJobLimit(t *testing.T) {
	t.Parallel()

	list := func(jobs int) string {
		return `{"runs":[],"jobs":[` + strings.TrimSuffix(strings.Repeat("{},", jobs), ",") + `]}`
	}

	atLimit := filepath.Join(t.TempDir(), "jobs.json")
	if err := os.WriteFile(atLimit, []byte(list(maxJobs)), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, stdout, stderr := runMain(t, "fresh", "-jobs", atLimit, "-now", testNow); code != kit.ExitViolation || !strings.Contains(stdout, "(10000 jobs read)") {
		t.Errorf("fresh at the limit = %d, stdout %q, stderr %q; want %d and 10000 jobs read", code, stdout, stderr, kit.ExitViolation)
	}

	path := filepath.Join(t.TempDir(), "jobs.json")
	if err := os.WriteFile(path, []byte(list(maxJobs+1)), 0o600); err != nil {
		t.Fatal(err)
	}

	const want = "sarifupload: fresh: the job list has more than 10000 jobs: failing closed\n"

	code, stdout, stderr := runMain(t, "fresh", "-jobs", path, "-now", testNow)
	if code != kit.ExitCannotRun || stdout != "" || stderr != want {
		t.Errorf("fresh over the limit = %d, stdout %q, stderr %q; want %d and stderr %q", code, stdout, stderr, kit.ExitCannotRun, want)
	}
}

// Absent or unparsable arguments of the fresh mode fail closed with exit 2.
func TestFreshFailsClosed(t *testing.T) {
	t.Parallel()

	const good = "testdata/fresh-2-days-old.json"

	tests := []struct {
		name string
		args []string
	}{
		{name: "no arguments", args: []string{"fresh"}},
		{name: "no clock", args: []string{"fresh", "-jobs", good}},
		{name: "unparsable clock", args: []string{"fresh", "-jobs", good, "-now", "2026-12-01"}},
		{name: "no job list", args: []string{"fresh", "-now", testNow}},
		{name: "missing job list", args: []string{"fresh", "-jobs", "testdata/absent.json", "-now", testNow}},
		{name: "extra argument", args: []string{"fresh", "-jobs", good, "-now", testNow, "extra"}},
		{name: "unknown flag", args: []string{"fresh", "-jobs", good, "-now", testNow, "-max-age", "720h"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, _ := runMain(t, test.args...)
			if code != kit.ExitCannotRun || strings.Contains(stdout, "succeeded") {
				t.Errorf("%v = %d, stdout %q; want %d and no success line", test.args, code, stdout, kit.ExitCannotRun)
			}
		})
	}
}
