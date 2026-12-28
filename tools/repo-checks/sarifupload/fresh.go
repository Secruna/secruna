// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Release checklist item 27 (sdl.md §6): the job upload of sarif-upload.yml
// succeeded on main within freshFor. The values are fixed here, not flags, so
// that the release workflow cannot loosen them.
const (
	freshFor      = 7 * 24 * time.Hour
	freshWorkflow = "sarif-upload"
	freshJob      = "upload"
	freshBranch   = "main"
	freshPath     = ".github/workflows/sarif-upload.yml"

	// maxJobs limits the job list and the run list. A run has four jobs, so 8 days of runs stay
	// far below it; a longer list is refused, not cut.
	maxJobs = 10000
)

var (
	errNoJobs      = errors.New("the job list has no jobs array")
	errNoRuns      = errors.New("the job list has no runs array")
	errTooManyRuns = fmt.Errorf("the job list has more than %d runs", maxJobs)
	errTooManyJobs = fmt.Errorf("the job list has more than %d jobs", maxJobs)
)

// Job is one entry of GET /repos/{owner}/{repo}/actions/runs/{id}/jobs, the
// fields used. A skipped job has conclusion "skipped" and does not count.
type Job struct {
	RunID        int64  `json:"run_id"`
	WorkflowName string `json:"workflow_name"`
	HeadBranch   string `json:"head_branch"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	Conclusion   string `json:"conclusion"`
	CompletedAt  string `json:"completed_at"`
}

// Run is one entry of GET /repos/{owner}/{repo}/actions/workflows/{file}/runs,
// the fields used.
type Run struct {
	ID         int64  `json:"id"`
	Path       string `json:"path"`
	Event      string `json:"event"`
	HeadBranch string `json:"head_branch"`
}

// counts reports whether the run can prove item 27: a scheduled or manual run
// of the workflow file on main. The name of a workflow is free text that
// another file can carry; the path is not. GitHub may append "@ref" to it.
func (r Run) counts() bool {
	path, _, _ := strings.Cut(r.Path, "@")

	return r.ID > 0 && path == freshPath && r.HeadBranch == freshBranch &&
		(r.Event == "schedule" || r.Event == "workflow_dispatch")
}

// JobList is the input of the fresh mode: the runs, and the jobs of every run
// joined into one list.
type JobList struct {
	Runs []Run `json:"runs"`
	Jobs []Job `json:"jobs"`
}

// ParseJobs decodes {"runs": [...], "jobs": [...]}. A missing or null list is
// an error; an empty list is a valid answer.
func ParseJobs(content []byte) (JobList, error) {
	var list JobList

	if err := json.Unmarshal(content, &list); err != nil {
		return JobList{}, fmt.Errorf("the job list is not JSON: %w", err)
	}

	switch {
	case list.Runs == nil:
		return JobList{}, errNoRuns
	case list.Jobs == nil:
		return JobList{}, errNoJobs
	case len(list.Runs) > maxJobs:
		return JobList{}, errTooManyRuns
	case len(list.Jobs) > maxJobs:
		return JobList{}, errTooManyJobs
	}

	return list, nil
}

// LatestFresh returns the latest job that proves item 27 at now, and whether
// there is one. A job counts only when it is the job upload of sarif-upload
// on main in a run that counts, completed with conclusion success, with a completion time that
// parses and lies within freshFor before now (a time after now does not count).
func LatestFresh(list JobList, now time.Time) (Job, time.Time, bool) {
	var (
		best     Job
		bestTime time.Time
		found    bool
	)

	runs := make(map[int64]bool, len(list.Runs))

	for _, run := range list.Runs {
		if run.counts() {
			runs[run.ID] = true
		}
	}

	for _, job := range list.Jobs {
		if !runs[job.RunID] || job.WorkflowName != freshWorkflow || job.Name != freshJob || job.HeadBranch != freshBranch ||
			job.Status != "completed" || job.Conclusion != "success" {
			continue
		}

		completed, err := time.Parse(time.RFC3339, job.CompletedAt)
		if err != nil || completed.After(now) || now.Sub(completed) > freshFor {
			continue
		}

		if !found || completed.After(bestTime) {
			best, bestTime, found = job, completed, true
		}
	}

	return best, bestTime, found
}

// runFresh is the mode "fresh": sarifupload fresh -jobs FILE -now RFC3339.
// Exit 0 when item 27 holds, 1 when it does not, 2 when the input is absent
// or unparsable. The clock is an argument: the caller passes the current time.
func runFresh(args []string, out, errs *kit.Printer) int {
	flags := flag.NewFlagSet("sarifupload fresh", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	jobsFile := flags.String("jobs", "", `sarif-upload.yml runs on main and their jobs, joined as {"runs": [...], "jobs": [...]}`)
	nowText := flags.String("now", "", "the current time, RFC 3339")

	if err := flags.Parse(args); err != nil || *jobsFile == "" || *nowText == "" || flags.NArg() != 0 {
		errs.Printf("sarifupload: usage: sarifupload fresh -jobs FILE -now RFC3339\n")

		return kit.ExitCannotRun
	}

	now, err := time.Parse(time.RFC3339, *nowText)
	if err != nil {
		errs.Printf("sarifupload: fresh: -now is not an RFC 3339 time: failing closed\n")

		return kit.ExitCannotRun
	}

	content, err := readLimited(*jobsFile)
	if err != nil {
		errs.Printf("sarifupload: fresh: cannot read the job list: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	list, err := ParseJobs(content)
	if err != nil {
		errs.Printf("sarifupload: fresh: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	now = now.UTC()

	job, completed, ok := LatestFresh(list, now)
	if !ok {
		out.Printf("sarifupload: fresh: no successful job %s of %s on %s within 7 days of %s (%d jobs read): release checklist item 27 is not met\n",
			freshJob, freshWorkflow, freshBranch, now.Format(time.RFC3339), len(list.Jobs))

		return kit.ExitViolation
	}

	out.Printf("sarifupload: fresh: job %s of %s succeeded on %s at %s (run %d), within 7 days of %s\n",
		freshJob, freshWorkflow, freshBranch, completed.UTC().Format(time.RFC3339), job.RunID, now.Format(time.RFC3339))

	return kit.ExitClean
}
