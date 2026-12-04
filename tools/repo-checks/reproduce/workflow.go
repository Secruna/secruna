// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The runners of sdl.md §5.3: the build on ubuntu-24.04, the rebuild on the
// other host architecture.
const (
	buildRunner   = "ubuntu-24.04"
	rebuildRunner = "ubuntu-24.04-arm"
	rebuildJob    = "rebuild"
)

var (
	npmCommand     = regexp.MustCompile(`\bnpm\s+publish\b`)
	buildCommand   = regexp.MustCompile(`\bgoreleaser\s+(release|build)\b`)
	signCommand    = regexp.MustCompile(`\bcosign\s+sign`)
	publishCommand = regexp.MustCompile(`\bgh\s+release\s+(create|upload|edit)\b|\bnpm\s+publish\b`)
	sumsCommand    = regexp.MustCompile(`\bmake\s+release-sums\b`)
	compareCommand = regexp.MustCompile(`\bmake\s+rebuild-compare\b`)
	negctlCommand  = regexp.MustCompile(`\bmake\s+rebuild-negctl\b`)
	statusFunction = regexp.MustCompile(`\b(always|failure|cancelled)\s*\(`)
)

type workflowJob struct {
	RunsOn any    `yaml:"runs-on"`
	Needs  any    `yaml:"needs"`
	If     string `yaml:"if"`
	Steps  []struct {
		Run string `yaml:"run"`
	} `yaml:"steps"`
}

// lines returns the shell lines of the job's run: steps in order, without
// comment lines.
func (j workflowJob) lines() []string {
	var lines []string

	for _, step := range j.Steps {
		for _, line := range strings.Split(step.Run, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				lines = append(lines, line)
			}
		}
	}

	return lines
}

func (j workflowJob) runsOn(label string) bool {
	value, ok := j.RunsOn.(string)

	return ok && value == label
}

// CheckWorkflow returns the violations of the rebuild gate in release.yml
// (sdl.md §5.3): the job rebuild runs on
// ubuntu-24.04-arm, needs a job that runs `make release-sums` on
// ubuntu-24.04 and runs `make
// rebuild-compare` and `make rebuild-negctl`; every job that signs or
// publishes has rebuild among its needs (directly or through other jobs),
// does not run on always(), failure() or cancelled(), and runs `make
// rebuild-compare` on its own build before its first signature. A workflow
// that does not parse is an error.
func CheckWorkflow(content []byte) ([]string, error) {
	var workflow struct {
		Jobs map[string]workflowJob `yaml:"jobs"`
	}

	if err := yaml.Unmarshal(content, &workflow); err != nil {
		return nil, fmt.Errorf("parse the workflow: %w", err)
	}

	if len(workflow.Jobs) == 0 {
		return []string{"the workflow has no jobs"}, nil
	}

	var violations []string

	needs := map[string][]string{}
	ids := make([]string, 0, len(workflow.Jobs))

	for id, job := range workflow.Jobs {
		ids = append(ids, id)

		list, ok := needsOf(job.Needs)
		if !ok {
			violations = append(violations, fmt.Sprintf("job %s: needs must be a job id or a list of job ids", id))
		}

		needs[id] = list
	}

	slices.Sort(ids)

	violations = append(violations, checkRebuild(workflow.Jobs, needs)...)

	for _, id := range ids {
		violations = append(violations, checkSigner(id, workflow.Jobs[id], needs)...)
	}

	return violations, nil
}

func checkRebuild(jobs map[string]workflowJob, needs map[string][]string) []string {
	rebuild, ok := jobs[rebuildJob]
	if !ok {
		return []string{"release.yml has no job rebuild (sdl.md §5.3)"}
	}

	var violations []string

	if !rebuild.runsOn(rebuildRunner) {
		violations = append(violations, "job rebuild: runs-on must be "+rebuildRunner+", the other host architecture")
	}

	builds := func(id string) bool {
		return jobs[id].runsOn(buildRunner) && slices.ContainsFunc(jobs[id].lines(), sumsCommand.MatchString)
	}

	if !slices.ContainsFunc(needs[rebuildJob], builds) {
		violations = append(violations, "job rebuild: needs no job that runs make release-sums on "+buildRunner+" to compare with")
	}

	lines := rebuild.lines()
	if !slices.ContainsFunc(lines, compareCommand.MatchString) {
		violations = append(violations, "job rebuild: runs no make rebuild-compare")
	}

	if !slices.ContainsFunc(lines, negctlCommand.MatchString) {
		violations = append(violations, "job rebuild: runs no make rebuild-negctl (negative control)")
	}

	return violations
}

func checkSigner(id string, job workflowJob, needs map[string][]string) []string {
	signs, publishes, compared, early := false, false, false, false
	npmCompared := false

	for _, line := range job.lines() {
		// npm ships the unsigned build; a later build invalidates its comparison.
		// The macOS signing run has a separate signed-archive check in release.yml.
		if buildCommand.MatchString(line) {
			npmCompared = false
		}

		if npmCommand.MatchString(line) {
			early = early || !npmCompared
		}

		if signCommand.MatchString(line) {
			early = early || !compared
			signs = true
		}

		publishes = publishes || publishCommand.MatchString(line)
		compared = compared || compareCommand.MatchString(line)
		npmCompared = npmCompared || compareCommand.MatchString(line)
	}

	if !signs && !publishes {
		return nil
	}

	var violations []string

	if !reaches(id, rebuildJob, needs, map[string]bool{}) {
		violations = append(violations, "job "+id+": signs or publishes without needing the job rebuild")
	}

	if statusFunction.MatchString(job.If) {
		violations = append(violations, "job "+id+": signs or publishes and runs on always(), failure() or cancelled()")
	}

	if early {
		violations = append(violations, "job "+id+": signs or publishes npm packages before make rebuild-compare has compared its own binaries")
	}

	return violations
}

// reaches reports whether job from needs job to, directly or through other
// jobs.
func reaches(from, to string, needs map[string][]string, seen map[string]bool) bool {
	if seen[from] {
		return false
	}

	seen[from] = true

	for _, need := range needs[from] {
		if need == to || reaches(need, to, needs, seen) {
			return true
		}
	}

	return false
}

// needsOf reads needs: as one job id or a list of job ids.
func needsOf(value any) ([]string, bool) {
	switch value := value.(type) {
	case nil:
		return nil, true
	case string:
		return []string{value}, true
	case []any:
		list := make([]string, 0, len(value))

		for _, item := range value {
			id, ok := item.(string)
			if !ok {
				return nil, false
			}

			list = append(list, id)
		}

		return list, true
	default:
		return nil, false
	}
}
