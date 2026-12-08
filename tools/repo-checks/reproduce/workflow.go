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

// bindingRule says when a comparison counts: when its failure fails the job.
const bindingRule = " (alone on its line, in a step without if:, continue-on-error, shell: or set +e)"

var (
	npmCommand     = regexp.MustCompile(`\bnpm\s+publish\b`)
	buildCommand   = regexp.MustCompile(`\bgoreleaser\s+(release|build)\b`)
	signCommand    = regexp.MustCompile(`\bcosign\s+sign`)
	publishCommand = regexp.MustCompile(`\bgh\s+release\s+(create|upload|edit)\b|\bnpm\s+publish\b`)
	sumsCommand    = regexp.MustCompile(`\bmake\s+release-sums\b`)
	statusFunction = regexp.MustCompile(`\b(always|failure|cancelled)\s*\(`)
	// The make command alone on its line, so that no `|| true`, `-i`, `-k`
	// or `&` can absorb its exit code.
	compareCommand = regexp.MustCompile(`^make\s+rebuild-compare(\s+WANT=("[^"]*"|[^\s;&|]+))?$`)
	negctlCommand  = regexp.MustCompile(`^make\s+rebuild-negctl(\s+WANT=("[^"]*"|[^\s;&|]+))?$`)
	errexitOff     = regexp.MustCompile(`\bset\s+\+[a-zA-Z]*e`)
	// The call of the reusable signing workflow at a commit: build, rebuild
	// and the signatures run there, so the calling job stands for rebuild.
	signingCall = regexp.MustCompile(`^Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`)
)

type workflowStep struct {
	If              string `yaml:"if"`
	Shell           string `yaml:"shell"`
	ContinueOnError any    `yaml:"continue-on-error"`
	Run             string `yaml:"run"`
}

// binding reports whether a failing command of the step fails the job: no
// if:, no continue-on-error other than false, the default shell (bash -e)
// and no set +e.
func (s workflowStep) binding() bool {
	return !continues(s.ContinueOnError) && strings.TrimSpace(s.If) == "" && s.Shell == "" &&
		!errexitOff.MatchString(s.Run)
}

type workflowJob struct {
	RunsOn          any            `yaml:"runs-on"`
	Needs           any            `yaml:"needs"`
	If              string         `yaml:"if"`
	Uses            string         `yaml:"uses"`
	ContinueOnError any            `yaml:"continue-on-error"`
	Steps           []workflowStep `yaml:"steps"`
}

// shellLine is one command line of a run: step; binding is true when the
// step's failure fails the job.
type shellLine struct {
	text    string
	binding bool
}

// lines returns the shell lines of the job's run: steps in order, without
// comment lines, with backslash continuations joined.
func (j workflowJob) lines() []shellLine {
	var lines []shellLine

	for _, step := range j.Steps {
		binding, pending := step.binding(), ""

		for _, line := range strings.Split(step.Run, "\n") {
			line = strings.TrimSpace(line)
			if pending == "" && (line == "" || strings.HasPrefix(line, "#")) {
				continue
			}

			if cut, ok := strings.CutSuffix(line, `\`); ok {
				pending += cut + " "

				continue
			}

			lines = append(lines, shellLine{text: pending + line, binding: binding})
			pending = ""
		}

		if pending != "" {
			lines = append(lines, shellLine{text: strings.TrimSpace(pending), binding: binding})
		}
	}

	return lines
}

// stops reports whether some line runs the command of pattern so that its
// failure stops the job.
func stops(lines []shellLine, pattern *regexp.Regexp) bool {
	return slices.ContainsFunc(lines, func(line shellLine) bool {
		return line.binding && pattern.MatchString(line.text)
	})
}

func (j workflowJob) runsOn(label string) bool {
	value, ok := j.RunsOn.(string)

	return ok && value == label
}

// continues reports whether a continue-on-error value lets the run go on
// after a failure: anything but absent or false (an expression included).
func continues(value any) bool {
	set, ok := value.(bool)

	return value != nil && (!ok || set)
}

// CheckWorkflow returns the violations of the rebuild gate in release.yml
// (sdl.md §5.3): the job rebuild runs on
// ubuntu-24.04-arm, needs a job that runs `make release-sums` on
// ubuntu-24.04 and runs `make
// rebuild-compare` and `make rebuild-negctl` so that a failure stops it;
// every job that signs or publishes has rebuild among its needs (directly or
// through other jobs), does not run on always(), failure() or cancelled() or
// with continue-on-error, and runs `make rebuild-compare` on its own build
// before its first signature. A workflow that does not parse is an error.
//
// In a workflow that calls the reusable signing workflow at a commit, the
// calling job stands for rebuild: the rebuild itself is checked in that
// workflow's own file, and every job that signs or publishes here needs the
// calling job.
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
	slices.Sort(violations)

	gate := rebuildJob
	if index := slices.IndexFunc(ids, func(id string) bool { return signingCall.MatchString(workflow.Jobs[id].Uses) }); index >= 0 {
		gate = ids[index]
	} else {
		violations = append(violations, checkRebuild(workflow.Jobs, needs)...)
	}

	for _, id := range ids {
		violations = append(violations, checkSigner(id, gate, workflow.Jobs[id], needs)...)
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
		return jobs[id].runsOn(buildRunner) && slices.ContainsFunc(jobs[id].lines(), func(line shellLine) bool {
			return sumsCommand.MatchString(line.text)
		})
	}

	if !slices.ContainsFunc(needs[rebuildJob], builds) {
		violations = append(violations, "job rebuild: needs no job that runs make release-sums on "+buildRunner+" to compare with")
	}

	if continues(rebuild.ContinueOnError) {
		violations = append(violations, "job rebuild: continue-on-error lets the release go on after a difference")
	}

	lines := rebuild.lines()
	if !stops(lines, compareCommand) {
		violations = append(violations, "job rebuild: runs no make rebuild-compare"+bindingRule)
	}

	if !stops(lines, negctlCommand) {
		violations = append(violations, "job rebuild: runs no make rebuild-negctl (negative control)"+bindingRule)
	}

	return violations
}

func checkSigner(id, gate string, job workflowJob, needs map[string][]string) []string {
	signs, publishes, compared, early := false, false, false, false
	npmCompared := false

	for _, line := range job.lines() {
		binds := line.binding && compareCommand.MatchString(line.text)

		// npm ships the unsigned build; a later build invalidates its comparison.
		// The macOS signing run has a separate signed-archive check in release.yml.
		if buildCommand.MatchString(line.text) {
			npmCompared = false
		}

		if npmCommand.MatchString(line.text) {
			early = early || !npmCompared
		}

		if signCommand.MatchString(line.text) {
			early = early || !compared
			signs = true
		}

		publishes = publishes || publishCommand.MatchString(line.text)
		compared = compared || binds
		npmCompared = npmCompared || binds
	}

	if !signs && !publishes {
		return nil
	}

	var violations []string

	if !reaches(id, gate, needs, map[string]bool{}) {
		violations = append(violations, "job "+id+": signs or publishes without needing the job "+gate)
	}

	if statusFunction.MatchString(job.If) {
		violations = append(violations, "job "+id+": signs or publishes and runs on always(), failure() or cancelled()")
	}

	if continues(job.ContinueOnError) {
		violations = append(violations, "job "+id+": signs or publishes with continue-on-error")
	}

	if early {
		violations = append(violations, "job "+id+": signs or publishes npm packages before make rebuild-compare has compared its own binaries"+bindingRule)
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
