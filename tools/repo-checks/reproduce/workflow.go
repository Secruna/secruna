// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

// The runners of sdl.md §5.3: the build on ubuntu-24.04, the rebuild on the
// other host architecture.
const (
	buildRunner   = "ubuntu-24.04"
	rebuildRunner = "ubuntu-24.04-arm"
	rebuildJob    = "rebuild"
)

// bindingRule says when a comparison counts: when its failure fails the job
// and its list comes from the other build.
const bindingRule = " (alone on its line, in a step without if:, continue-on-error, shell: or set +e, outside shell blocks," +
	" WANT= a file printed from the release-sums output of the other build)"

var (
	npmCommand     = regexp.MustCompile(`\bnpm\s+publish\b`)
	buildCommand   = regexp.MustCompile(`\bgoreleaser\s+(release|build)\b`)
	signCommand    = regexp.MustCompile(`\bcosign\s+sign`)
	publishCommand = regexp.MustCompile(`\bgh\s+release\s+(create|upload|edit)\b|\bnpm\s+publish\b`)
	sumsCommand    = regexp.MustCompile(`\bmake\s+release-sums\b`)
	statusFunction = regexp.MustCompile(`\b(always|failure|cancelled)\s*\(`)
	// The make command alone on its line, so that no `|| true`, `-i`, `-k`
	// or `&` can absorb its exit code.
	compareCommand = regexp.MustCompile(`^make\s+rebuild-compare\s+WANT=("[^"]*"|[^\s;&|"]+)$`)
	negctlCommand  = regexp.MustCompile(`^make\s+rebuild-negctl\s+WANT=("[^"]*"|[^\s;&|"]+)$`)
	errexitOff     = regexp.MustCompile(`\bset\s+\+[a-zA-Z]*e`)
	// A line after which a command of the step may not run, or may fail
	// unnoticed: a compound command, a function, a here-document, an exit.
	shellBlock = regexp.MustCompile(`^(if|for|while|until|case|exit|exec)\b|^[({]|\(\)\s*\{|<<`)
	// The three links from a list to the build it describes: the file is
	// printed from a variable, the variable is an output of a needed job, the
	// output is one of a step of that job.
	listWrite  = regexp.MustCompile(`^printf '%s\\n' "\$([A-Za-z_][A-Za-z0-9_]*)" > ("[^"]*"|[^\s;&|"]+)$`)
	needOutput = regexp.MustCompile(`^\$\{\{\s*needs\.([\w-]+)\.outputs\.([\w-]+)\s*\}\}$`)
	stepOutput = regexp.MustCompile(`^\$\{\{\s*steps\.([\w-]+)\.outputs\.[\w-]+\s*\}\}$`)
	// The call of the reusable signing workflow at a commit: build, rebuild
	// and the signatures run there, so the calling job stands for rebuild.
	signingCall = regexp.MustCompile(`^Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`)
	// On a channels-only dispatch there is no rebuild to compare with: npm
	// publishes only after the archives pass the signed checksums.txt.
	signedSums = regexp.MustCompile(`^sha256sum\s+--check\s+--strict(\s+--ignore-missing)?\s+checksums\.txt$`)
)

// The events of release.yml, and the step condition that limits a step to one of them.
const (
	eventPush     = "push"
	eventDispatch = "workflow_dispatch"
)

func eventOnly(event string) string { return "github.event_name == '" + event + "'" }

type workflowStep struct {
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Shell           string            `yaml:"shell"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Env             map[string]string `yaml:"env"`
	Run             string            `yaml:"run"`
}

// binding reports whether a failing command of the step fails the job on
// event: no if: other than the one limiting the step to event, no
// continue-on-error other than false, the default shell (bash -e) and no set +e.
func (s workflowStep) binding(event string) bool {
	condition := strings.TrimSpace(s.If)

	return !continues(s.ContinueOnError) && (condition == "" || condition == eventOnly(event)) && s.Shell == "" &&
		!errexitOff.MatchString(s.Run)
}

// skipped reports whether the step is limited to another event than event.
func (s workflowStep) skipped(event string) bool {
	condition := strings.TrimSpace(s.If)

	return condition != eventOnly(event) && (condition == eventOnly(eventPush) || condition == eventOnly(eventDispatch))
}

// jobOutput is one output of a job.
type jobOutput struct{ job, name string }

// printed returns the file that line, a line of the step, prints an output of
// a needed job to. The variable may appear on no other line of the step, which
// could set it.
func (s workflowStep) printed(line string) (string, jobOutput, bool) {
	write := listWrite.FindStringSubmatch(line)
	if write == nil || strings.Count(s.Run, write[1]) != 1 {
		return "", jobOutput{}, false
	}

	source := needOutput.FindStringSubmatch(strings.TrimSpace(s.Env[write[1]]))
	if source == nil {
		return "", jobOutput{}, false
	}

	return strings.Trim(write[2], `"`), jobOutput{job: source[1], name: source[2]}, true
}

type workflowJob struct {
	RunsOn          any               `yaml:"runs-on"`
	Needs           any               `yaml:"needs"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Defaults        any               `yaml:"defaults"`
	Outputs         map[string]string `yaml:"outputs"`
	Steps           []workflowStep    `yaml:"steps"`
}

// lists reports whether the output holds the hashes of the job's own build: it
// comes from a step that runs `make release-sums`, or the job is the call of
// the signing workflow, whose own file is checked.
func (j workflowJob) lists(output string) bool {
	if signingCall.MatchString(j.Uses) {
		return true
	}

	source := stepOutput.FindStringSubmatch(strings.TrimSpace(j.Outputs[output]))

	return source != nil && slices.ContainsFunc(j.Steps, func(step workflowStep) bool {
		return step.ID == source[1] && sumsCommand.MatchString(step.Run)
	})
}

// shellLine is one command line of a run: step; binding is true when its
// failure fails the job. want is the job output that WANT= of a comparison
// holds, zero when the file is not known to hold one.
type shellLine struct {
	text    string
	binding bool
	want    jobOutput
}

// wantFile returns the WANT= file of a comparison or negative control.
func wantFile(line string) (string, bool) {
	for _, command := range []*regexp.Regexp{compareCommand, negctlCommand} {
		if match := command.FindStringSubmatch(line); match != nil {
			return strings.Trim(match[1], `"`), true
		}
	}

	return "", false
}

// lines returns the shell lines of the job's run: steps in order, on a tag push.
func (j workflowJob) lines() []shellLine { return j.linesOn(eventPush) }

// linesOn returns the shell lines that run on event.
func (j workflowJob) linesOn(event string) []shellLine {
	var lines []shellLine

	files := map[string]jobOutput{}

	for _, step := range j.Steps {
		if step.skipped(event) {
			continue
		}

		binding := step.binding(event) && j.Defaults == nil

		for _, text := range commands(step.Run) {
			binding = binding && !shellBlock.MatchString(text)
			line := shellLine{text: text, binding: binding}

			if file, ok := wantFile(text); ok {
				line.want = files[file]
			} else {
				// Any other line that names a list may replace it.
				maps.DeleteFunc(files, func(file string, _ jobOutput) bool { return strings.Contains(text, file) })

				if file, output, ok := step.printed(text); ok && binding {
					files[file] = output
				}
			}

			lines = append(lines, line)
		}
	}

	return lines
}

// commands returns the lines of a run: script without blank and comment
// lines, with backslash continuations joined.
func commands(run string) []string {
	var (
		lines   []string
		pending string
	)

	for _, line := range strings.Split(run, "\n") {
		line = strings.TrimSpace(line)
		if pending == "" && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}

		if cut, ok := strings.CutSuffix(line, `\`); ok {
			pending += cut + " "

			continue
		}

		lines = append(lines, pending+line)
		pending = ""
	}

	if pending != "" {
		lines = append(lines, strings.TrimSpace(pending))
	}

	return lines
}

// stops reports whether some line runs the command of pattern on a list that
// from accepts, so that its failure stops the job.
func stops(lines []shellLine, pattern *regexp.Regexp, from func(jobOutput) bool) bool {
	return slices.ContainsFunc(lines, func(line shellLine) bool {
		return line.binding && pattern.MatchString(line.text) && from(line.want)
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
// rebuild-compare` (after its last build) and `make rebuild-negctl` on the list
// of that job so that a failure stops it;
// every job that signs or publishes has rebuild among its needs (directly or
// through other jobs), does not run on always(), failure() or cancelled() or
// with continue-on-error, and runs `make rebuild-compare` on its own build and
// the list of rebuild before its first signature. A list counts when its file is
// printed from the output of a `make release-sums` step (bindingRule). A
// workflow that does not parse is an error.
//
// In a workflow that calls the reusable signing workflow at a commit, the
// calling job stands for rebuild: the rebuild itself is checked in that
// workflow's own file, and every job that signs or publishes here needs the
// calling job.
func CheckWorkflow(content []byte) ([]string, error) {
	var workflow struct {
		Defaults any                    `yaml:"defaults"`
		Jobs     map[string]workflowJob `yaml:"jobs"`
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

		if job.Defaults == nil {
			job.Defaults = workflow.Defaults
			workflow.Jobs[id] = job
		}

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
		violations = append(violations, checkSigner(id, gate, workflow.Jobs, needs)...)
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

	fromBuild := func(want jobOutput) bool {
		return slices.Contains(needs[rebuildJob], want.job) && builds(want.job) && jobs[want.job].lists(want.name)
	}

	// A build after the comparison replaces the binaries that it compared.
	lines, last := rebuild.lines(), 0
	for i, line := range lines {
		if buildCommand.MatchString(line.text) {
			last = i
		}
	}

	if !stops(lines[last:], compareCommand, fromBuild) {
		violations = append(violations, "job rebuild: runs no make rebuild-compare"+bindingRule)
	}

	if !stops(lines, negctlCommand, fromBuild) {
		violations = append(violations, "job rebuild: runs no make rebuild-negctl (negative control)"+bindingRule)
	}

	return violations
}

func checkSigner(id, gate string, jobs map[string]workflowJob, needs map[string][]string) []string {
	violations := checkSignerOn(id, gate, jobs, needs, eventPush)

	// A channels-only dispatch: every step that runs then, npm only after the signed checksums.
	for _, violation := range checkSignerOn(id, gate, jobs, needs, eventDispatch) {
		if !slices.Contains(violations, violation) {
			violations = append(violations, violation+" (on workflow_dispatch)")
		}
	}

	return violations
}

func checkSignerOn(id, gate string, jobs map[string]workflowJob, needs map[string][]string, event string) []string {
	job := jobs[id]
	signs, publishes, compared, early := false, false, false, false
	npmCompared := false

	for _, line := range job.linesOn(event) {
		binds := line.binding && compareCommand.MatchString(line.text) && line.want.job == gate && jobs[gate].lists(line.want.name)
		if event == eventDispatch {
			binds = binds || line.binding && signedSums.MatchString(line.text)
		}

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

	// The channel guard (workflows.ChannelGuard) keeps the job after skipped needs on a
	// dispatch only; on a tag push it still requires every need to have succeeded.
	if statusFunction.MatchString(job.If) && strings.TrimSpace(job.If) != workflows.ChannelGuard(id, needs[id]) {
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
