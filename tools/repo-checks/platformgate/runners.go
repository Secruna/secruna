// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package platformgate

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// IssueJob is the only job of platforms.yml that may hold issues: write: it
// opens the issue of a failed weekly run.
const IssueJob = "report"

// CheckRunners returns the runner-placement problems of ADR 0026 item 6:
// a macOS or Windows runner in ci.yml, a self-hosted runner in platforms.yml,
// and issues: write in platforms.yml outside the job IssueJob. Every runs-on of
// platforms.yml must be one GitHub-hosted image label (an allow-list): a
// runner is chosen by any of its labels or by its group, so looking for the
// word self-hosted alone would let the labels of ADR 0026 item 1 through.
//
// Two readings complement each other. The line rules look in ci.yml for a macOS
// or Windows image label anywhere, and for the word macOS or Windows in the
// value of a runs-on, runner or os key, on its line or on the lines that
// continue it. checkResolved reads both files as YAML and resolves the runner
// of every job through aliases and the matrix; what it cannot resolve is a
// problem.
func CheckRunners(ci, platforms string) []string {
	problems := slices.Concat(checkCI(ci), checkResolved("ci.yml", ci, linuxOnly), checkResolved("platforms.yml", platforms, hostedOnly))
	job := ""
	gate := []string{}

	for index, raw := range strings.Split(platforms, "\n") {
		line := stripComment(raw)

		switch {
		case jobKey.MatchString(line):
			job = jobKey.FindStringSubmatch(line)[1]
		case jobIndent.MatchString(line):
			job = "" // a key the rule cannot name is not the job before it
		}

		if selfHosted.MatchString(line) {
			problems = append(problems, fmt.Sprintf(".github/workflows/platforms.yml:%d: a self-hosted runner; platforms.yml runs on GitHub-hosted runners only (ADR 0026 item 6)", index+1))
		}

		if match := runsOn.FindStringSubmatch(line); match != nil && !hostedImage.MatchString(strings.Trim(match[1], `"'`)) {
			problems = append(problems, fmt.Sprintf(".github/workflows/platforms.yml:%d: runs-on is not a GitHub-hosted image label; a label list, a runner group or an expression can reach a self-hosted runner (ADR 0026 item 6)", index+1))
		}

		if issuesWrite.MatchString(line) && job != IssueJob {
			problems = append(problems, fmt.Sprintf(".github/workflows/platforms.yml:%d: issues: write outside the job %q", index+1, IssueJob))
		}

		if writeAll.MatchString(line) {
			problems = append(problems, fmt.Sprintf(".github/workflows/platforms.yml:%d: permissions write-all; grant each permission by name", index+1))
		}

		if permsAlias.MatchString(line) {
			problems = append(problems, fmt.Sprintf(".github/workflows/platforms.yml:%d: permissions through a YAML alias; write them out", index+1))
		}

		if job == gateJob {
			gate = append(gate, line)
		}
	}

	return append(problems, checkGateWiring(gate)...)
}

func checkCI(ci string) []string {
	var problems []string

	blockIndent := -1 // the column of the runner key whose value may continue

	for index, raw := range strings.Split(ci, "\n") {
		line := stripComment(raw)
		indent := len(line) - len(strings.TrimLeft(line, " "))

		// A block list may stand at the column of its key.
		inList := indent == blockIndent && strings.HasPrefix(line[indent:], "- ")
		if line != "" && indent <= blockIndent && !inList {
			blockIndent = -1
		}

		inBlock := blockIndent >= 0 && platformWord.MatchString(line)
		if inBlock || runnerImage.MatchString(line) || runsOnPlatform.MatchString(line) {
			problems = append(problems, fmt.Sprintf(".github/workflows/ci.yml:%d: a macOS or Windows runner; those jobs belong in platforms.yml (ADR 0026 item 6)", index+1))
		}

		if match := runnerBlock.FindStringSubmatch(line); match != nil {
			blockIndent = len(match[1])
		}
	}

	return problems
}

// gateJob is the job of platforms.yml that runs the gate G28.
const gateJob = "gate"

// The gate is fail-closed only while its job runs after the macOS and Windows
// jobs whatever they did, and hands their real results to the tool: without
// if: always() the job is skipped with them, and a skipped required check
// counts as passed. The job-level needs must list at least these jobs.
func gateNeeds() []string {
	return []string{"plan", "macos", "windows"}
}

// gateAlways is the job-level condition of the gate, compared with its
// indentation.
const gateAlways = "    if: always()"

// gateStepLines are the lines of the gate step that pass the needs results to
// the tool, compared without indentation.
func gateStepLines() []string {
	return []string{"MACOS: ${{ needs.macos.result }}", "WINDOWS: ${{ needs.windows.result }}", `-macos "$MACOS" -windows "$WINDOWS"`}
}

func checkGateWiring(gate []string) []string {
	const prefix = ".github/workflows/platforms.yml: job gate: "

	var problems []string

	stepLines := gateStepLines()

	if !slices.Contains(gate, gateAlways) {
		problems = append(problems, fmt.Sprintf("%smissing the line %q", prefix, strings.TrimSpace(gateAlways)))
	}

	var needs []string

	trimmed := make([]string, 0, len(gate))
	for _, line := range gate {
		trimmed = append(trimmed, strings.TrimSpace(line))

		if match := jobNeeds.FindStringSubmatch(line); match != nil {
			for _, item := range strings.Split(match[1], ",") {
				needs = append(needs, strings.TrimSpace(item))
			}
		}
	}

	for _, want := range gateNeeds() {
		if !slices.Contains(needs, want) {
			problems = append(problems, fmt.Sprintf("%sthe job-level needs: [...] does not list %q", prefix, want))
		}
	}

	for _, want := range stepLines {
		if !slices.Contains(trimmed, want) {
			problems = append(problems, fmt.Sprintf("%smissing the line %q", prefix, want))
		}
	}

	for index, line := range gate {
		switch {
		case strings.Contains(line, "continue-on-error"):
			problems = append(problems, prefix+"continue-on-error turns a failed gate into a pass")
		case (resultFlag.MatchString(line) || resultEnv.MatchString(line)) && !slices.Contains(stepLines, trimmed[index]):
			problems = append(problems, fmt.Sprintf("%sthe macOS or Windows result is set other than from needs: %q", prefix, trimmed[index]))
		}
	}

	for _, line := range gateStep(gate) {
		if stepCondition.MatchString(line) || strings.Contains(line, "||") {
			problems = append(problems, fmt.Sprintf("%sthe step that runs the gate must run always and keep its exit code: %q", prefix, line))
		}
	}

	return problems
}

// gateStep returns the lines, without indentation, of the step that hands the
// results to the tool; none when no step does, which is reported as a missing
// line.
func gateStep(gate []string) []string {
	const item = "      - "

	var step []string

	found := false

	for _, line := range gate {
		if strings.HasPrefix(line, item) {
			if found {
				break
			}

			step = nil
		}

		trimmed := strings.TrimSpace(line)
		step = append(step, trimmed)
		found = found || resultFlag.MatchString(trimmed)
	}

	if !found {
		return nil
	}

	return step
}

// stripComment removes a trailing YAML comment: a "#" that starts the line or
// follows white space begins a comment.
func stripComment(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return ""
	}

	if at := strings.Index(line, " #"); at >= 0 {
		return strings.TrimRight(line[:at], " ")
	}

	return strings.TrimRight(line, " \r")
}

// RunnersMain runs the runner-placement rule on the repository and returns its
// exit code. The dispatcher runs it as part of the check "workflows".
func RunnersMain(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("workflows", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	var contents [2]string

	for index, name := range []string{"ci.yml", "platforms.yml"} {
		content, err := os.ReadFile(filepath.Join(*root, ".github", "workflows", name))
		if err != nil {
			errOut.Printf("workflows: runner placement: the check did not run: %v\n", err)

			return kit.ExitCannotRun
		}

		contents[index] = string(content)
	}

	problems := CheckRunners(contents[0], contents[1])
	for _, problem := range problems {
		out.Printf("%s: W8 runner placement\n", problem)
	}

	out.Printf("workflows: runner placement of ci.yml and platforms.yml, %d violations\n", len(problems))

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(problems) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}
