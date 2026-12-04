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
func CheckRunners(ci, platforms string) []string {
	var problems []string

	for index, raw := range strings.Split(ci, "\n") {
		line := stripComment(raw)
		if runnerImage.MatchString(line) || runsOnPlatform.MatchString(line) {
			problems = append(problems, fmt.Sprintf(".github/workflows/ci.yml:%d: a macOS or Windows runner; those jobs belong in platforms.yml (ADR 0026 item 6)", index+1))
		}
	}

	job := ""

	for index, raw := range strings.Split(platforms, "\n") {
		line := stripComment(raw)

		switch {
		case jobKey.MatchString(line):
			job = jobKey.FindStringSubmatch(line)[1]
		case line != "" && !strings.HasPrefix(line, " "):
			job = ""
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
	}

	return problems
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
