// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changeguard

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// ruleExecutes is printed with every finding of CheckPrivileged.
const ruleExecutes = "W9 privileged workflow executes the change"

var (
	eventRef = regexp.MustCompile(`github\.event\.[A-Za-z0-9_.*]+`)
	// execFetched matches a step that runs what it fetched: eval, source or
	// ".", a pipe into a shell, chmod +x, or a command whose program is a
	// path under $RUNNER_TEMP, where the fork design writes the change.
	execFetched = regexp.MustCompile(`\beval\b|\bsource\s|(^\s*(-\s+)?(run:\s*)?|[;&|]\s*)\.\s+\S|\|\s*(ba|z|da)?sh\b|\bchmod\s+\S*x` +
		`|(^\s*(-\s+)?(run:\s*)?|[;&|(]\s*|\b(then|do|exec|sh|bash|zsh|dash|python3?|node|perl|ruby)\s+|\bgo\s+run\s+|\bmake\s+(-C\s*|-f\s*|--directory=?))["']?\$\{?RUNNER_TEMP\b`)
)

// CheckPrivileged returns the problems of one workflow file that triggers on
// pull_request_target: a step that executes content it fetched, and any
// value of the event other than the pull-request number (sdl.md §2.3, §3.4,
// §3.5; SEC-127). The checkout of the head is rule W4 of the package
// workflows. Other workflows have no problems here.
func CheckPrivileged(file, content string) []string {
	lines := strings.Split(content, "\n")
	privileged := false

	for _, raw := range lines {
		line := stripComment(raw)
		if strings.HasPrefix(line, "jobs:") {
			break
		}

		privileged = privileged || strings.Contains(line, "pull_request_target")
	}

	if !privileged {
		return nil
	}

	var problems []string

	for index, raw := range lines {
		line := stripComment(raw)
		where := fmt.Sprintf("%s:%d: %s", file, index+1, ruleExecutes)

		switch {
		case execFetched.MatchString(line):
			problems = append(problems, where+": a step runs, sources or makes executable content it fetched")
		case hasEventText(line):
			problems = append(problems, where+": the only value a pull_request_target workflow takes from the event is github.event.pull_request.number; read the rest through the API as data")
		}
	}

	return problems
}

func hasEventText(line string) bool {
	for _, ref := range eventRef.FindAllString(line, -1) {
		// head.repo.fork is a boolean the runner switch reads to keep forks off the self-hosted runner.
		if ref != "github.event.pull_request.number" && ref != "github.event.pull_request.head.repo.fork" {
			return true
		}
	}

	return false
}

// stripComment removes a YAML comment: a "#" that starts the line or follows
// white space.
func stripComment(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return ""
	}

	if at := strings.Index(line, " #"); at >= 0 {
		return line[:at]
	}

	return line
}

// WorkflowsMain applies CheckPrivileged to every workflow file and returns
// its exit code. The dispatcher runs it as part of the check "workflows".
// Without guard.yml and names.yml, the two pull_request_target workflows of
// the repository, the check cannot confirm them and fails.
func WorkflowsMain(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("workflows", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	problems, files, err := privilegedProblems(filepath.Join(*root, ".github", "workflows"))
	if err != nil {
		errOut.Printf("workflows: privileged workflows: the check did not run: %v\n", err)

		return kit.ExitCannotRun
	}

	for _, problem := range problems {
		out.Printf("%s\n", problem)
	}

	out.Printf("workflows: %d workflow files checked for execution of the change, %d violations\n", files, len(problems))

	return exitCode(out, errOut, len(problems) == 0)
}

func privilegedProblems(dir string) ([]string, int, error) {
	for _, required := range []string{"guard.yml", "names.yml"} {
		if _, err := os.Stat(filepath.Join(dir, required)); err != nil {
			return nil, 0, err
		}
	}

	yml, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil {
		return nil, 0, err
	}

	yaml, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, 0, err
	}

	names := append(yml, yaml...)
	sort.Strings(names)

	var problems []string

	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			return nil, 0, err
		}

		problems = append(problems, CheckPrivileged(".github/workflows/"+filepath.Base(name), string(content))...)
	}

	return problems, len(names), nil
}
