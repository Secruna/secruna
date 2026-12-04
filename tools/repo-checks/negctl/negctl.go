// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package negctl

import (
	"bufio"
	"bytes"
	"context"
	_ "embed" // The control table is data.
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

//go:embed controls.txt
var controls string

// Control is one row of the table: a sabotage build tag, the directory of the
// module to run in, the package, and the tests that must fail.
type Control struct {
	Tag     string
	Dir     string
	Package string
	Tests   []string
}

var errBadRow = errors.New("malformed row in controls.txt")

// Parse reads the control table: "<tag> <module dir> <package> <Test>[,<Test>…]"
// per line; "#" starts a comment line.
func Parse(table string) ([]Control, error) {
	var parsed []Control

	for number, line := range strings.Split(table, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}

		fields := strings.Fields(entry)
		if len(fields) != 4 || !strings.HasPrefix(fields[0], "sabotage_") {
			return nil, fmt.Errorf("%w: line %d", errBadRow, number+1)
		}

		parsed = append(parsed, Control{Tag: fields[0], Dir: fields[1], Package: fields[2], Tests: strings.Split(fields[3], ",")})
	}

	return parsed, nil
}

// Outcomes reads "go test -json" output and returns the final action
// ("pass", "fail", "skip") of every top-level test.
func Outcomes(r io.Reader) (map[string]string, error) {
	outcomes := make(map[string]string)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		var event struct {
			Action string `json:"Action"`
			Test   string `json:"Test"`
		}

		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			// Build errors and other plain lines are not test events.
			continue
		}

		if event.Test == "" || strings.Contains(event.Test, "/") {
			continue
		}

		switch event.Action {
		case "pass", "fail", "skip":
			outcomes[event.Test] = event.Action
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the test output: %w", err)
	}

	return outcomes, nil
}

// Undetected returns the tests of the control that did not fail, with what
// happened to each instead.
func Undetected(control Control, outcomes map[string]string) []string {
	var undetected []string

	for _, test := range control.Tests {
		switch outcome := outcomes[test]; outcome {
		case "fail":
		case "":
			undetected = append(undetected, test+" did not run")
		default:
			undetected = append(undetected, test+" ended with "+outcome)
		}
	}

	sort.Strings(undetected)

	return undetected
}

// Main runs every control and returns the exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("negative-controls", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	table, err := Parse(controls)
	if err != nil || len(table) == 0 {
		errOut.Printf("negative-controls: no usable control table (%v): the check did not run\n", err)

		return kit.ExitCannotRun
	}

	failures := 0

	for _, control := range table {
		outcomes, err := runTests(ctx, *root, control)
		if err != nil {
			errOut.Printf("negative-controls: %s: %v\n", control.Tag, err)

			return kit.ExitCannotRun
		}

		undetected := Undetected(control, outcomes)
		if len(undetected) == 0 {
			out.Printf("%s: detected: %s failed in the sabotaged build\n", control.Tag, strings.Join(control.Tests, ", "))

			continue
		}

		failures++

		out.Printf("%s: test does not detect removal of the control: %s\n", control.Tag, strings.Join(undetected, "; "))
	}

	out.Printf("negative-controls: %d controls, %d not detected\n", len(table), failures)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case failures > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func runTests(ctx context.Context, root string, control Control) (map[string]string, error) {
	pattern := "^(" + strings.Join(control.Tests, "|") + ")$"

	cmd := exec.CommandContext(ctx, "go", "test", "-C", control.Dir, "-count=1", "-json", "-tags", control.Tag, "-run", pattern, control.Package)
	cmd.Dir = root

	var stdout bytes.Buffer

	cmd.Stdout = &stdout

	// A non-zero exit is the expected result; only a failure to start is an error.
	var exitErr *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
		return nil, fmt.Errorf("go test: %w", err)
	}

	return Outcomes(&stdout)
}
