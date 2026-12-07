// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package requiredtests

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// DefaultManifest is the manifest path, relative to the repository root.
const DefaultManifest = "testdata/required-tests.yaml"

// Entry is one required test of the manifest.
type Entry struct {
	Package      string
	Test         string
	Requirements []string
	Line         int
}

// Finding is a required test that did not pass.
type Finding struct {
	Entry   Entry
	Problem string
	// Output is the tail of the "go test -json" output of the failing test and of its failing subtests, so that a
	// CI log names the cause without the report file (owner 2026-12-07: the release log said only "failed").
	Output []string
}

// outputLines is the most output lines a finding prints per failing test or subtest.
const outputLines = 40

// Problems a finding can carry.
const (
	ProblemAbsent  = "absent (deleted, renamed or not run)"
	ProblemSkipped = "skipped"
	ProblemFailed  = "failed"
)

var (
	errManifest = errors.New("manifest not usable")
	entryStart  = regexp.MustCompile(`^  - package: ([A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*)$`)
	testLine    = regexp.MustCompile(`^    test: (Test[A-Za-z0-9_]*(/[A-Za-z0-9_.=-]+)*)$`)
	reqLine     = regexp.MustCompile(`^    requirements: \[(.*)\]$`)
	reqID       = regexp.MustCompile(`^(FR|NFR|SEC)-[0-9]+(\.[0-9]+)?$`)
)

// ParseManifest reads the manifest. It accepts exactly the form documented in
// the manifest's header and refuses everything else, an empty list included.
func ParseManifest(content string) ([]Entry, error) {
	var (
		entries []Entry
		current *Entry
		started bool
	)

	seen := make(map[string]bool)

	finish := func() error {
		if current == nil {
			return nil
		}

		if current.Test == "" || len(current.Requirements) == 0 {
			return fmt.Errorf("%w: line %d: an entry needs test and requirements", errManifest, current.Line)
		}

		key := current.Package + " " + current.Test
		if seen[key] {
			return fmt.Errorf("%w: line %d: duplicate entry", errManifest, current.Line)
		}

		seen[key] = true

		entries = append(entries, *current)
		current = nil

		return nil
	}

	for index, raw := range strings.Split(content, "\n") {
		number := index + 1
		line := strings.TrimRight(raw, " \r")

		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}

		switch match := entryStart.FindStringSubmatch(line); {
		case line == "tests:" && !started:
			started = true
		case !started:
			return nil, fmt.Errorf("%w: line %d: expected the key tests", errManifest, number)
		case match != nil:
			if err := finish(); err != nil {
				return nil, err
			}

			current = &Entry{Package: match[1], Line: number}
		case current != nil && current.Test == "" && testLine.MatchString(line):
			current.Test = testLine.FindStringSubmatch(line)[1]
		case current != nil && current.Requirements == nil && reqLine.MatchString(line):
			for _, id := range strings.Split(reqLine.FindStringSubmatch(line)[1], ",") {
				id = strings.TrimSpace(id)
				if !reqID.MatchString(id) {
					return nil, fmt.Errorf("%w: line %d: not an FR, NFR or SEC identifier", errManifest, number)
				}

				current.Requirements = append(current.Requirements, id)
			}
		default:
			return nil, fmt.Errorf("%w: line %d: not understood", errManifest, number)
		}
	}

	if err := finish(); err != nil {
		return nil, err
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no required test is listed", errManifest)
	}

	return entries, nil
}

// rank orders outcomes: a failure outweighs a skip, a skip outweighs a pass,
// so a test that passed once and was skipped once counts as skipped.
func rank(action string) int {
	switch action {
	case "pass":
		return 1
	case "skip":
		return 2
	case "fail":
		return 3
	default:
		return 0
	}
}

// Outcomes reads "go test -json" output and returns the worst outcome per
// "package test" key. Lines that are not test events are ignored.
func Outcomes(r io.Reader) (map[string]string, error) {
	outcomes := make(map[string]string)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for scanner.Scan() {
		var event struct {
			Action  string `json:"Action"`
			Package string `json:"Package"`
			Test    string `json:"Test"`
		}

		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil || event.Test == "" || rank(event.Action) == 0 {
			continue
		}

		key := event.Package + " " + event.Test
		if rank(event.Action) > rank(outcomes[key]) {
			outcomes[key] = event.Action
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the test output: %w", err)
	}

	return outcomes, nil
}

// worst returns the outcome of a listed test, lowered by the worst outcome of
// any of its subtests: Go reports a parent as passed when every subtest
// skipped. A listed test that did not run at all stays absent.
func worst(outcomes map[string]string, key string) string {
	result := outcomes[key]
	if result == "" {
		return ""
	}

	for other, outcome := range outcomes {
		if strings.HasPrefix(other, key+"/") && rank(outcome) > rank(result) {
			result = outcome
		}
	}

	return result
}

// Check returns a finding for every listed test that did not pass, itself or
// in one of its subtests.
func Check(entries []Entry, outcomes map[string]string) []Finding {
	var findings []Finding

	for _, entry := range entries {
		switch worst(outcomes, entry.Package+" "+entry.Test) {
		case "pass":
		case "skip":
			findings = append(findings, Finding{Entry: entry, Problem: ProblemSkipped})
		case "fail":
			findings = append(findings, Finding{Entry: entry, Problem: ProblemFailed})
		default:
			findings = append(findings, Finding{Entry: entry, Problem: ProblemAbsent})
		}
	}

	return findings
}

// Main runs the check and returns its exit code. With -packages it prints the
// packages of the manifest, one per line, for "go test -json".
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("required-tests", flag.ContinueOnError)
	flags.SetOutput(stderr)

	manifest := flags.String("manifest", DefaultManifest, "the required-tests manifest")
	report := flags.String("report", "", "output of go test -json over the packages of the manifest")
	packages := flags.Bool("packages", false, "print the packages of the manifest and exit")

	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		errOut.Printf("required-tests: usage: required-tests [-manifest FILE] (-report FILE | -packages)\n")

		return kit.ExitCannotRun
	}

	findings, total, err := run(*manifest, *report, *packages, out)
	if err != nil {
		errOut.Printf("required-tests: %v\n", err)

		return kit.ExitCannotRun
	}

	if !*packages {
		for _, finding := range findings {
			entry := finding.Entry
			out.Printf("%s:%d: %s %s [%s]: %s\n", filepath.Base(*manifest), entry.Line, entry.Package, entry.Test,
				strings.Join(entry.Requirements, " "), finding.Problem)
			for _, line := range finding.Output {
				out.Printf("    | %s\n", line)
			}
		}

		out.Printf("required-tests: %d listed tests, %d problems\n", total, len(findings))
	}

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(findings) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func run(manifest, report string, packages bool, out *kit.Printer) ([]Finding, int, error) {
	content, err := os.ReadFile(manifest)
	if err != nil {
		return nil, 0, fmt.Errorf("read the manifest: %w", err)
	}

	entries, err := ParseManifest(string(content))
	if err != nil {
		return nil, 0, err
	}

	if packages {
		set := make(map[string]bool)
		for _, entry := range entries {
			set[entry.Package] = true
		}

		list := make([]string, 0, len(set))
		for name := range set {
			list = append(list, name)
		}

		sort.Strings(list)

		for _, name := range list {
			out.Printf("%s\n", name)
		}

		return nil, len(entries), nil
	}

	if report == "" {
		return nil, 0, errors.New("no -report given")
	}

	data, err := os.ReadFile(report)
	if err != nil {
		return nil, 0, fmt.Errorf("read the report: %w", err)
	}

	outcomes, err := Outcomes(bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}

	if len(outcomes) == 0 {
		return nil, 0, errors.New("the report holds no test events: go test did not run")
	}

	findings := Check(entries, outcomes)
	attachOutput(findings, outcomes, data)

	return findings, len(entries), nil
}

// attachOutput adds to every failed finding the last outputLines lines that go test printed for the failing test
// and for each of its failing subtests, in the order of the report.
func attachOutput(findings []Finding, outcomes map[string]string, report []byte) {
	want := make(map[string]int)
	for i, f := range findings {
		if f.Problem != ProblemFailed {
			continue
		}
		key := f.Entry.Package + " " + f.Entry.Test
		for other, outcome := range outcomes {
			if outcome == "fail" && (other == key || strings.HasPrefix(other, key+"/")) {
				want[other] = i
			}
		}
	}
	if len(want) == 0 {
		return
	}
	lines := make(map[string][]string)
	var order []string
	scanner := bufio.NewScanner(bytes.NewReader(report))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		var event struct {
			Action, Package, Test, Output string
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Action != "output" {
			continue
		}
		key := event.Package + " " + event.Test
		if _, ok := want[key]; !ok {
			continue
		}
		text := strings.TrimRight(event.Output, "\n")
		if text == "" || strings.HasPrefix(strings.TrimSpace(text), "=== ") {
			continue
		}
		if _, seen := lines[key]; !seen {
			order = append(order, key)
		}
		lines[key] = append(lines[key], text)
	}
	for _, key := range order {
		got := lines[key]
		if len(got) > outputLines {
			got = append([]string{fmt.Sprintf("... %d earlier lines", len(got)-outputLines)}, got[len(got)-outputLines:]...)
		}
		i := want[key]
		findings[i].Output = append(findings[i].Output, got...)
	}
}
