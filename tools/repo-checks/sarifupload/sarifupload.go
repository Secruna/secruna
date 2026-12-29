// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// ToolName is runs[].tool.driver.name of the Secruna SARIF (scan-engine.md §6.1).
const ToolName = "Secruna Scan"

// Limits on the inputs (SEC-4): each file, the alerts of one step, the
// expected findings.
const (
	maxFileBytes = 32 << 20
	maxAlerts    = 10000
	maxFindings  = 10000
)

var (
	errStepMissing = errors.New("a step of the session is missing or null")
	errNoNumber    = errors.New("an alert has no positive number")
	errTooMany     = errors.New("too many alerts or findings")
	errNoFindings  = errors.New("no expected finding: nothing to compare")
	errBadFinding  = errors.New("an expected finding lacks its rule id, path or start line")
)

// Finding is one expected finding: rule, unit-relative path, start line.
type Finding struct {
	RuleID    string `json:"rule_id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
}

// String renders the finding for a log line. Rule id and path come from the
// API response: control characters are dropped, so that a value cannot start
// a new line and with it a workflow command (SEC-14).
func (f Finding) String() string {
	return printable(f.RuleID) + " at " + printable(f.Path) + ":" + strconv.Itoa(f.StartLine)
}

func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}

		return r
	}, text)
}

// Alert is one code-scanning alert of the GitHub API, the fields used.
type Alert struct {
	Number int    `json:"number"`
	State  string `json:"state"`
	Rule   struct {
		ID string `json:"id"`
	} `json:"rule"`
	Tool struct {
		Name string `json:"name"`
	} `json:"tool"`
	MostRecentInstance struct {
		Location struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
		} `json:"location"`
	} `json:"most_recent_instance"`
}

func (a Alert) finding() Finding {
	return Finding{RuleID: a.Rule.ID, Path: a.MostRecentInstance.Location.Path, StartLine: a.MostRecentInstance.Location.StartLine}
}

// Session holds the alert lists read before the first upload and after each
// step. Before is nil when it was not read or the answer was unclear.
type Session struct {
	Before []Alert `json:"before"`
	First  []Alert `json:"first"`
	Second []Alert `json:"second"`
	Moved  []Alert `json:"moved"`
}

// Move describes the moved-line commit: Lines lines inserted at the top of Path.
type Move struct {
	Path  string
	Lines int
}

// Result is the outcome of Check: the problems of the three steps in step
// order, sorted within a step, and the two behaviours scan-engine.md §6.1
// marks UNVERIFIED ("yes", "no" or "not-assessed" when the first upload
// already failed or, for duplicates, the re-upload only lost alerts).
// StartedWithoutAlerts tells which start the result is about: "yes" when the
// test repository held no alert of the tool before the first upload, "no" when
// an earlier run left some, "not-assessed" when that is unknown. It is no
// problem either way.
type Result struct {
	Problems             []string
	FirstAlerts          int
	StartedWithoutAlerts string
	ReuploadDuplicate    string
	MovedKeptIdentity    string
}

// ParseExpected decodes the expected.json of a corpus fixture. An empty list
// or a finding without rule, path or line is an error.
func ParseExpected(content []byte) ([]Finding, error) {
	var file struct {
		Findings []Finding `json:"findings"`
	}

	if err := json.Unmarshal(content, &file); err != nil {
		return nil, fmt.Errorf("the expected findings are not JSON: %w", err)
	}

	switch {
	case len(file.Findings) == 0:
		return nil, errNoFindings
	case len(file.Findings) > maxFindings:
		return nil, errTooMany
	}

	for _, finding := range file.Findings {
		if finding.RuleID == "" || finding.Path == "" || finding.StartLine <= 0 {
			return nil, errBadFinding
		}
	}

	return file.Findings, nil
}

// ParseSession decodes a session. Every step must be present (an empty list
// is a valid answer, a missing one is not) and every alert must have a number.
// Only the list before the first upload may be absent.
func ParseSession(content []byte) (Session, error) {
	var session Session
	if err := json.Unmarshal(content, &session); err != nil {
		return Session{}, fmt.Errorf("the session is not JSON: %w", err)
	}

	if session.First == nil || session.Second == nil || session.Moved == nil {
		return Session{}, errStepMissing
	}

	for _, step := range [][]Alert{session.Before, session.First, session.Second, session.Moved} {
		if len(step) > maxAlerts {
			return Session{}, errTooMany
		}

		for _, a := range step {
			if a.Number <= 0 {
				return Session{}, errNoNumber
			}
		}
	}

	return session, nil
}

// match pairs each open alert of the tool with an expected finding at the same
// rule, path and line, lowest alert number first. It returns the alert numbers
// per finding (in the order of expected), the problems, the number of open
// alerts of the tool and the number of those that match no finding.
func match(step string, expected []Finding, alerts []Alert) ([]int, []string, int, int) {
	open := make([]Alert, 0, len(alerts))

	for _, a := range alerts {
		if a.Tool.Name == ToolName && a.State == "open" {
			open = append(open, a)
		}
	}

	sort.Slice(open, func(i, j int) bool { return open[i].Number < open[j].Number })

	numbers := make([]int, len(expected))

	var problems []string

	extra := 0

	for _, a := range open {
		found := false

		for i, finding := range expected {
			if numbers[i] == 0 && finding == a.finding() {
				numbers[i], found = a.Number, true

				break
			}
		}

		if !found {
			extra++
			problems = append(problems, fmt.Sprintf("%s: alert %d %s matches no expected finding", step, a.Number, a.finding()))
		}
	}

	for i, finding := range expected {
		if numbers[i] == 0 {
			problems = append(problems, fmt.Sprintf("%s: finding %s has no open alert", step, finding))
		}
	}

	sort.Strings(problems)

	return numbers, problems, len(open), extra
}

// sameNumbers reports a finding whose alert number differs from the first
// upload's.
func sameNumbers(step string, expected []Finding, first, numbers []int) []string {
	var problems []string

	for i, finding := range expected {
		if first[i] != 0 && numbers[i] != 0 && first[i] != numbers[i] {
			problems = append(problems, fmt.Sprintf("%s: finding %s is alert %d, was alert %d", step, finding, numbers[i], first[i]))
		}
	}

	sort.Strings(problems)

	return problems
}

// Check compares the session with the expected findings; move tells which
// lines the moved-line commit inserted.
func Check(expected []Finding, session Session, move Move) Result {
	firstNumbers, problems, firstCount, _ := match("first upload", expected, session.First)
	result := Result{
		FirstAlerts:          firstCount,
		StartedWithoutAlerts: startedWithoutAlerts(session.Before),
		ReuploadDuplicate:    "not-assessed",
		MovedKeptIdentity:    "not-assessed",
	}
	firstOK := len(problems) == 0

	secondNumbers, secondProblems, _, secondExtra := match("re-upload", expected, session.Second)
	renumbered := sameNumbers("re-upload", expected, firstNumbers, secondNumbers)
	secondProblems = append(secondProblems, renumbered...)

	shifted := make([]Finding, len(expected))
	for i, finding := range expected {
		if finding.Path == move.Path {
			finding.StartLine += move.Lines
		}

		shifted[i] = finding
	}

	movedNumbers, movedProblems, _, _ := match("moved line", shifted, session.Moved)
	movedProblems = append(movedProblems, sameNumbers("moved line", shifted, firstNumbers, movedNumbers)...)

	if firstOK {
		result.ReuploadDuplicate = reuploadVerdict(secondExtra+len(renumbered), len(secondProblems))
		result.MovedKeptIdentity = yesNo(len(movedProblems) == 0)
	}

	result.Problems = append(append(problems, secondProblems...), movedProblems...)

	return result
}

// startedWithoutAlerts: an alert of the tool in any state counts, because
// GitHub can reopen a closed one.
func startedWithoutAlerts(before []Alert) string {
	if before == nil {
		return "not-assessed"
	}

	return yesNo(!slices.ContainsFunc(before, func(a Alert) bool { return a.Tool.Name == ToolName }))
}

// reuploadVerdict: duplicates are proven by an added or a renumbered alert. A
// re-upload that only lost alerts proves nothing about them: "not-assessed",
// never "no".
func reuploadVerdict(addedOrRenumbered, problems int) string {
	switch {
	case addedOrRenumbered != 0:
		return "yes"
	case problems != 0:
		return "not-assessed"
	default:
		return "no"
	}
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}

	return "no"
}

// Main runs the checker:
// sarifupload -expected FILE -session FILE -move-path PATH -move-lines N.
// Exit 0 when every step matches, 1 when one does not, 2 when the input is
// absent or unparsable. "sarifupload fresh ..." runs the freshness check of
// release checklist item 27 instead (runFresh).
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errs := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	var code int

	switch {
	case len(args) > 0 && args[0] == "fresh":
		code = runFresh(args[1:], out, errs)
	case len(args) > 0 && args[0] == "actions-off":
		code = runActionsOff(args[1:], out, errs)
	default:
		code = run(args, out, errs)
	}

	if out.Err() != nil || errs.Err() != nil {
		return kit.ExitInternal
	}

	return code
}

func run(args []string, out, errs *kit.Printer) int {
	flags := flag.NewFlagSet("sarifupload", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	expectedFile := flags.String("expected", "", "expected.json of the uploaded corpus fixture")
	sessionFile := flags.String("session", "", "alert lists before and after the first upload, after the re-upload and the moved-line upload (JSON)")
	movePath := flags.String("move-path", "", "file whose top received the inserted lines")
	moveLines := flags.Int("move-lines", 0, "number of lines inserted at the top of -move-path")

	if err := flags.Parse(args); err != nil || *expectedFile == "" || *sessionFile == "" || *movePath == "" || *moveLines <= 0 || flags.NArg() != 0 {
		errs.Printf("sarifupload: usage: sarifupload -expected FILE -session FILE -move-path PATH -move-lines N (N > 0)\n")

		return kit.ExitCannotRun
	}

	expected, err := readExpected(*expectedFile)
	if err != nil {
		errs.Printf("sarifupload: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	moved := false
	for _, finding := range expected {
		moved = moved || finding.Path == *movePath
	}

	if !moved {
		errs.Printf("sarifupload: no expected finding is in -move-path: the moved-line step would prove nothing; failing closed\n")

		return kit.ExitCannotRun
	}

	content, err := readLimited(*sessionFile)
	if err != nil {
		errs.Printf("sarifupload: cannot read the session: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	session, err := ParseSession(content)
	if err != nil {
		errs.Printf("sarifupload: %v: failing closed\n", err)

		return kit.ExitCannotRun
	}

	result := Check(expected, session, Move{Path: *movePath, Lines: *moveLines})

	out.Printf("sarifupload: first upload: %d findings, %d open alerts of %s\n", len(expected), result.FirstAlerts, ToolName)

	for _, problem := range result.Problems {
		out.Printf("sarifupload: %s\n", problem)
	}

	out.Printf("sarifupload: RESULT started-without-alerts=%s\n", result.StartedWithoutAlerts)
	out.Printf("sarifupload: RESULT reupload-duplicates=%s\n", result.ReuploadDuplicate)
	out.Printf("sarifupload: RESULT moved-line-kept-identity=%s\n", result.MovedKeptIdentity)
	out.Printf("sarifupload: %d problems\n", len(result.Problems))

	if len(result.Problems) != 0 {
		return kit.ExitViolation
	}

	return kit.ExitClean
}

func readExpected(path string) ([]Finding, error) {
	content, err := readLimited(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the expected findings: %w", err)
	}

	return ParseExpected(content)
}

// readLimited reads a file of at most maxFileBytes bytes.
func readLimited(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	content, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if closeErr := file.Close(); err == nil && closeErr != nil {
		err = closeErr
	}

	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	if len(content) > maxFileBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes", maxFileBytes)
	}

	return content, nil
}
