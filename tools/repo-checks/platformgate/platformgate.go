// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package platformgate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

const (
	// Label is the pull-request label that asks for the macOS and Windows jobs.
	Label = "platform-matrix"

	// maxFilesBytes bounds the saved API answer. The API lists at most 3000
	// files of a pull request; a larger answer is not one this gate reads.
	maxFilesBytes = 32 << 20

	// maxLabelsBytes bounds -labels: GitHub allows 100 labels of 50 characters.
	maxLabelsBytes = 64 << 10

	// success is the job result of a passed job (needs.<job>.result).
	success = "success"
)

var (
	errCannotRun   = errors.New("the gate did not run")
	platformEntry  = regexp.MustCompile(`^\s+-\s+(?:"([^"]*)"|'([^']*)'|([^\s"'#]+))\s*(#.*)?$`)
	runnerImage    = regexp.MustCompile(`(?i)\b(macos|windows)-(latest|\d[\w.]*)\b`)
	runsOnPlatform = regexp.MustCompile(`(?i)(?:^\s*|-\s+|[{,]\s*)["']?(?:runs-on|runner|os)["']?\s*:.*\b(macos|windows)\b`)
	runnerBlock    = regexp.MustCompile(`^(\s*(?:-\s+)?)["']?(?:runs-on|runner|os)["']?\s*:`)
	platformWord   = regexp.MustCompile(`(?i)\b(macos|windows)\b`)
	selfHosted     = regexp.MustCompile(`(?i)self-hosted`)
	runsOn         = regexp.MustCompile(`(?:^\s*|-\s+|[{,]\s*)["']?runs-on["']?\s*:\s*(.*)$`)
	hostedImage    = regexp.MustCompile(`^(?:ubuntu-(?:latest|\d{2}\.\d{2})(?:-arm)?|macos-(?:latest|\d+)(?:-intel|-large|-xlarge)?|windows-(?:latest|\d{4})(?:-arm)?)$`)
	issuesWrite    = regexp.MustCompile(`(?:^\s*|[{,]\s*)["']?issues["']?\s*:\s*["']?write\b`)
	writeAll       = regexp.MustCompile(`\bwrite-all\b`)
	permsAlias     = regexp.MustCompile(`\bpermissions["']?\s*:\s*\*`)
	stepCondition  = regexp.MustCompile(`^(?:-\s+)?["']?if["']?\s*:`)
	jobIndent      = regexp.MustCompile(`^ {0,2}[^ ]`)
	jobKey         = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):(?:\s|$)`)
	jobNeeds       = regexp.MustCompile(`^    needs:\s*\[([^\]]*)\]$`)
	resultFlag     = regexp.MustCompile(`(?:^|\s)-(?:macos|windows)\b`)
	resultEnv      = regexp.MustCompile(`^\s*(?:MACOS|WINDOWS)\s*:`)
)

// PlatformPaths reads the key platform_paths of the workflow policy file
// (workflows.PolicyFile): a block list of path patterns. A malformed pattern,
// or an indented line in the list that is not an entry, is an error: a pattern
// that never matches, or a list cut short, would let a platform change through.
// Only a line at column 0 ends the list.
func PlatformPaths(policy string) ([]string, error) {
	var (
		patterns []string
		inList   bool
	)

	for _, line := range strings.Split(policy, "\n") {
		trimmed := strings.TrimSpace(line)

		switch {
		case strings.HasPrefix(line, "platform_paths:"):
			if value := stripComment(strings.TrimPrefix(line, "platform_paths:")); strings.TrimSpace(value) != "" {
				return nil, errors.New("platform_paths: write the patterns as a block list, one per line")
			}

			inList = true
		case !inList || trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t"):
			inList = false
		case platformEntry.MatchString(line):
			match := platformEntry.FindStringSubmatch(line)
			pattern := match[1] + match[2] + match[3]

			if err := validPattern(pattern); err != nil {
				return nil, err
			}

			patterns = append(patterns, pattern)
		default:
			return nil, errors.New("platform_paths: a line in the list is not an entry \"- <pattern>\"")
		}
	}

	return patterns, nil
}

func validPattern(pattern string) error {
	if pattern == "" || strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("platform_paths: empty or absolute pattern %q", pattern)
	}

	for _, segment := range strings.Split(pattern, "/") {
		if _, err := path.Match(segment, ""); err != nil {
			return fmt.Errorf("platform_paths: pattern %q: %w", pattern, err)
		}
	}

	return nil
}

// Match reports whether a slash-separated repository path matches a pattern.
// A segment "**" matches zero or more path segments; any other segment
// follows path.Match.
func Match(pattern, name string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(name, "/"))
}

func matchSegments(pattern, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}

	if pattern[0] == "**" {
		for skip := 0; skip <= len(name); skip++ {
			if matchSegments(pattern[1:], name[skip:]) {
				return true
			}
		}

		return false
	}

	if len(name) == 0 {
		return false
	}

	if ok, err := path.Match(pattern[0], name[0]); err != nil || !ok {
		return false
	}

	return matchSegments(pattern[1:], name[1:])
}

// Run is what the gate knows about one workflow run.
type Run struct {
	Event   string   // github.event_name
	Labels  []string // names of the pull-request labels
	EveryPR bool     // the repository variable PLATFORMS_ON_EVERY_PR is "true"
	MacOS   string   // needs.macos.result
	Windows string   // needs.windows.result
	Files   []string // changed paths, with the previous path of a renamed file
}

// Required reports whether the macOS and Windows jobs run and must pass:
// every event that is not a pull request, a pull request with the label, or
// any pull request while the variable is set.
func Required(run Run) bool {
	return run.Event != "pull_request" || run.EveryPR || slices.Contains(run.Labels, Label)
}

// Evaluate returns whether the gate passes, and the lines that say why.
func Evaluate(patterns []string, run Run) (bool, []string) {
	if Required(run) {
		if run.MacOS == success && run.Windows == success {
			return true, []string{"the macOS and Windows jobs of this run passed"}
		}

		return false, []string{fmt.Sprintf("the macOS and Windows jobs must pass in this run: macOS %q, Windows %q", run.MacOS, run.Windows)}
	}

	var lines []string

	for _, file := range run.Files {
		for _, pattern := range patterns {
			if Match(pattern, file) {
				lines = append(lines, fmt.Sprintf("%q matches the platform path %q", file, pattern))

				break
			}
		}
	}

	if len(lines) > 0 {
		return false, append(lines, "a change to a platform path needs the label "+Label)
	}

	return true, []string{"no platform path changed"}
}

type changedFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
}

// ParseFiles reads the answer of GET /repos/{owner}/{repo}/pulls/{n}/files,
// one JSON array per page as `gh api --paginate` writes them. It returns the
// changed paths (with the previous path of a renamed file) and the number of
// files.
func ParseFiles(reader io.Reader) (paths []string, count int, err error) {
	limited := &io.LimitedReader{R: reader, N: maxFilesBytes + 1}
	decoder := json.NewDecoder(limited)

	for {
		var page []changedFile

		err := decoder.Decode(&page)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, 0, fmt.Errorf("the list of changed files is not a JSON array of files (or exceeds %d bytes): %w", maxFilesBytes, err)
		}

		for _, file := range page {
			if file.Filename == "" {
				return nil, 0, errors.New("a changed file without a filename")
			}

			paths = append(paths, file.Filename)
			if file.PreviousFilename != "" {
				paths = append(paths, file.PreviousFilename)
			}
		}

		count += len(page)
	}

	// The remainder, not decoder.InputOffset: the offset leaves out trailing
	// white space, so an oversized answer could end in blanks and pass.
	if limited.N <= 0 {
		return nil, 0, fmt.Errorf("the list of changed files exceeds %d bytes", maxFilesBytes)
	}

	return paths, count, nil
}

func parseLabels(text string) ([]string, error) {
	if text == "" || text == "null" {
		return nil, nil
	}

	if len(text) > maxLabelsBytes {
		return nil, fmt.Errorf("-labels exceeds %d bytes", maxLabelsBytes)
	}

	var labels []string
	if err := json.Unmarshal([]byte(text), &labels); err != nil {
		return nil, fmt.Errorf("-labels is not a JSON array of strings: %w", err)
	}

	return labels, nil
}

type options struct {
	root, event, labels, everyPR, macOS, windows, files, changedFiles string
	plan                                                              bool
}

// Main runs the gate (or, with -plan, prints "run=true" or "run=false" for
// $GITHUB_OUTPUT) and returns its exit code.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	var opts options

	flags := flag.NewFlagSet("platform-gate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.root, "root", ".", "repository root")
	flags.BoolVar(&opts.plan, "plan", false, "print run=true or run=false: whether the macOS and Windows jobs run")
	flags.StringVar(&opts.event, "event", "", "github.event_name")
	flags.StringVar(&opts.labels, "labels", "", "the pull-request label names as a JSON array")
	flags.StringVar(&opts.everyPR, "every-pr", "", "the repository variable PLATFORMS_ON_EVERY_PR")
	flags.StringVar(&opts.macOS, "macos", "", "the result of the macOS job")
	flags.StringVar(&opts.windows, "windows", "", "the result of the Windows job")
	flags.StringVar(&opts.files, "files", "", "the saved API answer listing the changed files of the pull request")
	flags.StringVar(&opts.changedFiles, "changed-files", "", "the number of changed files of the pull request (github.event.pull_request.changed_files)")

	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	pass, lines, err := gate(opts, flags.Args())
	if err != nil {
		errOut.Printf("platform-gate: %v\n", err)

		if errOut.Err() != nil {
			return kit.ExitInternal
		}

		return kit.ExitCannotRun
	}

	for _, line := range lines {
		out.Printf("%s\n", line)
	}

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case !pass:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func gate(opts options, positional []string) (bool, []string, error) {
	if len(positional) > 0 {
		return false, nil, fmt.Errorf("%w: unexpected argument %q", errCannotRun, positional[0])
	}

	if opts.event == "" {
		return false, nil, fmt.Errorf("%w: -event is required", errCannotRun)
	}

	labels, err := parseLabels(opts.labels)
	if err != nil {
		return false, nil, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	run := Run{Event: opts.event, Labels: labels, EveryPR: opts.everyPR == "true", MacOS: opts.macOS, Windows: opts.windows}

	if opts.plan {
		return true, []string{"run=" + strconv.FormatBool(Required(run))}, nil
	}

	policy, err := os.ReadFile(filepath.Join(opts.root, filepath.FromSlash(workflows.PolicyFile)))
	if err != nil {
		return false, nil, fmt.Errorf("%w: read the platform paths: %w", errCannotRun, err)
	}

	patterns, err := PlatformPaths(string(policy))
	if err != nil {
		return false, nil, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	if len(patterns) == 0 {
		return false, nil, fmt.Errorf("%w: platform_paths in %s is empty", errCannotRun, workflows.PolicyFile)
	}

	if !Required(run) {
		if run.Files, err = readFiles(opts); err != nil {
			return false, nil, fmt.Errorf("%w: %w", errCannotRun, err)
		}
	}

	pass, lines := Evaluate(patterns, run)

	return pass, lines, nil
}

func readFiles(opts options) ([]string, error) {
	want, err := strconv.Atoi(opts.changedFiles)
	if err != nil || want < 0 {
		return nil, errors.New("-changed-files must be the number of changed files of the pull request")
	}

	if opts.files == "" {
		return nil, errors.New("-files is required for a pull request without the label")
	}

	file, err := os.Open(opts.files)
	if err != nil {
		return nil, fmt.Errorf("read the changed files: %w", err)
	}
	defer file.Close() //nolint:errcheck // read-only file; a read error surfaces from the decoder

	paths, count, err := ParseFiles(file)
	if err != nil {
		return nil, err
	}

	if count != want {
		return nil, fmt.Errorf("the API listed %d changed files, the pull request has %d", count, want)
	}

	return paths, nil
}
