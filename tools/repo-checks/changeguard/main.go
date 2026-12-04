// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changeguard

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	// maxPullBytes bounds the saved answer of GET .../pulls/{n}.
	maxPullBytes = 1 << 20
	// maxFilesBytes bounds the saved list of changed files with patches.
	maxFilesBytes = 64 << 20
	// maxListed is the most files the API lists for one pull request; a
	// larger change cannot be read completely.
	maxListed = 3000

	coolingOff   = 12 * time.Hour
	emergencyOff = time.Hour
	// LabelEmergency shortens the cooling-off to one hour (sdl.md §3.6).
	LabelEmergency = "emergency"
)

var (
	errCannotRun = errors.New("the check did not run")
	incidentID   = regexp.MustCompile(`\bINC-[0-9]+\b`)
)

// pull is the part of GET /repos/{owner}/{repo}/pulls/{n} that the checks
// read. The title and the body are never interpreted; the title is matched
// only for an incident id.
type pull struct {
	Title        string `json:"title"`
	ChangedFiles *int   `json:"changed_files"`
	User         struct {
		Login string `json:"login"`
	} `json:"user"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

func (p pull) labels() []string {
	names := make([]string, 0, len(p.Labels))
	for _, label := range p.Labels {
		names = append(names, label.Name)
	}

	return names
}

// decode hands a decoder over at most limit bytes of a file to next.
func decode(name string, limit int64, next func(*json.Decoder) error) error {
	if name == "" {
		return fmt.Errorf("%w: a required input file is not given", errCannotRun)
	}

	file, err := os.Open(name)
	if err != nil {
		return fmt.Errorf("%w: %w", errCannotRun, err)
	}

	defer func() { _ = file.Close() }()

	if err := next(json.NewDecoder(io.LimitReader(file, limit+1))); err != nil {
		return fmt.Errorf("%w: %s is not the expected JSON (or exceeds %d bytes): %w", errCannotRun, name, limit, err)
	}

	return nil
}

func readJSON(name string, limit int64, v any) error {
	return decode(name, limit, func(d *json.Decoder) error { return d.Decode(v) })
}

// readFiles reads the list of changed files, one JSON array per page as
// `gh api --paginate` writes them.
func readFiles(name string) ([]File, error) {
	var files []File

	err := decode(name, maxFilesBytes, func(d *json.Decoder) error {
		for {
			var page []File
			if err := d.Decode(&page); errors.Is(err, io.EOF) {
				return nil
			} else if err != nil {
				return err
			}

			for _, f := range page {
				if f.Filename == "" {
					return errors.New("a changed file without a filename")
				}
			}

			files = append(files, page...)
		}
	})

	return files, err
}

// exitCode maps the printers' state and the outcome to the exit code.
func exitCode(out, errOut *kit.Printer, ok bool) int {
	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case !ok:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func guard(args []string, stderr io.Writer) ([]Violation, int, error) {
	flags := flag.NewFlagSet("change-guard", flag.ContinueOnError)
	flags.SetOutput(stderr)

	pullFile := flags.String("pull", "", "saved answer of GET /repos/{owner}/{repo}/pulls/{n}")
	filesFile := flags.String("files", "", "saved answer of GET .../pulls/{n}/files, all pages")
	codeowners := flags.String("codeowners", ".github/CODEOWNERS", "CODEOWNERS of the base branch")

	if err := flags.Parse(args); err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	var pr pull
	if err := readJSON(*pullFile, maxPullBytes, &pr); err != nil {
		return nil, 0, err
	}

	files, err := readFiles(*filesFile)
	if err != nil {
		return nil, 0, err
	}

	switch {
	case pr.ChangedFiles == nil || *pr.ChangedFiles <= 0 || *pr.ChangedFiles > maxListed:
		return nil, 0, fmt.Errorf("%w: the pull request lists no changed files or more than the API returns (%d)", errCannotRun, maxListed)
	case len(files) != *pr.ChangedFiles:
		return nil, 0, fmt.Errorf("%w: the list of changed files is incomplete (%d of %d)", errCannotRun, len(files), *pr.ChangedFiles)
	}

	owners, err := os.ReadFile(*codeowners)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	governance, err := Governance(string(owners))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	return Check(governance, files, pr.labels()), len(files), nil
}

// Main runs the check "change-guard" (guard / change-guard) and returns its
// exit code.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	violations, files, err := guard(args, stderr)
	if err != nil {
		errOut.Printf("change-guard: %v\n", err)

		return kit.ExitCannotRun
	}

	for _, v := range violations {
		out.Printf("%s\n", v)
	}

	out.Printf("change-guard: %d changed files, %d violations\n", files, len(violations))

	return exitCode(out, errOut, len(violations) == 0)
}

// Push is what the cooling-off rule knows about a pull request.
type Push struct {
	Author   string // login of the pull-request author
	Identity string // login of the author identity (sdl.md §3.1); empty: unknown
	Title    string
	Labels   []string
	LastPush time.Time
	Now      time.Time
}

// CoolingOff applies the rule of sdl.md §3.6: a change that the author
// identity did not author passes only when its last push is at least 12
// hours old, or 1 hour with the label emergency and an incident id
// (INC-<n>) in the title. An unknown author, identity or push time is
// subject to the rule.
func CoolingOff(p Push) (bool, string) {
	switch {
	case p.Author == "":
		return false, "the author of the pull request is unknown"
	case p.Identity != "" && p.Author == p.Identity:
		return true, "authored by the author identity: no cooling-off applies"
	case p.LastPush.IsZero():
		return false, "the time of the last push is unknown"
	}

	wait := coolingOff

	if slices.Contains(p.Labels, LabelEmergency) {
		if !incidentID.MatchString(p.Title) {
			return false, "the label emergency needs an incident id (INC-<n>) in the title"
		}

		wait = emergencyOff
	}

	age := p.Now.Sub(p.LastPush)

	switch {
	case age < 0:
		return false, "the last push is in the future"
	case age < wait:
		return false, fmt.Sprintf("the last push is %s old; an owner-authored change waits %s (sdl.md §3.6)", age.Truncate(time.Minute), wait)
	default:
		return true, fmt.Sprintf("the last push is %s old; the cooling-off of %s has passed", age.Truncate(time.Minute), wait)
	}
}

// commit is the part of GET /repos/{owner}/{repo}/commits/{sha} that the
// cooling-off check reads.
type commit struct {
	Commit struct {
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

func push(args []string, stderr io.Writer, now func() time.Time) (Push, error) {
	flags := flag.NewFlagSet("cooling-off", flag.ContinueOnError)
	flags.SetOutput(stderr)

	pullFile := flags.String("pull", "", "saved answer of GET /repos/{owner}/{repo}/pulls/{n}")
	commitFile := flags.String("commit", "", "saved answer of GET /repos/{owner}/{repo}/commits/{head sha}")
	identity := flags.String("author-identity", "", "login of the author identity, exempt from the cooling-off")

	if err := flags.Parse(args); err != nil {
		return Push{}, fmt.Errorf("%w: %w", errCannotRun, err)
	}

	if *identity == "" {
		return Push{}, fmt.Errorf("%w: -author-identity is not given", errCannotRun)
	}

	var (
		pr   pull
		head commit
	)

	if err := readJSON(*pullFile, maxPullBytes, &pr); err != nil {
		return Push{}, err
	}

	if err := readJSON(*commitFile, maxPullBytes, &head); err != nil {
		return Push{}, err
	}

	last, err := time.Parse(time.RFC3339, head.Commit.Committer.Date)
	if err != nil {
		return Push{}, fmt.Errorf("%w: the commit date is not RFC 3339", errCannotRun)
	}

	return Push{Author: pr.User.Login, Identity: *identity, Title: pr.Title, Labels: pr.labels(), LastPush: last, Now: now()}, nil
}

// CoolingOffMain runs the check "cooling-off" (guard / cooling-off) and
// returns its exit code. The time of the last push is the committer date of
// the head commit.
func CoolingOffMain(_ context.Context, args []string, stdout, stderr io.Writer, now func() time.Time) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	p, err := push(args, stderr, now)
	if err != nil {
		errOut.Printf("cooling-off: %v\n", err)

		return kit.ExitCannotRun
	}

	ok, reason := CoolingOff(p)
	out.Printf("cooling-off: %s\n", reason)

	return exitCode(out, errOut, ok)
}
