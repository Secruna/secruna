// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package vulns

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// HighThreshold is the lowest CVSS base score of severity "high".
const HighThreshold = 7.0

const maxScore = 10.0

var errNotAReport = errors.New("not a usable osv-scanner report: the check did not run")

// Finding is one advisory group of one package.
type Finding struct {
	Package  string
	ID       string
	Severity string
	Blocking bool
}

type osvReport struct {
	Results *[]struct {
		Packages []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Groups []struct {
				IDs         []string `json:"ids"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		} `json:"packages"`
	} `json:"results"`
}

// Evaluate reads an osv-scanner JSON report and returns its findings, sorted
// by identifier. A finding blocks when its score is at least HighThreshold or
// cannot be read.
func Evaluate(content []byte) ([]Finding, error) {
	var report osvReport

	if err := json.Unmarshal(content, &report); err != nil {
		return nil, fmt.Errorf("%w: %w", errNotAReport, err)
	}

	if report.Results == nil {
		return nil, fmt.Errorf("%w: no \"results\" member", errNotAReport)
	}

	var findings []Finding

	for _, result := range *report.Results {
		for _, pkg := range result.Packages {
			for _, group := range pkg.Groups {
				if len(group.IDs) == 0 {
					return nil, fmt.Errorf("%w: an advisory group without an identifier", errNotAReport)
				}

				findings = append(findings, Finding{
					Package:  pkg.Package.Name + "@" + pkg.Package.Version,
					ID:       group.IDs[0],
					Severity: group.MaxSeverity,
					Blocking: blocks(group.MaxSeverity),
				})
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })

	return findings, nil
}

// blocks reports whether a score is high or critical. A score that is not a
// number between 0 and 10 blocks: an unknown severity is not a low severity.
func blocks(score string) bool {
	value, err := strconv.ParseFloat(score, 64)
	if err != nil || math.IsNaN(value) || value < 0 || value > maxScore {
		return true
	}

	return value >= HighThreshold
}

// Main runs the check and returns its exit code.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("vulns", flag.ContinueOnError)
	flags.SetOutput(stderr)

	report := flags.String("report", "", "file holding the output of 'osv-scanner scan source --format json'")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	content, err := os.ReadFile(*report)
	if err != nil {
		errOut.Printf("vulns: read the report: %v\n", err)

		return kit.ExitCannotRun
	}

	findings, err := Evaluate(content)
	if err != nil {
		errOut.Printf("vulns: %v\n", err)

		return kit.ExitCannotRun
	}

	blocking := 0

	for _, finding := range findings {
		verdict := "reported, below the high threshold"
		if finding.Blocking {
			verdict = "BLOCKING"
			blocking++
		}

		out.Printf("%s: %s, CVSS %q: %s\n", finding.Package, finding.ID, finding.Severity, verdict)
	}

	out.Printf("vulns: %d advisories, %d blocking (critical, high or unknown severity)\n", len(findings), blocking)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case blocking > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}
