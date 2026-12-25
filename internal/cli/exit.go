// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"slices"

	"github.com/secruna/secruna/pkg/schema"
)

// severityOrder is the order of the finding severities, most severe first.
var severityOrder = []string{"critical", "high", "medium", "low", "info"} //nolint:gochecknoglobals // immutable table of severities

// countsForFailOn reports whether a finding of the severity counts for
// --fail-on; with none nothing counts. An unknown severity counts (fail
// closed); the report then refuses it as invalid.
func countsForFailOn(severity, failOn string) bool {
	if failOn == "none" {
		return false
	}

	i := slices.Index(severityOrder, severity)

	return i < 0 || i <= slices.Index(severityOrder, failOn)
}

// scanExit sets counts_for_fail_on on every reported finding and returns the
// exit code of a scan that ran to its end (scan-engine §5.8): 1 when a
// finding counts for --fail-on, otherwise 0; with --strict, 2 when a
// diagnostic is of class error or the run is incomplete. When several apply,
// the highest code wins. Usage errors (2) and internal errors (3) are decided
// before and after this step and never reach a written result.
func scanExit(findings []schema.Finding, diags []schema.Diagnostic, complete, strict bool, failOn string) int {
	code := ExitOK

	for i := range findings {
		counts := findings[i].Confidence != "low" && countsForFailOn(findings[i].Severity, failOn)
		findings[i].CountsForFailOn = &counts

		if counts {
			code = ExitFindings
		}
	}

	// A class other than warning or info counts as error (fail closed).
	isError := func(d schema.Diagnostic) bool { return d.Class != "warning" && d.Class != "info" }
	if strict && (!complete || slices.ContainsFunc(diags, isError)) {
		code = max(code, ExitUsage)
	}

	return code
}

// lateExit is the exit code after the outputs were rendered and written:
// diags are the diagnostics that only those steps report, too late for the
// result. With --strict one of class error raises the code to 2.
func lateExit(exit int, diags []schema.Diagnostic, strict bool) int {
	return max(exit, scanExit(nil, diags, true, strict, "none"))
}
