// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"fmt"
	"testing"
	"unicode/utf8"
)

// checkOutcome asserts the result of a parser that every fuzz target of this
// package shares: a failure yields a diagnostic, never a partial model.
func checkOutcome(t *testing.T, model bool, diags []Diagnostic) {
	t.Helper()

	if problem := outcomeProblem(model, diags); problem != "" {
		t.Fatal(problem)
	}
}

// outcomeProblem names what is wrong with a parser result, or returns "". No
// model needs a diagnostic above info; a model has none that says the input
// could not be assessed. Each diagnostic has a message within the length limit.
// The text holds codes only, never the input.
func outcomeProblem(model bool, diags []Diagnostic) string {
	explained := false

	for _, d := range diags {
		if n := utf8.RuneCountInString(d.Message); n == 0 || n > MaxMessageRunes {
			return fmt.Sprintf("the diagnostic %s has a message of %d runes", d.Code, n)
		}

		if model && d.Class == ClassError {
			return fmt.Sprintf("a model with the error diagnostic %s", d.Code)
		}

		explained = explained || d.Class != ClassInfo
	}

	if !model && !explained {
		return fmt.Sprintf("no model and no diagnostic that explains it: %v", codes(diags))
	}

	return ""
}

// NEGATIVE CONTROL: the shared assertion refuses a silent failure and a partial
// model, so a fuzz target that calls it can fail.
func TestOutcomeProblem(t *testing.T) {
	t.Parallel()

	diag := func(code Code) []Diagnostic { return []Diagnostic{NewDiagnostic(code, Location{}, "reason")} }

	for _, tc := range []struct {
		name  string
		model bool
		diags []Diagnostic
		ok    bool
	}{
		{"model", true, nil, true},
		{"model with a warning", true, diag(CodeLineTooLong), true},
		{"failure with an error", false, diag(CodeParseError), true},
		{"failure with a warning", false, diag(CodeFileTooLarge), true},
		{"silent failure", false, nil, false},
		{"failure with information only", false, diag(CodeNonstandardJSON), false},
		{"partial model", true, diag(CodeParseLimitExceeded), false},
		{"diagnostic without a message", false, []Diagnostic{{Code: CodeParseError, Class: ClassError}}, false},
	} {
		if got := outcomeProblem(tc.model, tc.diags); (got == "") != tc.ok {
			t.Errorf("%s: outcomeProblem = %q, want ok %t", tc.name, got, tc.ok)
		}
	}
}
