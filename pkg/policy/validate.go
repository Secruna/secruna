// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"errors"
	"slices"
	"strings"
)

// The stages of Validate, in the order they run (A.9).
const (
	StageSchema   = "schema"
	StageSemantic = "semantic"
	StageLint     = "lint"
	StageTests    = "tests"
)

// Input is one document that Validate reads, with what only its source knows.
type Input struct {
	Data  []byte
	File  string // the name used in messages
	Layer Layer
	Team  string // the team of an overlay
}

// CheckOptions are what Validate knows beyond the documents.
type CheckOptions struct {
	Checks   ValidateOptions // the options of the semantic checks; Today and Control are read by lint too
	Merge    MergeOptions    // RepoTrusted is ignored: Validate checks every supplied document
	Builtin  *Document       // the built-in layer the embedded tests run with; nil is none
	Enrolled bool            // the device is enrolled in Control (POL-W022)
	Notes    []CompileNote   // compile notes for POL-I002 (guard validate --compile)
}

// Result is what guard validate prints (ux §2.4) and its exit code.
type Result struct {
	Stages      []string     // the stages that ran, in order
	SchemaOK    bool         // every document parsed and matched the schema
	Diagnostics []Diagnostic // every message, failed tests included: by stage, then by file and position
	Errors      int          // error messages, without the failed tests
	Warnings    int
	Infos       int
	TestsPassed int
	TestsFailed int
	Valid       bool // no error and no failed test
	ExitCode    int  // 1 when not valid, else 0; warnings and infos do not fail
}

// Validate runs the stages of A.9 over docs in order: schema validation (Parse), the semantic
// checks (Check), lint (Lint) and the embedded tests (RunTests), and returns the counts and the
// exit code guard validate prints (ux §2.4, FR-3.3). A document that does not parse or does
// not match the schema stops after the schema stage: an unknown matcher is an error there, not
// a warning (US-3.10). Errors from the later stages, and warnings and infos from any stage, do
// not stop the pipeline; only an error or a failed test fails validation (ExitCode 1). Without
// any document the result is not valid. A repository document is checked whether or not it is
// trusted: a valid result does not say that the document takes part in decisions. Stages lists
// the stages as they ran, and Diagnostics holds the messages of each stage after those of the
// stages before it.
func Validate(docs []Input, opt CheckOptions) Result {
	var (
		sources []Source
		diags   []Diagnostic
	)

	schemaOK := len(docs) > 0

	for _, in := range docs {
		d, err := Parse(in.Data, Options{File: in.File, Layer: in.Layer})
		if err != nil {
			schemaOK = false

			// Without an *Error the layer is unknown (ErrUnknownLayer): the refusal still needs
			// a message, so that the counts agree with the exit code.
			var pe *Error
			if errors.As(err, &pe) {
				diags = append(diags, pe.Diagnostics...)
			} else {
				message := "cannot parse: policy document could not be read"
				if errors.Is(err, ErrUnknownLayer) {
					message = "cannot parse: unknown policy layer"
				}

				diags = append(diags, Diagnostic{File: in.File, Line: 1, Column: 1, Code: CodeParse, Message: message})
			}

			continue
		}

		sources = append(sources, Source{Doc: d, Team: in.Team})
	}

	if !schemaOK {
		sortDiagnostics(diags)
		errs, warns, infos := countDiagnostics(diags)

		return Result{
			Stages:      []string{StageSchema},
			Diagnostics: diags,
			Errors:      errs,
			Warnings:    warns,
			Infos:       infos,
			ExitCode:    1,
		}
	}

	sortDiagnostics(diags)

	stages := []string{StageSchema}

	// Validation inspects the supplied sources before trust is granted: Merge leaves an untrusted
	// repository document out, and validating nothing would report it valid. This local merge
	// neither grants trust nor changes which documents runtime evaluation accepts.
	mergeOpt := opt.Merge
	mergeOpt.RepoTrusted = true
	e := Merge(sources, mergeOpt)

	// stage records that a stage ran and appends its messages, sorted, after those of the
	// stages before it, so that the order of the stages is visible in Diagnostics.
	stage := func(name string, out []Diagnostic) {
		stages = append(stages, name)

		sortDiagnostics(out)

		diags = append(diags, out...)
	}

	stage(StageSemantic, Check(e, opt.Checks))
	stage(StageLint, Lint(e, opt))

	passed, failed := 0, 0

	var failures []Diagnostic

	for i, layer := range e.Layers {
		if layer.Layer == LayerBuiltin || len(layer.Doc.Tests) == 0 {
			continue
		}

		var base []Source

		for j, other := range e.Layers {
			if j != i && other.Layer != LayerBuiltin && rank(other.Layer) < rank(layer.Layer) {
				base = append(base, Source{Doc: other.Doc, Team: teamOf(other)})
			}
		}

		for _, res := range RunTests(Source{Doc: layer.Doc, Team: teamOf(layer)}, TestOptions{Builtin: opt.Builtin, Base: base}) {
			if res.Failure != nil {
				failed++

				failures = append(failures, *res.Failure)
			} else {
				passed++
			}
		}
	}

	stage(StageTests, failures)

	errs, warns, infos := countDiagnostics(diags)
	valid := errs == 0 && failed == 0
	exit := 0

	if !valid {
		exit = 1
	}

	return Result{
		Stages:      stages,
		SchemaOK:    true,
		Diagnostics: diags,
		Errors:      errs,
		Warnings:    warns,
		Infos:       infos,
		TestsPassed: passed,
		TestsFailed: failed,
		Valid:       valid,
		ExitCode:    exit,
	}
}

// teamOf returns the team name of a team layer, for RunTests' Base and under, recovered from
// its qualifier; empty for every other layer.
func teamOf(l EffectiveLayer) string {
	if l.Layer != LayerTeam {
		return ""
	}

	return strings.TrimSuffix(strings.TrimPrefix(l.Qualifier, "team:"), "/")
}

// sortDiagnostics orders diags by file and position, like Check and Merge.
func sortDiagnostics(diags []Diagnostic) {
	slices.SortStableFunc(diags, func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column),
			cmp.Compare(a.Code, b.Code), cmp.Compare(a.Message, b.Message))
	})
}

// countDiagnostics gives the number of error, warning and info messages of diags; a failed
// test (CodeTest) is neither, since Result counts it separately. A code that is not one of a
// warning or an info counts as an error, so that no message leaves a policy valid by its shape.
func countDiagnostics(diags []Diagnostic) (errs, warns, infos int) {
	for _, d := range diags {
		switch d.Code {
		case CodeTest:
		case CodeRegexMatcher, CodeAllInside, CodeNativeTool, CodeKindNever, CodeUnreachable,
			CodeShadowed, CodeConflict, CodeRouteTie, CodeTopOnly, CodeExpired, CodeNotEnrolled,
			CodeObserveUnattended, CodeDuplicateTitle, CodeApproversCLI:
			warns++
		case CodeSkipPrompt, CodeCompileNote:
			infos++
		default:
			errs++
		}
	}

	return errs, warns, infos
}
