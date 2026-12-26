// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"runtime/debug"
	"slices"
	"time"
)

// The guards of scan-engine §3.2: the soft memory limit of the process, the
// wall-time budget of one file and the model-node limit of one unit. Each
// ends in a diagnostic and an unparsed file, never in a partial model. A
// parser panic is recovered; a stack overflow from unbounded recursion is
// fatal and cannot be, so the parsers' own depth limits must prevent it.
//
// The scan engine calls SetMemoryLimit only. It does not run its parsers
// through Guard or count nodes with UnitBudget yet: there, the wall-time limit
// is the context deadline that the parsers check themselves.

// SetMemoryLimit sets the soft memory limit of the process to
// MemoryLimitBytes (§3.2). The scan calls it once, at its start; the setting
// is process-wide.
func SetMemoryLimit() { debug.SetMemoryLimit(MemoryLimitBytes) }

// unparsedCodes are the diagnostics of the §3.2 limits and of the read
// refusals that are not of class error: a file that has one is not assessed.
// value_truncated is not among them: §3.2 keeps a truncated string, marked,
// and the operators answer not assessed on it.
func unparsedCodes() []Code {
	return []Code{CodeFileTooLarge, CodeBinaryFile, CodeInvalidUTF8, CodeLineTooLong}
}

// leavesUnparsed reports whether a file with the diagnostic counts as
// unparsed: every diagnostic of class error and the limits above.
func leavesUnparsed(d Diagnostic) bool {
	return d.Class == ClassError || slices.Contains(unparsedCodes(), d.Code)
}

// Guard runs one parser on one file under the guards of §3.2 and returns
// either the parser's tree or no tree:
//
//   - the parser runs in its own goroutine with a context that ends after
//     ParseWallTime; Guard returns when the parser does or when that
//     context ends, whichever is first. When the budget has ended, any
//     result is dropped and the one diagnostic is parse_timeout; an ended
//     caller context instead yields parse_error with message "parse
//     canceled";
//   - a parser that panics or returns no tree without a refusal diagnostic
//     yields no tree and parse_error;
//   - a tree that comes with a diagnostic of class error, or with
//     file_too_large, binary_file, invalid_utf8 or line_too_long (a cut
//     line), is dropped, so that the rules of the file are not assessed
//     instead of run on a part of it.
//
// A parser that never reads its context is not stopped: the scan goes on
// after the budget, while the parser's goroutine runs to its end in the
// background and its result is discarded. Its work is bounded by the size
// limit and the pre-scan, not by Guard.
func Guard[T any](ctx context.Context, in Input, parser func(context.Context, Input) (*T, []Diagnostic)) (*T, []Diagnostic) {
	return guardWithin(ctx, ParseWallTime, in, parser)
}

// guardWithin is Guard with the wall-time budget as a parameter, so that a
// test can let the budget end without waiting on the clock.
func guardWithin[T any](ctx context.Context, budget time.Duration, in Input, parser func(context.Context, Input) (*T, []Diagnostic)) (doc *T, diags []Diagnostic) {
	at := Location{Unit: in.Unit, Path: in.Path}

	pctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	type result struct {
		doc   *T
		diags []Diagnostic
	}

	// Buffered, so that a parser that returns after Guard has left does not
	// block for ever.
	done := make(chan result, 1)

	go func() {
		defer func() {
			if recover() != nil {
				// The panic value may quote the input; it is not reported.
				done <- result{diags: []Diagnostic{NewDiagnostic(CodeParseError, at, "parser failed")}}
			}
		}()

		d, ds := parser(pctx, in)
		done <- result{d, ds}
	}()

	select {
	case r := <-done:
		doc, diags = r.doc, r.diags
	case <-pctx.Done():
	}

	if ctx.Err() != nil {
		return nil, []Diagnostic{NewDiagnostic(CodeParseError, at, "parse canceled")}
	}

	if pctx.Err() != nil {
		return nil, []Diagnostic{NewDiagnostic(CodeParseTimeout, at, "parse wall-time budget exceeded")}
	}

	if slices.ContainsFunc(diags, leavesUnparsed) {
		return nil, diags
	}

	if doc == nil {
		diags = append(diags, NewDiagnostic(CodeParseError, at, "parser returned no document"))
	}

	return doc, diags
}

// UnitBudget counts the model nodes of one unit against MaxModelNodes
// (§3.2). It counts model nodes, not the values nested in them: those are
// bounded per file by the member, element, YAML node and depth limits. The
// zero value is an empty budget; it is used by one goroutine.
type UnitBudget struct {
	nodes    int
	exceeded bool
}

// Admit passes the output of one file's model producer through the budget.
// Within the limit it returns p unchanged. The file whose nodes would cross
// the limit, and every later file of the unit, keeps its diagnostics and
// loses its nodes: it is recorded as unparsed with the kinds of the dropped
// nodes, so that the rules on them are not assessed. model_limit_exceeded
// is emitted once, at the file that crossed the limit.
func (b *UnitBudget) Admit(at Location, p Produced) Produced {
	if !b.exceeded && b.nodes+len(p.Nodes) <= MaxModelNodes {
		b.nodes += len(p.Nodes)
		return p
	}

	out := Produced{Diagnostics: slices.Clone(p.Diagnostics), Unparsed: slices.Clone(p.Unparsed)}

	if !b.exceeded {
		b.exceeded = true
		out.Diagnostics = append(out.Diagnostics, NewDiagnostic(CodeModelLimitExceeded, at, "limit: model_nodes"))
	}

	var kinds []string

	for _, n := range p.Nodes {
		if !slices.Contains(kinds, n.Kind) {
			kinds = append(kinds, n.Kind)
		}
	}

	if len(kinds) > 0 {
		slices.Sort(kinds)
		out.Unparsed = append(out.Unparsed, Unparsed{Unit: at.Unit, Path: at.Path, Kinds: kinds})
	}

	return out
}
