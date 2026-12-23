// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// RunUnit is one unit of a run: its id, its model, the facts for requires
// and the environment of its rules.
type RunUnit struct {
	ID    string
	Unit  Unit
	Facts Facts
	Env   Env
}

// RawHit is one hit of one rule in one unit, before aggregation and
// severity.
type RawHit struct {
	Rule string
	Unit string
	PlanHit
}

// Record is one not_assessed record (scan-engine §4.5). Path is "" when
// the whole rule was not run in the unit.
type Record struct {
	Rule   string
	Unit   string
	Path   string
	Reason string
}

// Output is the raw result of a run: hits and records in unit-id order, then
// rule-id order; hits of one rule in evaluation order, records by path.
type Output struct {
	Diagnostics []Diagnostic
	Hits        []RawHit
	NotAssessed []Record
}

// Runner runs a rule set that passed every load-time check. The only way to
// make one is NewRunner, so a rule that fails a check is never run and never
// skipped: the whole set is refused.
type Runner struct {
	plans []*Plan // in rule-id order
}

var (
	errNoRunner      = errors.New("rules: no validated rule set")
	errDuplicateUnit = errors.New("rules: two units have the same id")
)

// NewRunner loads the rules of fsys (nil: the built-in rules) with
// LoadPlans. Any error returns no runner.
func NewRunner(fsys fs.FS, reg Registry) (*Runner, error) {
	plans, err := LoadPlans(fsys, reg)
	if err != nil {
		return nil, err
	}
	return &Runner{plans: plans}, nil
}

// reasons lists the supported not_assessed reasons of scan-engine §4.5.
// records and Facts.unmet use this order as a deterministic tie-break when
// one record has several reasons. This tie-break is an implementation choice;
// §4.5 specifies no precedence.
func reasons() []string {
	return []string{
		"input_unparsed", "git_state_unknown", "requires_flag", "requires_permission", "scope_not_scanned",
		"unsupported_in_mode", "tree_truncated", "detector_error", "rule_limit_exceeded",
		"introspection_unavailable", "rule_skipped",
	}
}

// reasonRank is the position of a reason in reasons(). A reason outside the
// list, "" included, has the rank of rule_skipped, the last of the list.
func reasonRank(reason string) int {
	list := reasons()
	if i := slices.Index(list, reason); i >= 0 {
		return i
	}
	return slices.Index(list, reasonUnsupported)
}

// Run runs every rule over every unit (scan-engine §1.2): units in
// parallel on at most min(GOMAXPROCS, 8) workers, the rules of one unit
// sequentially in rule-id order. A rule whose requires is not met is one
// record and is not evaluated. A cancelled context makes every rule not yet
// run rule_skipped. The output does not depend on the order of units or on
// scheduling. Two units with one id are an error.
func (r *Runner) Run(ctx context.Context, units []RunUnit) (Output, error) {
	if r == nil {
		return Output{}, errNoRunner
	}
	sorted := slices.Clone(units)
	slices.SortStableFunc(sorted, func(a, b RunUnit) int { return strings.Compare(a.ID, b.ID) })
	for i := 1; i < len(sorted); i++ {
		if sorted[i].ID == sorted[i-1].ID {
			return Output{}, errDuplicateUnit
		}
	}
	results := make([]Output, len(sorted))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8, max(len(sorted), 1)) {
		wg.Go(func() {
			for i := range next {
				results[i] = r.runUnit(ctx, sorted[i])
			}
		})
	}
	for i := range sorted {
		next <- i
	}
	close(next)
	wg.Wait()
	var out Output
	for _, res := range results {
		out.Hits = append(out.Hits, res.Hits...)
		out.Diagnostics = append(out.Diagnostics, res.Diagnostics...)
		out.NotAssessed = append(out.NotAssessed, res.NotAssessed...)
	}
	return out, nil
}

// runUnit runs the rules of one unit in rule-id order.
func (r *Runner) runUnit(ctx context.Context, u RunUnit) Output {
	var out Output
	u.Unit.ID = u.ID
	for _, p := range r.plans {
		id := p.Rule.ID
		if ctx.Err() != nil {
			out.NotAssessed = append(out.NotAssessed, Record{Rule: id, Unit: u.ID, Reason: reasonUnsupported})
			continue
		}
		if reason := u.Facts.unmet(p.Rule.Requires); reason != "" {
			out.NotAssessed = append(out.NotAssessed, Record{Rule: id, Unit: u.ID, Reason: reason})
			continue
		}
		res := p.EvaluateContext(ctx, u.Unit, u.Env)
		out.Diagnostics = append(out.Diagnostics, res.Diagnostics...)
		for _, h := range res.Hits {
			out.Hits = append(out.Hits, RawHit{Rule: id, Unit: u.ID, PlanHit: h})
		}
		out.NotAssessed = append(out.NotAssessed, records(id, u.ID, res.NotAssessed)...)
	}
	return out
}

// records makes one record per path of the rule in the unit, sorted by
// path. Of several reasons for one path the first of reasons() wins. A
// reason outside the list, "" included, is rule_skipped, the last of the
// list, so it is still a record but never hides a real reason of the path.
func records(rule, unit string, nas []NotAssessed) []Record {
	list := reasons()
	byPath := map[string]int{}
	for _, na := range nas {
		rank := reasonRank(na.Reason)
		if old, seen := byPath[na.Path]; !seen || rank < old {
			byPath[na.Path] = rank
		}
	}
	out := make([]Record, 0, len(byPath))
	for path, rank := range byPath {
		out = append(out, Record{Rule: rule, Unit: unit, Path: path, Reason: list[rank]})
	}
	slices.SortFunc(out, func(a, b Record) int { return strings.Compare(a.Path, b.Path) })
	return out
}
