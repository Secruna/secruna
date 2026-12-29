// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// maxExamples is the number of example summaries per difference (guard-runtime §13.4 step 4).
const maxExamples = 5

// Outcome is the decision and the deciding rule of one evaluation. The caller words the decision,
// "would block" for one that is only observed, for example; two different words are a difference.
type Outcome struct {
	Decision string
	RuleID   string
}

// Standard is the standard-detail content of a decision record (guard-runtime §8.4), from the
// hashed part or from local. CWD, RepoRoot and Paths are the absolute forms of local.paths_abs
// where the record keeps them, otherwise the hashed forms.
type Standard struct {
	Summary       string
	Truncated     bool
	CWD, RepoRoot string
	Paths         []string
	// PathsUnresolved is true when the call named a path that could not be resolved.
	PathsUnresolved bool
	Hosts           []string
	ArgKeys         []string
}

// StandardOf returns the standard-detail members of a decision record; ok is false for a record
// at minimal detail, or with no detail stated, which replay cannot reconstruct (§13.4 step 1).
func StandardOf(e schema.Event) (s Standard, ok bool) {
	hashed := e.Detail == "standard"
	local := e.Local != nil && (e.Local.Level == "standard" || e.Local.Level == "full")
	if !hashed && !local {
		return Standard{}, false
	}
	if hashed {
		s = Standard{Summary: e.Summary, Truncated: e.SummaryTruncated != nil && *e.SummaryTruncated, CWD: e.CWD, Paths: e.Paths, Hosts: e.Hosts}
		s.PathsUnresolved = positive(e.PathsUnresolved)
		if e.Repo != nil {
			s.RepoRoot = e.Repo.Root
		}
		if e.MCP != nil {
			s.ArgKeys = e.MCP.ArgKeys
		}
	}
	if l := e.Local; local {
		s.Summary, s.Truncated = cmp.Or(s.Summary, l.Summary), s.Truncated || (l.SummaryTruncated != nil && *l.SummaryTruncated)
		s.CWD, s.RepoRoot = cmp.Or(s.CWD, l.CWD), cmp.Or(s.RepoRoot, l.RepoRoot)
		s.PathsUnresolved = s.PathsUnresolved || positive(l.PathsUnresolved)
		s.Paths, s.Hosts, s.ArgKeys = orList(s.Paths, l.Paths), orList(s.Hosts, l.Hosts), orList(s.ArgKeys, l.ArgKeys)
	}
	if a := e.Local; a != nil && a.PathsAbs != nil {
		s.CWD, s.RepoRoot = cmp.Or(a.PathsAbs.CWD, s.CWD), cmp.Or(a.PathsAbs.RepoRoot, s.RepoRoot)
		s.Paths = orList(a.PathsAbs.Paths, s.Paths)
	}
	return s, true
}

// positive reports whether the count n is present and not zero.
func positive(n *int) bool { return n != nil && *n != 0 }

// orList returns a unless it is empty, then b.
func orList(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

// Evaluator evaluates one replayable record under the current and the new policy; approximate
// is true where the reconstruction lacks what a rule needs (§13.4 step 2).
type Evaluator func(e schema.Event, s Standard) (current, next Outcome, approximate bool, err error)

// ReplayOptions select the period of a replay and say how the records are evaluated.
type ReplayOptions struct {
	Since, Until time.Time
	// Basis states in the header what the new policy was merged with (§13.4 step 3).
	Basis    string
	Evaluate Evaluator
}

// ReplayGroup is one difference: the records whose decision changed from Old to New, decided under
// the new policy by Rule.
type ReplayGroup struct {
	Old         string
	New         string
	Rule        string
	N           int
	Approximate int
	Examples    []string
}

// ReplayResult is the result of secruna guard replay (guard-runtime §13.4).
type ReplayResult struct {
	Since, Until, Basis string
	// Decisions counts the guard.decision records of the period; each is replayed, not replayable
	// (minimal detail) or not evaluated (the reconstruction or an evaluation failed).
	Decisions, Replayed, NotReplayable, NotEvaluated int
	Unreadable, Changed, Approximate                 int
	Groups                                           []ReplayGroup
}

var errNoEvaluator = errors.New("report: no evaluator")

// Replay re-evaluates the decision records of the period; unreadable is the number of lines that
// could not be read. A record whose time does not parse counts as unreadable; a record that
// cannot be evaluated counts as not evaluated, never as unchanged.
func Replay(events []schema.Event, unreadable int, o ReplayOptions) ReplayResult {
	r := ReplayResult{Since: o.Since.UTC().Format(dayLayout), Until: o.Until.UTC().Format(dayLayout), Basis: o.Basis, Unreadable: unreadable}
	groups := map[[3]string]*ReplayGroup{}
	for _, e := range events {
		if e.Type != "guard.decision" {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, e.TS)
		if err != nil {
			r.Unreadable++
			continue
		}
		if ts.Before(o.Since) || !ts.Before(o.Until) {
			continue
		}
		r.Decisions++
		s, ok := StandardOf(e)
		if !ok {
			r.NotReplayable++
			continue
		}
		current, next, approximate, err := Outcome{}, Outcome{}, false, errNoEvaluator
		if o.Evaluate != nil {
			current, next, approximate, err = o.Evaluate(e, s)
		}
		if err != nil || current.Decision == "" || next.Decision == "" {
			r.NotEvaluated++
			continue
		}
		r.Replayed++
		if approximate {
			r.Approximate++
		}
		if current.Decision == next.Decision {
			continue
		}
		r.Changed++
		k := [3]string{current.Decision, next.Decision, next.RuleID}
		g := groups[k]
		if g == nil {
			g = &ReplayGroup{Old: k[0], New: k[1], Rule: k[2], Examples: []string{}}
			groups[k] = g
		}
		g.N++
		if approximate {
			g.Approximate++
		}
		if ex := Display(cmp.Or(s.Summary, e.Kind)); len(g.Examples) < maxExamples && !slices.Contains(g.Examples, ex) {
			g.Examples = append(g.Examples, ex)
		}
	}
	r.Groups = make([]ReplayGroup, 0, len(groups))
	for _, g := range groups {
		r.Groups = append(r.Groups, *g)
	}
	slices.SortFunc(r.Groups, func(a, b ReplayGroup) int {
		return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Old, b.Old), cmp.Compare(a.New, b.New), cmp.Compare(a.Rule, b.Rule))
	})
	return r
}

// Text renders the result: a header with the period and the basis, the differences grouped by
// (current decision → new decision, rule) with up to five example summaries, and a totals line.
func (r ReplayResult) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Guard replay · %s → %s · %s\n", r.Since, r.Until, Display(r.Basis))
	fmt.Fprintf(&b, "Decisions %d · replayed %d · not replayable (minimal detail) %d · not evaluated %d\n\n",
		r.Decisions, r.Replayed, r.NotReplayable, r.NotEvaluated)
	if len(r.Groups) == 0 {
		b.WriteString("No decision changes.\n")
	} else {
		fmt.Fprintf(&b, "%-28s%7s   %s\n", "current → new", "count", "rule")
	}
	for _, g := range r.Groups {
		approx := ""
		if g.Approximate > 0 {
			approx = fmt.Sprintf(" (%d approximate)", g.Approximate)
		}
		fmt.Fprintf(&b, "  %-26s%7d   %s%s\n", Display(g.Old)+" → "+Display(g.New), g.N, Display(g.Rule), approx)
		for _, ex := range g.Examples {
			fmt.Fprintf(&b, "      %s\n", ex)
		}
	}
	fmt.Fprintf(&b, "\nTotals: %d replayed · %d changed · %d unchanged · %d approximate · %d not replayable (minimal detail) · %d not evaluated · %d unreadable\n",
		r.Replayed, r.Changed, r.Replayed-r.Changed, r.Approximate, r.NotReplayable, r.NotEvaluated, r.Unreadable)
	return b.String()
}
