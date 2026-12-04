// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ErrSelection is a rule selection that cannot be applied: a malformed glob,
// an unknown severity, or an include glob that selects no rule. It never
// carries the flag value (SEC-4).
var ErrSelection = errors.New("rules: invalid rule selection")

// ruleGlob is the rule_glob of secruna.scan-config/v1.
var ruleGlob = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,9}-[0-9*?]{1,5}$|^\*$`)

// reasonSkipped is the not_assessed reason of a rule that --skip-rule or
// rules.exclude removed (scan-engine §4.12).
const reasonSkipped = "rule_skipped"

// Selection is the rule selection of one run: the flags and the values of
// the scan configuration. A flag wins over the configuration
// (scan-engine §4.12).
type Selection struct {
	Rules        []string // --rule globs; replace ConfigInclude when given
	SkipRules    []string // --skip-rule globs; a union with ConfigExclude
	MinSeverity  string   // --min-severity; "" when not given
	Experimental bool     // --experimental

	ConfigInclude     []string // rules.include
	ConfigExclude     []string // rules.exclude
	ConfigMinSeverity string   // rules.min_severity; "" when absent
}

// Selected is the outcome of Select.
type Selected struct {
	Run         []*Rule  // the rules to run, in id order
	Skipped     []Record // one rule_skipped record per skipped rule, unit ""
	Deprecated  []string // ids of deprecated rules that run (warning)
	MinSeverity string   // the effective --min-severity
}

// Select applies a selection to a rule set. Rules with status experimental
// are left out without --experimental. A rule matching a skip or exclude
// glob does not run and yields one rule_skipped record; otherwise, when
// include globs are given, only matching rules run. Every include glob must
// select at least one rule, so that a mistyped id is an error and not an
// empty, clean result.
func Select(all []*Rule, s Selection) (Selected, error) {
	minSev, err := effectiveMinSeverity(s)
	if err != nil {
		return Selected{}, err
	}

	include := s.ConfigInclude
	if len(s.Rules) > 0 {
		include = s.Rules
	}

	exclude := slices.Concat(s.SkipRules, s.ConfigExclude)
	if err := checkGlobs(include, exclude); err != nil {
		return Selected{}, err
	}

	avail := make([]*Rule, 0, len(all))
	for _, r := range all {
		if r.Status != "experimental" || s.Experimental {
			avail = append(avail, r)
		}
	}

	slices.SortStableFunc(avail, func(a, b *Rule) int { return strings.Compare(a.ID, b.ID) })

	for _, g := range include {
		if !slices.ContainsFunc(avail, func(r *Rule) bool { return ruleGlobMatch(g, r.ID) }) {
			return Selected{}, fmt.Errorf("%w: an include glob selects no rule", ErrSelection)
		}
	}

	out := Selected{Run: []*Rule{}, MinSeverity: minSev}

	for _, r := range avail {
		switch {
		case matchAny(exclude, r.ID):
			out.Skipped = append(out.Skipped, Record{Rule: r.ID, Reason: reasonSkipped})
		case len(include) > 0 && !matchAny(include, r.ID):
		default:
			out.Run = append(out.Run, r)
			if r.Status == "deprecated" {
				out.Deprecated = append(out.Deprecated, r.ID)
			}
		}
	}

	return out, nil
}

// effectiveMinSeverity returns --min-severity, else rules.min_severity, else
// low; an unknown level is an error.
func effectiveMinSeverity(s Selection) (string, error) {
	level := "low"

	for _, v := range []string{s.ConfigMinSeverity, s.MinSeverity} {
		if v == "" {
			continue
		}

		if severityRank(v) < 0 {
			return "", fmt.Errorf("%w: unknown minimum severity", ErrSelection)
		}

		level = v
	}

	return level, nil
}

func checkGlobs(lists ...[]string) error {
	for _, list := range lists {
		for _, g := range list {
			if _, err := path.Match(g, ""); err != nil || !ruleGlob.MatchString(g) {
				return fmt.Errorf("%w: a rule glob is malformed", ErrSelection)
			}
		}
	}

	return nil
}

func ruleGlobMatch(glob, id string) bool {
	ok, err := path.Match(glob, id)
	return err == nil && ok
}

func matchAny(globs []string, id string) bool {
	return slices.ContainsFunc(globs, func(g string) bool { return ruleGlobMatch(g, id) })
}

// severityRank orders the severities from info (0) to critical (4); -1 for
// anything else.
func severityRank(s string) int {
	return slices.Index([]string{"info", "low", "medium", "high", "critical"}, s)
}

// ApplyMinSeverity returns the items whose severity is at or above minSev
// and the number hidden, for summary.hidden (scan-engine §5.6). An item
// with an unknown severity is never hidden, and an unknown minSev hides
// nothing: what cannot be ranked is shown.
func ApplyMinSeverity[T any](items []T, minSev string, severity func(T) string) ([]T, int) {
	limit := severityRank(minSev)
	kept := make([]T, 0, len(items))
	hidden := 0

	for _, it := range items {
		if r := severityRank(severity(it)); r >= 0 && r < limit {
			hidden++
			continue
		}

		kept = append(kept, it)
	}

	return kept, hidden
}
