// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// relationCombined is the relation of related[] that combined_with adds.
const relationCombined = "combined_with"

// Related is one entry of related[] (scan-engine §5.1): a cross-reference
// to another finding by rule id and fingerprint.
type Related struct {
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint"`
	Relation    string `json:"relation"`
}

// Final is a finding with its final severity and confidence and its
// related[] (scan-engine §4.6 step 5).
type Final struct {
	Finding

	Related []Related `json:"related,omitempty"`
}

// Combine runs step 5 of scan-engine §4.6 over the scored findings of
// all rules of one unit and returns them in the same order. For each entry
// {rule: B, within: W} of a finding's rule, in file order, the finding is
// raised when a finding of B is in the same group W; the test reads only the
// findings of steps 1 to 4, so the result does not depend on the order of
// the input and never chains. A finding that is info because of the managed
// scope is not raised. Both findings get a related[] entry for each other,
// whether or not B declares the reverse entry. An entry that has both or
// neither of severity and raise, a level that is not a severity or an
// unknown within is ErrSeverity.
func Combine(fs []Scored) ([]Final, error) {
	related := make([][]Related, len(fs))
	out := make([]Final, len(fs))
	byRule := map[string][]int{} // positions in fs, ascending
	for i, f := range fs {
		byRule[f.Finding.RuleID] = append(byRule[f.Finding.RuleID], i)
	}
	for i, f := range fs {
		out[i] = Final{Finding: f.Finding}
		if f.rule == nil {
			return nil, fmt.Errorf("%w: finding was not scored", ErrSeverity)
		}
		sev := f.Finding.Severity
		var mods []Modifier
		for _, cw := range f.rule.Severity.CombinedWith {
			if (cw.Severity == "") == (cw.Raise == 0) || (cw.Severity != "" && !slices.Contains(severities(), cw.Severity)) || cw.Raise < 0 || cw.Raise > 2 {
				return nil, fmt.Errorf("%w: rule %s: combined_with entry", ErrSeverity, f.rule.ID)
			}
			key, err := groupKey(f, cw.Within)
			if err != nil {
				return nil, fmt.Errorf("%w: rule %s", err, f.rule.ID)
			}
			found := false
			for _, j := range byRule[cw.Rule] {
				if j == i {
					continue
				}
				g := fs[j]
				if cw.Rule == "SCN-701" && collectingRule(f.Finding.RuleID) {
					// SCN-701 is tied to the actual executable entry, including
					// a followed script in another file, never its neighbours.
					if !sameCommand(f.Finding, g.Finding) {
						continue
					}
				} else if k, err := groupKey(g, cw.Within); err != nil || key == "" || k != key {
					continue
				}
				found = true
				related[i] = append(related[i], Related{RuleID: g.Finding.RuleID, Fingerprint: g.Finding.Fingerprint, Relation: relationCombined})
				related[j] = append(related[j], Related{RuleID: f.Finding.RuleID, Fingerprint: f.Finding.Fingerprint, Relation: relationCombined})
			}
			if !found || f.pinned {
				continue
			}
			to := sev
			if cw.Raise > 0 {
				to = severities()[min(slices.Index(severities(), sev)+cw.Raise, len(severities())-1)]
			} else if slices.Index(severities(), cw.Severity) > slices.Index(severities(), sev) {
				to = cw.Severity
			}
			if to != sev {
				note := ""
				if cw.Note != nil {
					note = *cw.Note
				}
				mods = append(mods, Modifier{Modifier: "combined_with:" + cw.Rule, From: sev, To: to, Note: note})
				sev = to
			}
		}
		if len(mods) > 0 {
			out[i].Severity = sev
			out[i].Evidence = maps.Clone(out[i].Evidence)
			prev, _ := out[i].Evidence[evidenceModifiers].([]Modifier)
			out[i].Evidence[evidenceModifiers] = append(slices.Clone(prev), mods...)
		}
	}
	linkCommandSources(fs, out, related)
	for i := range out {
		r := related[i]
		slices.SortFunc(r, func(a, b Related) int {
			return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Fingerprint, b.Fingerprint), cmp.Compare(a.Relation, b.Relation))
		})
		out[i].Related = slices.Compact(r)
	}
	return out, nil
}

// groupKey returns the key of the group within of a finding
// (scan-engine §4.6 step 5), or "" when a member it needs is not known.
// A within the rule format does not have is ErrSeverity.
func groupKey(f Scored, within string) (string, error) {
	var parts []string
	switch within {
	case "unit":
		parts = []string{f.Finding.Unit}
	case "file":
		parts = []string{f.Finding.Unit, f.Finding.Location.Path}
	case "server":
		parts = []string{f.Finding.Unit, f.Finding.Client, f.group.Server}
	case "workflow":
		parts = []string{f.Finding.Unit, f.group.Workflow}
	case "job":
		parts = []string{f.Finding.Unit, f.group.Workflow, f.group.Job}
	case "step":
		parts = []string{f.Finding.Unit, f.group.Workflow, f.group.Job, f.group.Step}
	default:
		return "", fmt.Errorf("%w: combined_with within", ErrSeverity)
	}
	if slices.Contains(parts, "") {
		return "", nil
	}
	return strings.Join(parts, "\x00"), nil
}

// CountsForFailOn reports counts_for_fail_on of a finding for the --fail-on
// level failOn (scan-engine §4.7, §5.1): never for confidence low
// (NFR-1.2) or --fail-on none; otherwise when the severity is at least
// failOn. A severity, confidence or failOn that is not a level counts, so
// that an unknown value cannot turn a failing scan into a passing one.
// Suppressed and baselined findings are the caller's concern. The field
// counts_for_fail_on of the result (schema.Finding.CountsForFailOn) is set
// by the command after the --fail-on level is known (internal/cli).
func CountsForFailOn(f Final, failOn string) bool {
	if f.Confidence == "low" || failOn == "none" {
		return false
	}
	s, t := slices.Index(severities(), f.Severity), slices.Index(severities(), failOn)
	if s < 0 || t < 0 || !slices.Contains(confidences(), f.Confidence) {
		return true
	}
	return s >= t
}
