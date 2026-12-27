// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/secruna/secruna/internal/scan/rules"
)

// ErrSeverity is the error of a severity, confidence, modifier,
// managed_scope or combined_with entry that the rule format does not allow,
// of a rule with severity cases scored without a when evaluator, or of an
// evidence field with the reserved name severity_modifiers. Score
// and Combine return no finding with it: the finding (for Combine, every
// finding of the unit) has no severity, so the caller must not report it,
// and must not report the rule as clean either.
var ErrSeverity = errors.New("engine: severity input is not valid")

// noteManaged is the note of the managed_scope step (scan-engine §4.6).
const noteManaged = "set by your organisation"

// evidenceModifiers is the evidence field that Score and Combine write; a rule
// or detector must not use its name.
const evidenceModifiers = "severity_modifiers"

// severities returns the severity levels in ascending order
// (scan-engine §4.6).
func severities() []string { return []string{"info", "low", "medium", "high", "critical"} }

// confidences returns the confidence levels in ascending order
// (scan-engine §4.7).
func confidences() []string { return []string{"low", "medium", "high"} }

// Modifier is one entry of evidence.severity_modifiers (scan-engine §4.6,
// §5.2): the step that changed the severity, from which level to which. From
// equals To in one case only: the managed_scope step of a finding that already
// was info, whose entry carries the note.
type Modifier struct {
	Modifier string `json:"modifier"`
	From     string `json:"from"`
	To       string `json:"to"`
	Note     string `json:"note,omitempty"`
}

// Group places a finding in the combined_with groups that its unit, file
// and client do not determine (scan-engine §4.6 step 5): the server name,
// the workflow path, the job id and the step index. An empty member is not
// known, and a finding is in no group that needs it.
type Group struct {
	Server, Workflow, Job, Step string
}

// Input is one finding built by Build with what its severity needs.
type Input struct {
	// Finding is the finding of the hit; its severity and confidence are
	// replaced, the evidence map is copied, not changed.
	Finding Finding
	// Rule is the rule of the finding.
	Rule *rules.Rule
	// When evaluates the when of a severity case in the context of the
	// hit (rules.PlanHit.When). Nil is ErrSeverity when the rule has
	// severity cases: a missing evaluator is a wiring error, not a U.
	When func(*rules.Condition) rules.Tri
	// DetectorConfidence is the confidence a detector returned for the hit;
	// "" when none. It only lowers (scan-engine §4.7).
	DetectorConfidence string
	// Fallback is true when the subject came from a shell-parse fallback.
	Fallback bool
	// Group is the group of the finding for combined_with.
	Group Group
}

// Scored is a finding after steps 1 to 4 of scan-engine §4.6, with what
// step 5 (Combine) needs.
type Scored struct {
	Finding Finding
	rule    *rules.Rule
	group   Group
	// pinned is true when the finding is info because of the managed scope
	// step; combined_with never raises it.
	pinned bool
}

// Score computes the severity and confidence of one finding with steps 1 to
// 4 of scan-engine §4.6 and with §4.7: the default, the first case whose
// when is T, the standard modifiers git_tracked then user_scope, and the
// managed scope; the confidence of the rule or a case, lowered by the
// detector and capped at medium for a parse-fallback subject. Every change
// of severity is appended to evidence.severity_modifiers, and so is the
// managed scope step when the severity already was info. A level, modifier or
// managed_scope the rule format does not allow, cases without When, or an
// evidence field that already has the name severity_modifiers is ErrSeverity.
func Score(in Input) (Scored, error) {
	r := in.Rule
	if r == nil {
		return Scored{}, fmt.Errorf("%w: no rule", ErrSeverity)
	}
	f := in.Finding
	_, declared := r.Report.Evidence[evidenceModifiers]
	if _, used := f.Evidence[evidenceModifiers]; declared || used {
		return Scored{}, fmt.Errorf("%w: rule %s: evidence field %s is reserved", ErrSeverity, r.ID, evidenceModifiers)
	}
	sev, conf := r.Severity.Default, r.Confidence
	if !slices.Contains(severities(), sev) || !slices.Contains(confidences(), conf) {
		return Scored{}, fmt.Errorf("%w: rule %s: default level", ErrSeverity, r.ID)
	}
	mods := []Modifier{}
	set := func(name, to, note string) {
		if to != sev {
			mods = append(mods, Modifier{Modifier: name, From: sev, To: to, Note: note})
		}
		sev = to
	}

	// Step 2: cases in file order. A when that is U or F does not apply.
	if len(r.Severity.Cases) > 0 && in.When == nil {
		return Scored{}, fmt.Errorf("%w: rule %s: severity cases without a when evaluator", ErrSeverity, r.ID)
	}
	sevSet, confSet := false, false
	for i := range r.Severity.Cases {
		c := &r.Severity.Cases[i]
		if (c.Severity != "" && !slices.Contains(severities(), c.Severity)) || (c.Confidence != "" && !slices.Contains(confidences(), c.Confidence)) {
			return Scored{}, fmt.Errorf("%w: rule %s: case level", ErrSeverity, r.ID)
		}
		if (sevSet || c.Severity == "") && (confSet || c.Confidence == "") {
			continue
		}
		if in.When(&c.When) != rules.True {
			continue
		}
		if c.Severity != "" && !sevSet {
			note := ""
			if c.Note != nil {
				note = *c.Note
			}
			set("case:"+c.ID, c.Severity, note)
			sevSet = true
		}
		if c.Confidence != "" && !confSet {
			conf, confSet = c.Confidence, true
		}
	}

	// Step 3: standard modifiers, always git_tracked before user_scope.
	for _, m := range r.Severity.Modifiers {
		if m != "git_tracked" && m != "user_scope" {
			return Scored{}, fmt.Errorf("%w: rule %s: modifier", ErrSeverity, r.ID)
		}
	}
	rank := slices.Index(severities(), sev)
	if slices.Contains(r.Severity.Modifiers, "git_tracked") && (f.Scope == "project" || f.Scope == "local") && f.GitTracked != nil && *f.GitTracked {
		set("git_tracked", severities()[min(rank+1, len(severities())-1)], "")
	}
	rank = slices.Index(severities(), sev)
	if slices.Contains(r.Severity.Modifiers, "user_scope") && f.Scope == "user" && rank > 1 {
		set("user_scope", severities()[rank-1], "")
	}

	// Step 4: managed scope. The note is recorded also when the severity
	// already was info, so that the finding always carries it.
	pinned := false
	switch r.Severity.ManagedScope {
	case "", "info":
		if f.Scope == "managed" {
			mods = append(mods, Modifier{Modifier: "managed_scope", From: sev, To: "info", Note: noteManaged})
			sev, pinned = "info", true
		}
	case "keep":
	default:
		return Scored{}, fmt.Errorf("%w: rule %s: managed_scope", ErrSeverity, r.ID)
	}

	// Confidence (§4.7): a detector only lowers; a fallback caps at medium.
	if d := in.DetectorConfidence; d != "" {
		if !slices.Contains(confidences(), d) {
			return Scored{}, fmt.Errorf("%w: rule %s: detector confidence", ErrSeverity, r.ID)
		}
		if slices.Index(confidences(), d) < slices.Index(confidences(), conf) {
			conf = d
		}
	}
	if in.Fallback && conf == "high" {
		conf = "medium"
	}

	f.Severity, f.Confidence = sev, conf
	f.Evidence = maps.Clone(f.Evidence)
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence[evidenceModifiers] = mods
	return Scored{Finding: f, rule: r, group: in.Group, pinned: pinned}, nil
}
