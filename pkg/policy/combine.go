// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"slices"

	"github.com/secruna/secruna/pkg/action"
)

// The statuses of matched_rules (A.7).
const (
	statusApplied  = "applied"
	statusShadowed = "shadowed"
	statusRelaxed  = "relaxed"
	statusRejected = "rejected_relaxation"
	statusObserved = "observe_only"
)

// element is one matching element of step 1 of A.5.3: a rule, an exception or the implicit
// registry rule. combine writes status and relaxedBy; an element without status is in C.
type element struct {
	id        string // the qualified id
	layer     Layer
	then      Then
	reason    string
	mode      Mode   // EffMode
	final     bool   // final: true, and every builtin rule
	relaxes   string // the unqualified id of the rule it relaxes
	exception string // the id of an exception
	leaves    int    // the matcher conditions of its when, for the tie-break
	status    string
	relaxedBy string
}

// outcome is the decision of one pass with the element or the default that made it.
type outcome struct {
	then        Then
	rule        string
	reason      string
	mode        Mode
	defaultUsed string
	exception   string
}

// fromDefault is the outcome of a default; its mode is the policy mode (A.5.3, EffMode).
func (p *Policy) fromDefault(d DefaultDecision) outcome {
	return outcome{then: d.Then, rule: d.Rule, reason: defaultReason(d.Key), mode: p.mode(), defaultUsed: d.Key}
}

// target finds the rule that x relaxes: the rule with that id in the nearest layer above the
// layer of x (A.3). It returns the qualified id and the rule.
func (p *Policy) target(x *element, unattended bool) (string, Rule, bool) {
	for _, l := range slices.Backward(p.Effective.Layers) {
		if rank(l.Layer) >= rank(x.layer) {
			continue
		}

		candidates := l.Doc.Rules
		if unattended && l.Doc.Unattended != nil {
			candidates = slices.Concat(candidates, l.Doc.Unattended.Rules)
		}

		for _, r := range candidates {
			if r.ID == x.relaxes {
				r.Final = r.Final || l.Layer == LayerBuiltin

				return l.Qualifier + r.ID, r, true
			}
		}
	}

	return "", Rule{}, false
}

// before is the order of Strictest (A.5.3): the stricter element; among equals the higher
// layer, then more matcher conditions, then the lexically smaller qualified id.
func before(x, y *element) bool {
	return cmp.Or(
		cmp.Compare(strictness(y.then), strictness(x.then)),
		cmp.Compare(rank(x.layer), rank(y.layer)),
		cmp.Compare(y.leaves, x.leaves),
		cmp.Compare(x.id, y.id)) < 0
}

// combine runs the steps 2 to 5 of A.5.3 over the matching elements m, which are ordered by
// layer and id, and writes the status of each. With defaults the default of the action
// decides when no element is left, and it is the floor of step 5; without defaults and
// without an element there is no decision.
func (p *Policy) combine(m []element, a *action.Action, defaults bool) (outcome, bool) {
	e := p.Effective

	// Step 2: a final rule binds the layers below it.
	final := ranks
	for _, x := range m {
		if x.final {
			final = min(final, rank(x.layer))
		}
	}

	for i := range m {
		if rank(m[i].layer) > final {
			m[i].status = statusShadowed
		}
	}

	// Step 3: relaxations, the lowest layer first.
	relaxed := false

	for i := len(m) - 1; i >= 0; i-- {
		x := &m[i]
		if x.relaxes == "" || x.status != "" {
			continue
		}

		id, t, found := p.target(x, a == nil || a.Session.Mode != "interactive")
		if !found || t.Final || !slices.Contains(t.RelaxableBy, x.layer) || strictness(x.then) >= strictness(t.Then) {
			x.status = statusRejected

			continue
		}

		if j := slices.IndexFunc(m, func(y element) bool { return y.id == id && y.status == "" }); j >= 0 {
			m[j].status, m[j].relaxedBy, relaxed = statusRelaxed, x.id, true
		}
	}

	// Step 4: the strictest of what remains.
	var c, highest *element

	for i := range m {
		x := &m[i]
		if x.status != "" {
			continue
		}

		if c == nil || before(x, c) {
			c = x
		}

		if highest == nil {
			highest = x
		}
	}

	if c == nil {
		if !defaults {
			return outcome{}, false
		}

		return p.fromDefault(e.Default(a, LayerUser, p.builtin)), true
	}

	// Step 5: a lower layer cannot go below the default that the layers above it apply.
	if defaults && !relaxed && rank(highest.layer) > max(rank(e.Top), 0) {
		if floor := e.DefaultAbove(a, highest.layer, p.builtin); strictness(floor.Then) > strictness(c.then) {
			for i := range m {
				if m[i].status == "" {
					m[i].status = statusRejected
				}
			}

			return p.fromDefault(floor), true
		}
	}

	// The rest of C did not decide: an element that is less strict than a matching element
	// of a higher layer tried to relax it without permission (A.5.5), any other is shadowed.
	remaining := slices.Clone(m)
	for i := range m {
		x := &m[i]

		switch {
		case x.status != "":
		case x == c:
			x.status = statusApplied
		case slices.ContainsFunc(remaining, func(y element) bool {
			return y.status == "" && rank(y.layer) < rank(x.layer) && strictness(y.then) > strictness(x.then)
		}):
			x.status = statusRejected
		default:
			x.status = statusShadowed
		}
	}

	return outcome{then: c.then, rule: c.id, reason: c.reason, mode: c.mode, exception: c.exception}, true
}
