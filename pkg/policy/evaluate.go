// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// Policy is the compiled effective policy that Evaluate reads (A.5.2): the effective policy
// with one matcher per document, and what the compilation of Part B and Part C supplies for
// the record. It is immutable after NewPolicy apart from the exported members, which the
// caller sets before the first evaluation.
type Policy struct {
	Effective     *Effective
	Hash          string              // policy_hash: the hash of the effective policy (C.6)
	BundleVersion int                 // bundle_version; 0 on a device that is not enrolled
	Notes         map[string][]string // compile notes of Part B by qualified rule id, copied into the record of that rule

	builtin  *action.Scopes
	matchers []*Matcher          // parallel to Effective.Layers
	clocks   map[string]*Matcher // by "freeze\x00<name>" and "window\x00<name>": the matcher of the defining document
}

// NewPolicy compiles the matchers of an effective policy for a device. device gives the
// built-in scopes, the path context and the workspace roots; the scopes and host sets are
// those of the effective policy. A freeze or a window is read in the zone of the document
// that defines it, and the validity of an exception in the zone of its own document. It
// does the I/O that Evaluate must not do (the time zone database) and returns an error
// wrapping ErrSets for a policy that cannot be compiled.
func NewPolicy(e *Effective, device Sets) (*Policy, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: no effective policy", ErrSets)
	}

	p := &Policy{Effective: e, builtin: device.Builtin, clocks: map[string]*Matcher{}}

	// The scopes are those of the effective policy, except the scope guard: the protected set
	// that the caller gives is kept beside the one that the compiler embedded (guard-runtime
	// §10.1), and compiled once for every layer.
	guard, given := device.Scopes[action.ScopeGuard]
	embedded, held := e.Scopes[action.ScopeGuard]
	device.Scopes, device.Hosts = e.Scopes, e.Hosts

	if given || held {
		device.Scopes = make(map[string][]string, len(e.Scopes)+1) // a decoded policy may hold no map
		maps.Copy(device.Scopes, e.Scopes)
		device.Scopes[action.ScopeGuard] = slices.Concat(embedded, guard)

		var err error
		if device.guard, err = guardGlobs(device.Scopes[action.ScopeGuard], device.Paths); err != nil {
			return nil, err
		}
	}

	// The layers are ordered highest first, and a name belongs to the highest document that
	// defines it (POL-E024).
	own := func(key string, m *Matcher) {
		if _, taken := p.clocks[key]; !taken {
			p.clocks[key] = m
		}
	}

	for _, l := range e.Layers {
		device.Time = &Time{Freezes: e.Freezes, Windows: e.Windows}
		if l.Doc.Time != nil {
			device.Time.Zone = l.Doc.Time.Zone
		}

		m, err := NewMatcher(device)
		if err != nil {
			return nil, err
		}

		p.matchers = append(p.matchers, m)

		if l.Doc.Time != nil {
			for _, f := range l.Doc.Time.Freezes {
				own("freeze\x00"+f.Name, m)
			}

			for name := range l.Doc.Time.Windows {
				own("window\x00"+name, m)
			}
		}
	}

	return p, nil
}

// Evaluate is Evaluate(action, policy, now) of A.5.3 and returns the decision record
// secruna.decision/v1 (A.7). The subject carries the action, the evaluation time and the
// argument words of the shell segments, which the action record does not hold. Evaluate is
// total and performs no I/O: every input yields a record, and without an action or without
// a compiled policy the record is blocked. A policy without a hash or an action without a
// fingerprint leaves that member empty, and the record does not validate: Evaluate does not
// invent a digest. It recovers nothing itself.
func Evaluate(s Subject, p *Policy) schema.Decision {
	a := s.Action
	rec := schema.Decision{Schema: decisionSchema, MatchedRules: []schema.MatchedRule{}, SessionMode: "unattended"}

	if a != nil {
		rec.ActionFingerprint = a.Fingerprint
		if a.Session.Mode == "interactive" {
			rec.SessionMode = a.Session.Mode
		}
	}

	if p != nil {
		rec.PolicyHash = p.Hash
	}

	compiled := p != nil && p.Effective != nil && len(p.matchers) == len(p.Effective.Layers)
	if a == nil || a.Kind == "" || !compiled {
		decide(&rec, outcome{then: Then{Decision: DecisionBlocked}, rule: "default/other", reason: defaultReason("other"), defaultUsed: "other"})
		rec.Mode, rec.Enforced = string(ModeEnforce), true

		// Without an action no rule applies, and the blocked default keeps the mode of a
		// compiled policy: an observing policy never blocks (FR-3.9, ADR 0002 §3).
		if compiled && p.mode() == ModeObserve {
			rec.Mode, rec.Enforced = string(ModeObserve), false
		}

		return rec
	}

	fallback := p.Effective.Default(a, LayerUser, p.builtin)
	all := p.matches(s, fallback, rec.SessionMode == "unattended")
	enforcing := slices.DeleteFunc(slices.Clone(all), func(x element) bool { return x.mode != ModeEnforce })
	elements := slices.Clone(all)

	would, _ := p.combine(elements, a, true)
	hard, exists := p.combine(enforcing, a, p.mode() == ModeEnforce)
	result := would

	if exists && word(hard.then) != DecisionAuto {
		result, result.mode = hard, ModeEnforce

		if strictness(would.then) > strictness(hard.then) {
			rec.Would = &schema.Would{Decision: string(word(would.then)), Route: route(would.then), RuleID: would.rule, Reason: recordReason(would.reason)}
		}

		// The statuses are those of the hard pass; an element in observe mode took no part.
		elements = all
		for i, next := 0, 0; i < len(elements); i++ {
			if elements[i].mode == ModeEnforce {
				elements[i], next = enforcing[next], next+1
			}
		}
	}

	decide(&rec, result)

	var omitted []string

	rec.MatchedRules, omitted = capMatched(matched(elements), result.rule, would.rule)
	rec.Mode = string(ModeObserve)
	if result.mode == ModeEnforce {
		rec.Mode = string(ModeEnforce)
	}

	// A.5.3's algorithm and A.7 define enforced as mode=enforce OR decision=auto,
	// including auto decisions in observe mode. This differs from the broader
	// "any other action" wording in A.5.3's explanatory prose.
	rec.Enforced = result.mode == ModeEnforce || rec.Decision == string(DecisionAuto)
	rec.CompileNotes = capNotes(slices.Concat(omitted, fallback.Notes, p.Notes[result.rule]))

	if version := p.BundleVersion; version > 0 { // a copy, so that the record does not alias the policy
		rec.BundleVersion = &version
	}

	if rec.SessionMode == "unattended" {
		transform(&rec)
	}

	return rec
}

// matches is step 1 of A.5.3: every rule of every layer whose when matches, the rules under
// unattended.rules in an unattended session only, every exception that is valid today and
// matches, and the implicit registry rule when the registry resolves the call to blocked.
// The result is ordered by layer and qualified id.
func (p *Policy) matches(s Subject, fallback DefaultDecision, unattended bool) []element {
	var m []element

	for i, l := range p.Effective.Layers {
		builtin := l.Layer == LayerBuiltin
		list := l.Doc.Rules

		if unattended && l.Doc.Unattended != nil {
			list = slices.Concat(list, l.Doc.Unattended.Rules)
		}

		for _, r := range list {
			if !p.holds(i, r, s) {
				continue
			}

			x := element{
				id: l.Qualifier + r.ID, layer: l.Layer, then: r.Then, reason: r.Reason, mode: effMode(cmp.Or(r.Mode, l.Mode)),
				final: r.Final, relaxes: r.Relaxes, leaves: leaves(reflect.ValueOf(r.When)),
			}
			if builtin {
				x.mode = p.mode()
			}

			m = append(m, x)
		}

		today := s.Now.In(p.matchers[i].zone).Format(time.DateOnly)

		for _, x := range l.Doc.Exceptions {
			if !s.Now.IsZero() && isDate(x.GrantedAt) && isDate(x.Expires) && x.GrantedAt <= today && today <= x.Expires &&
				p.match(i, x.When, s) {
				m = append(m, element{
					id: l.Qualifier + x.ID, layer: l.Layer, then: x.Then, reason: x.Reason, mode: effMode(l.Mode),
					relaxes: x.Relaxes, exception: x.ID, leaves: leaves(reflect.ValueOf(x.When)),
				})
			}
		}
	}

	if fallback.Final {
		m = append(m, element{
			id: fallback.Rule, layer: fallback.Layer, then: fallback.Then, reason: defaultReason(fallback.Key),
			mode: p.mode(), final: true,
		})
	}

	slices.SortStableFunc(m, func(x, y element) int {
		return cmp.Or(cmp.Compare(rank(x.layer), rank(y.layer)), cmp.Compare(x.id, y.id))
	})

	return m
}

// effMode is EffMode (A.5.3) of a mode as written: observe only when it says observe, and
// enforce for enforce, for an absent and for an unknown value (SEC-3, fail closed).
func effMode(m Mode) Mode {
	if m == ModeObserve {
		return ModeObserve
	}

	return ModeEnforce
}

// mode is the policy mode: that of defaults, of the registry and of builtin rules.
func (p *Policy) mode() Mode { return effMode(p.Effective.Mode) }

// holds reports whether a rule of layer i takes part in the decision. It is match, except
// for a rule with an argument matcher that cannot be evaluated: a pattern that does not
// compile, an argument over the cap of SEC-5, or argument words that are not known. Such a
// rule fails closed (SEC-3): one that decides auto does not hold, and one that asks or blocks
// holds when its other matchers hold or cannot be evaluated either, so the record carries its
// reason. A rule that relaxes another and an exception only relax: they keep the plain match.
func (p *Policy) holds(i int, r Rule, s Subject) bool {
	// Without an action no rule applies; the blocked default retains the policy mode.
	if s.Action == nil {
		return false
	}

	matched, err := p.matchChecked(i, r.When, s)
	if err == nil || len(r.When.ArgsMatch)+len(r.When.ArgsMatchNone) == 0 || word(r.Then) == DecisionAuto || r.Relaxes != "" {
		return matched && err == nil
	}

	rest := r.When
	rest.ArgsMatch, rest.ArgsMatchNone = nil, nil
	matched, err = p.matchChecked(i, rest, s)

	return matched || err != nil
}

// match is matchChecked without the error: a when block that cannot be evaluated does not match.
func (p *Policy) match(i int, w When, s Subject) bool {
	matched, err := p.matchChecked(i, w, s)

	return matched && err == nil
}

// matchChecked is MatchChecked of the matcher of layer i, except that each freeze and each
// window of a time condition is read by the matcher of the document that defines it, in that
// zone. A name that no document defines is read by the matcher of layer i, which does not
// know it.
func (p *Policy) matchChecked(i int, w When, s Subject) (bool, error) {
	t := w.Time
	if t == nil || len(t.InFreeze)+len(t.Within)+len(t.Outside) == 0 {
		return p.matchers[i].MatchChecked(w, s)
	}

	w.Time = nil
	clock := func(key string) *Matcher { return cmp.Or(p.clocks[key], p.matchers[i]) }
	frozen := func(name string) bool {
		return clock("freeze\x00"+name).matchTime(&TimeMatcher{InFreeze: OneOrMore{name}}, s.Now)
	}
	within := func(name string) bool {
		return clock("window\x00"+name).matchTime(&TimeMatcher{Within: OneOrMore{name}}, s.Now)
	}

	matched, err := p.matchers[i].MatchChecked(w, s)

	return matched && !s.Now.IsZero() &&
		(len(t.InFreeze) == 0 || slices.ContainsFunc(t.InFreeze, frozen)) &&
		(len(t.Within) == 0 || slices.ContainsFunc(t.Within, within)) &&
		!slices.ContainsFunc(t.Outside, within), err
}

// isDate reports whether s is a date as YYYY-MM-DD. An exception without both of its dates
// is not valid on any day.
func isDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)

	return err == nil
}

// leaves counts the matcher conditions of a when block: its keys that are set, and for mcp,
// session and time the keys set inside them (A.5.3, tie-break).
func leaves(v reflect.Value) int {
	n := 0

	for i := range v.NumField() {
		f := v.Field(i)

		switch {
		case f.IsZero():
		case f.Kind() == reflect.Pointer && f.Elem().Kind() == reflect.Struct && f.Type() != reflect.TypeFor[*SecretsInArgs]():
			n += leaves(f.Elem())
		default:
			n++
		}
	}

	return n
}
