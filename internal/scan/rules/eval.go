// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package rules evaluates declarative rules in three states
// (scan-engine §4.3 to §4.5, ADR 0011): a predicate, a condition and a
// rule in a unit are match, no match or not assessed. An Unknown value, an
// Unknown anywhere on a pointer path, a file that failed to parse and a
// construct the evaluator cannot decide are not assessed, never no match,
// and all_of, any_of and none_of combine the three states in Kleene logic.
//
// This is the direct fix of the v1 defect in which an absent input made a
// rule "not fire" and the result read as compliant (scan-engine §4.1):
// here an input that was not available cannot produce no match.
package rules

import (
	"bytes"
	"context"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// MaxContexts is the most value contexts one rule evaluates in one unit
// (scan-engine §4.3 step 2).
const MaxContexts = 10000

// Reasons of not_assessed records (scan-engine §4.5).
const (
	reasonUnparsed = "input_unparsed"
	reasonLimit    = "rule_limit_exceeded"
	// reasonUnsupported is recorded for what Evaluate does not decide (lets,
	// joins, the sources and modifiers that only a Plan evaluates), for a
	// rule the loader would have rejected, and for an Unknown whose cause
	// the evaluator cannot tell (an Unknown without a reason, a reported
	// pointer that leads to no value). It is also the reason of a rule the
	// user skipped, so a record alone does not say which of the two it was:
	// the closed reason set of §4.5 has no closer reason.
	reasonUnsupported = "rule_skipped"
)

// Tri is a truth value of Kleene logic (scan-engine §4.5). The zero Tri
// is Unknown, so that a result that was never set fails closed.
type Tri uint8

// The three truth values: not assessed (U), no match (F) and match (T).
const (
	Unknown Tri = iota
	False
	True
)

// String returns U, F or T.
func (t Tri) String() string { return string("UFT"[min(int(t), 2)]) }

// Outcome is the result of one rule in one unit. The zero Outcome is
// OutcomeNotAssessed.
type Outcome uint8

// The three outcomes of scan-engine §4.5.
const (
	OutcomeNotAssessed Outcome = iota
	OutcomeNoMatch
	OutcomeMatch
)

// Unit is the input of one evaluation: the nodes of one unit in model order
// the files of the unit that failed to parse, and the available run facts.
type Unit struct {
	ID           string
	Workspace    string
	UserNodes    *model.Index // nil when user scope was not scanned
	UserUnparsed []UnparsedFile
	Scan         model.Value
	Nodes        []model.Node
	Unparsed     []UnparsedFile
	Facts        Facts
	Feed         *Feed // the selected known-bad feed, read-only; nil when none was provided
	Lock         *Lock // the unit's secruna.lock, read-only; nil when the unit has none
	// ConfigChanged are the --config-changed paths (SCN-710); none outside a pull request.
	ConfigChanged []string
	// Roots caches the root of each of Nodes across the rules of the unit;
	// nil builds each root afresh.
	Roots *model.Roots
}

// UnparsedFile is a file that failed to parse, with the node kinds it would
// have produced (scan-engine §4.5).
type UnparsedFile struct {
	Path  string
	Kinds []string
}

// Hit is one value context in which the rule matched: the subject node, the
// concrete pointer of the context ("" without each), its last segment and
// the value.
type Hit struct {
	Detector *DetectHit
	// Branch is the matching branch name, or empty for a selector or detector.
	Branch  string
	Node    model.Node
	Pointer string
	EachKey string
	Value   model.Value
}

// NotAssessed is one not_assessed record of the rule in the unit. Path is ""
// when the whole rule was not evaluated.
type NotAssessed struct {
	Path   string
	Reason string
}

// Result is the outcome of one rule in one unit: match when there is a hit;
// otherwise not assessed when there is a record; otherwise no match. Records
// are kept beside hits and have no duplicates.
type Result struct {
	Outcome     Outcome
	Hits        []Hit
	NotAssessed []NotAssessed
}

// Evaluate runs r over u (scan-engine §4.3). It is total: it returns no
// error and does not panic.
func Evaluate(r *Rule, u Unit) Result {
	return EvaluateContext(context.Background(), r, u)
}

// EvaluateContext evaluates a rule with cancellation for detector calls.
func EvaluateContext(ctx context.Context, r *Rule, u Unit) Result {
	var res Result
	if r != nil && r.Match.Detector != "" {
		// A detector rule without its required flag is requires_flag and is
		// not run (scan-engine §4.2; SCN-707). Scopes and inputs are left
		// to the detector here: the engine's facts do not list
		// local_filesystem yet.
		if r.Requires != nil {
			if reason := u.Facts.unmet(&Requires{Flags: r.Requires.Flags}); reason != "" {
				return Result{Outcome: OutcomeNotAssessed, NotAssessed: []NotAssessed{{Reason: reason}}}
			}
		}
		p := (&Plan{Rule: r}).EvaluateContext(ctx, u, Env{Scan: u.Scan})
		res.Outcome, res.NotAssessed = p.Outcome, p.NotAssessed
		for _, h := range p.Hits {
			res.Hits = append(res.Hits, h.Hit)
		}
		return res
	}
	if r != nil && len(r.Match.Branches) > 0 {
		return evaluateBranches(ctx, r, u)
	}
	res.run(r, u)
	switch {
	case len(res.Hits) > 0:
		res.Outcome = OutcomeMatch
	case len(res.NotAssessed) > 0:
		res.Outcome = OutcomeNotAssessed
	default:
		res.Outcome = OutcomeNoMatch
	}
	return res
}

// evaluateBranches reuses the Plan evaluator so branch ordering, joins,
// Unknown records and the shared context budget have the same semantics as
// the golden harness. Rule does not retain YAML let order, and scoring beyond
// defaults needs the complete PlanHit context: the engine runs such a rule on
// its compiled plan and does not call this function for it. One that arrives
// here all the same is not assessed rather than partly evaluated or scored;
// that includes a rule which has a requires block as well.
func evaluateBranches(ctx context.Context, r *Rule, u Unit) Result {
	unsupported := Result{NotAssessed: []NotAssessed{{Reason: reasonUnsupported}}}
	if r.Match.Selector != nil || ctx.Err() != nil || len(r.Severity.Cases) > 0 ||
		len(r.Severity.Modifiers) > 0 || len(r.Severity.CombinedWith) > 0 {
		return unsupported
	}
	if reason := u.Facts.unmet(r.Requires); reason != "" {
		return Result{NotAssessed: []NotAssessed{{Reason: reason}}}
	}
	p := &Plan{Rule: r}
	for i := range r.Match.Branches {
		b := &r.Match.Branches[i]
		if len(b.Let) > 0 {
			return unsupported
		}
		p.selectors = append(p.selectors, planSelector{branch: b.Name, sel: &b.Selector})
	}
	ev := p.EvaluateContext(ctx, u, Env{Scan: u.Scan})
	res := Result{Outcome: ev.Outcome, NotAssessed: ev.NotAssessed}
	for _, h := range ev.Hits {
		h.Hit.Branch = h.Branch
		res.Hits = append(res.Hits, h.Hit)
	}
	return res
}

func (res *Result) run(r *Rule, u Unit) {
	if r == nil || r.Match.Selector == nil || len(r.Match.Branches) > 0 || r.Match.Detector != "" || len(r.Match.Let) > 0 {
		res.unassessed("", reasonUnsupported)
		return
	}
	if reason := u.Facts.unmet(r.Requires); reason != "" {
		res.unassessed("", reason)
		return
	}
	sel := r.Match.Selector
	kinds := sel.Subject.Kind.Values
	if len(kinds) == 0 {
		res.unassessed("", reasonUnsupported)
		return
	}
	for _, f := range u.Unparsed {
		if slices.ContainsFunc(f.Kinds, func(k string) bool { return slices.Contains(kinds, k) }) {
			res.unassessed(f.Path, reasonUnparsed)
		}
	}
	contexts := 0
	for i, n := range u.Nodes {
		if !slices.Contains(kinds, n.Kind) {
			continue
		}
		root := u.Roots.Root(u.Nodes, i)
		if v := selected(sel.Subject.Filter, root); v.tri != True {
			if v.tri == Unknown {
				res.unassessed(n.File, v.reason)
			}
			continue
		}
		for _, c := range contextsOf(sel.Subject.Each.Values, root) {
			if contexts++; contexts > MaxContexts {
				res.unassessed(n.File, reasonLimit)
				return
			}
			v := verdict{tri: True}
			if c.value.IsUnknown() {
				v = verdict{reason: c.value.UnknownReason()}
			} else if sel.Where != nil {
				v = c.cond(sel.Where)
			}
			switch v.tri {
			case True:
				res.Hits = append(res.Hits, Hit{Node: n, Pointer: c.pointer, EachKey: c.eachKey, Value: c.value})
			case Unknown:
				res.unassessed(n.File, v.reason)
			case False:
			}
		}
	}
}

// unassessed adds a record once. An Unknown that carries no reason has no
// known cause: it is recorded as reasonUnsupported, not as a parse failure.
func (res *Result) unassessed(path, reason string) {
	if reason == "" {
		reason = reasonUnsupported
	}
	if rec := (NotAssessed{Path: path, Reason: reason}); !slices.Contains(res.NotAssessed, rec) {
		res.NotAssessed = append(res.NotAssessed, rec)
	}
}

// verdict is a truth value and, for Unknown, the reason it is not assessed.
type verdict struct {
	tri    Tri
	reason string
}

func unsupported() verdict { return verdict{reason: reasonUnsupported} }

// allOf is F if any element is F; else U if any is U; else T. An empty
// clause is F as a defence (scan-engine §4.5).
func allOf(vs []verdict) verdict {
	if len(vs) == 0 {
		return verdict{tri: False}
	}
	out := verdict{tri: True}
	for _, v := range vs {
		if v.tri == False {
			return v
		}
		if v.tri == Unknown && out.tri == True {
			out = v
		}
	}
	return out
}

// anyOf is T if any element is T; else U if any is U; else F.
func anyOf(vs []verdict) verdict {
	out := verdict{tri: False}
	for _, v := range vs {
		if v.tri == True {
			return v
		}
		if v.tri == Unknown && out.tri == False {
			out = v
		}
	}
	return out
}

// noneOf is the negation of anyOf; U stays U and an empty clause is F.
func noneOf(vs []verdict) verdict {
	v := anyOf(vs)
	if v.tri == False && len(vs) > 0 {
		return verdict{tri: True}
	}
	if v.tri == True {
		return verdict{tri: False}
	}
	return v
}

// valueContext is one value context of a subject node (scan-engine §4.3
// step 2). A context whose value is Unknown is not assessed.
type valueContext struct {
	node    model.Value // the subject node as one map
	value   model.Value
	pointer string
	eachKey string
}

// contextsOf returns the contexts of a node: the node itself without each,
// otherwise every value the pointers resolve to and one Unknown context per
// Unknown reached, in pointer order, then document order. A value that several
// pointers resolve to is one context per pointer. It stops at MaxContexts+1
// contexts, so one large node cannot grow the list past the point where the
// caller's counter records rule_limit_exceeded.
func contextsOf(each []string, root model.Value) []valueContext {
	if len(each) == 0 {
		return []valueContext{{node: root, value: root}}
	}
	var out []valueContext
	for _, ptr := range each {
		res, err := model.Resolve(root, ptr)
		if err != nil {
			out = append(out, valueContext{node: root, pointer: ptr, value: model.NewUnknown(reasonUnsupported, model.Loc{})})
			continue
		}
		for _, h := range inDocumentOrder(root, res) {
			if len(out) > MaxContexts {
				return out
			}
			if h.Value.IsUnknown() {
				h.Value = model.NewUnknown(reasonAt(root, h.Pointer), model.Loc{})
			}
			key := h.Pointer[strings.LastIndex(h.Pointer, "/")+1:]
			out = append(out, valueContext{node: root, pointer: h.Pointer, eachKey: unescape(key), value: h.Value})
		}
	}
	return out
}

// inDocumentOrder merges the values and the Unknown pointers of a resolution
// against root, each already in document order, into one list in document
// order. An Unknown is a hit with an Unknown value; it follows the value at the
// same pointer, whose children ** cut off.
func inDocumentOrder(root model.Value, res model.Resolution) []model.Hit {
	if len(res.Unknown) == 0 {
		return res.Hits
	}
	hits, unknown := res.Hits, res.Unknown
	out := make([]model.Hit, 0, len(hits)+len(unknown))
	var walk func(v model.Value, pointer string)
	walk = func(v model.Value, pointer string) {
		if len(hits) > 0 && hits[0].Pointer == pointer {
			out, hits = append(out, hits[0]), hits[1:]
		}
		if len(unknown) > 0 && unknown[0] == pointer {
			out, unknown = append(out, model.Hit{Pointer: pointer}), unknown[1:]
		}
		if len(hits) == 0 || len(unknown) == 0 {
			return // what is left is of one kind and in order
		}
		for _, m := range v.Members() {
			walk(m.Value, pointer+"/"+escape(m.Key))
		}
		for i, item := range v.Items() {
			walk(item, pointer+"/"+strconv.Itoa(i))
		}
	}
	walk(root, "")
	out = append(out, hits...)
	for _, pointer := range unknown {
		out = append(out, model.Hit{Pointer: pointer})
	}
	return out
}

func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func unescape(segment string) string {
	return strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
}

// reasonAt returns the reason of the Unknown value at a concrete pointer
// that a resolution reported as Unknown: the reason of the first Unknown on
// the path. A value there that is not Unknown was cut off by the depth limit
// of **, a limit of the engine like MaxContexts (rule_limit_exceeded). A pointer that leads to no value, and an
// Unknown without a reason, have no known cause (reasonUnsupported).
func reasonAt(root model.Value, pointer string) string {
	v := root
	for _, seg := range strings.Split(pointer, "/")[1:] {
		if v.IsUnknown() {
			break
		}
		if v.Kind() == model.KindList {
			items := v.Items()
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(items) {
				return reasonUnsupported
			}
			v = items[i]
			continue
		}
		next, status := v.Get(unescape(seg))
		if status == model.StatusAbsent {
			return reasonUnsupported
		}
		v = next
	}
	switch {
	case !v.IsUnknown():
		return reasonLimit
	case v.UnknownReason() == "":
		return reasonUnsupported
	}
	return v.UnknownReason()
}

// selected applies the subject filter to a node: every entry must hold; a
// list means any of its values; a dotted name addresses a nested field. The
// result is Unknown when it depends on an Unknown field.
func selected(filter map[string]Raw, root model.Value) verdict {
	if len(filter) == 0 {
		return verdict{tri: True}
	}
	c := valueContext{node: root, value: root}
	vs := make([]verdict, 0, len(filter))
	for _, name := range slices.Sorted(maps.Keys(filter)) {
		ptr := "/" + strings.ReplaceAll(name, ".", "/")
		p := Condition{Path: &ptr, Equals: filter[name]}
		if bytes.HasPrefix(bytes.TrimSpace(filter[name]), []byte("[")) {
			p.Equals, p.In = nil, filter[name]
		}
		vs = append(vs, c.predicate(&p))
	}
	return allOf(vs)
}

// cond evaluates a condition in the context (scan-engine §4.5). A
// condition that sets a combinator, unit_has or unit_lacks together with any
// other key is not assessed: dropping a conjunct silently would turn some
// none_of clauses into no match.
func (c valueContext) cond(p *Condition) verdict {
	if mixed(p) {
		return unsupported()
	}
	switch {
	case p.AllOf != nil:
		return allOf(c.conds(p.AllOf))
	case p.AnyOf != nil:
		return anyOf(c.conds(p.AnyOf))
	case p.NoneOf != nil:
		return noneOf(c.conds(p.NoneOf))
	case p.UnitHas != nil || p.UnitLacks != nil:
		return unsupported()
	}
	return c.predicate(p)
}

// mixed reports whether p sets one of all_of, any_of, none_of, unit_has and
// unit_lacks together with any other key of a condition.
func mixed(p *Condition) bool {
	q, n := *p, 0
	for _, set := range []bool{q.AllOf != nil, q.AnyOf != nil, q.NoneOf != nil, q.UnitHas != nil, q.UnitLacks != nil} {
		if set {
			n++
		}
	}
	q.AllOf, q.AnyOf, q.NoneOf, q.UnitHas, q.UnitLacks = nil, nil, nil, nil, nil
	return n > 1 || (n == 1 && !reflect.ValueOf(q).IsZero())
}

func (c valueContext) conds(ps []Condition) []verdict {
	out := make([]verdict, len(ps))
	for i := range ps {
		out[i] = c.cond(&ps[i])
	}
	return out
}
