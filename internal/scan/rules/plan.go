// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/scan/model"
)

// Errors of Compile. Neither carries any part of the file (SEC-4).
var (
	// ErrLetRef is the load error of a let reference that does not point to
	// an earlier binding of its selector (scan-engine §4.15).
	ErrLetRef = errors.New("rules: a let reference does not point to an earlier binding")
	errLets   = errors.New("rules: the let bindings of a selector cannot be read in file order")
	// ErrEachKey is the load error of each_key in a selector or join without
	// each, where a context has no last pointer segment (scan-engine §4.3).
	ErrEachKey = errors.New("rules: each_key is used where the subject has no each")
)

// scanFacts are the pointers of the source scan (scan-engine §4.3).
func scanFacts() []string { return []string{"/environment", "/os", "/mode", "/scope"} }

// Env is what a rule reads besides the unit: the effective scan
// configuration (source config), the facts of the run and the unit (source
// scan: environment, os, mode, scope) and, for severity cases, the computed
// evidence fields (source evidence), each as one map. A zero member is
// Unknown, so that a predicate on what was not provided is not assessed.
type Env struct {
	Config   model.Value
	Scan     model.Value
	Evidence model.Value
}

// Plan is the evaluation plan of one rule (scan-engine §4.3): its
// selectors in file order, each with its let bindings in file order. A
// detector rule has no selector.
type Plan struct {
	Rule      *Rule
	selectors []planSelector
}

type planSelector struct {
	branch string // "" for the single selector
	sel    *Selector
	lets   []string // the keys of sel.Let in file order
}

// PlanHit is one value context in which a selector matched, with what the
// plan recorded for it: the position of the subject node in the unit, the
// branch ("" for a single selector), the let bindings and the captures.
type PlanHit struct {
	Hit

	Index    int
	Branch   string
	Lets     map[string]Tri
	Captures map[string]model.Value

	budget *int // the contexts the evaluation has spent; its severity cases spend more
}

// PlanResult is the outcome of one plan in one unit, as Result is for
// Evaluate. Hits are in branch order, then model order, then context order.
type PlanResult struct {
	Diagnostics []Diagnostic
	Outcome     Outcome
	Hits        []PlanHit
	NotAssessed []NotAssessed
}

// Compile parses a rule file (Parse) and compiles its plan. It reads the
// order of the let bindings from the YAML document, because the rule types
// hold them in a map, and rejects with ErrLetRef a let reference that does
// not point to an earlier binding of the same selector: a later binding, the
// binding itself, an undefined name, a binding of another branch, and any
// reference inside the where of a join, where no binding is available.
func Compile(data []byte) (*Plan, error) {
	r, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := checkPatterns(r); err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) != 1 {
		return nil, ErrNotYAML
	}
	match := member(doc.Content[0], "match")
	p := &Plan{Rule: r}
	if r.Match.Selector != nil {
		p.selectors = []planSelector{{sel: r.Match.Selector, lets: keys(member(match, "let"))}}
	}
	branches := member(match, "branches")
	for i := range r.Match.Branches {
		var lets []string
		if branches != nil && i < len(branches.Content) {
			lets = keys(member(branches.Content[i], "let"))
		}
		p.selectors = append(p.selectors, planSelector{branch: r.Match.Branches[i].Name, sel: &r.Match.Branches[i].Selector, lets: lets})
	}
	for _, s := range p.selectors {
		if len(s.lets) != len(s.sel.Let) {
			return nil, errLets
		}
		bound := map[string]bool{}
		for _, name := range s.lets {
			c, ok := s.sel.Let[name]
			if !ok {
				return nil, errLets
			}
			if !refsBound(&c, bound) {
				return nil, ErrLetRef
			}
			bound[name] = true
		}
		if s.sel.Where != nil && !refsBound(s.sel.Where, bound) {
			return nil, ErrLetRef
		}
		each := len(s.sel.Subject.Each.Values) > 0
		for _, name := range s.lets {
			if c := s.sel.Let[name]; !eachKeyOK(&c, each) {
				return nil, ErrEachKey
			}
		}
		if s.sel.Where != nil && !eachKeyOK(s.sel.Where, each) {
			return nil, ErrEachKey
		}
	}
	return p, nil
}

// eachKeyOK reports whether c uses each_key only where its subject has each;
// inside a join the subject is the join's.
func eachKeyOK(c *Condition, each bool) bool {
	if c.EachKey && !each {
		return false
	}
	for _, q := range []*UnitQuery{c.UnitHas, c.UnitLacks} {
		if q != nil && q.Where != nil && !eachKeyOK(q.Where, len(q.Subject.Each.Values) > 0) {
			return false
		}
	}
	for _, cs := range [][]Condition{c.AllOf, c.AnyOf, c.NoneOf} {
		for i := range cs {
			if !eachKeyOK(&cs[i], each) {
				return false
			}
		}
	}
	return true
}

// member returns the value of key in a YAML mapping, or nil.
func member(n *yaml.Node, key string) *yaml.Node {
	if n = resolved(n); n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return resolved(n.Content[i+1])
		}
	}
	return nil
}

func resolved(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// keys returns the keys of a YAML mapping in file order.
func keys(n *yaml.Node) []string {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []string
	for i := 0; i < len(n.Content); i += 2 {
		out = append(out, n.Content[i].Value)
	}
	return out
}

// refsBound reports whether every let reference in c names a bound binding.
func refsBound(c *Condition, bound map[string]bool) bool {
	if c.Let != "" && !bound[c.Let] {
		return false
	}
	for _, q := range []*UnitQuery{c.UnitHas, c.UnitLacks} {
		if q != nil && q.Where != nil && !refsBound(q.Where, nil) {
			return false
		}
	}
	for _, cs := range [][]Condition{c.AllOf, c.AnyOf, c.NoneOf} {
		for i := range cs {
			if !refsBound(&cs[i], bound) {
				return false
			}
		}
	}
	return true
}

// evaluator is one evaluation of a plan in a unit.
type evaluator struct {
	unit     Unit
	env      Env
	roots    []*model.Value // Node.Root of every node, built on first use
	contexts *int           // spent by the selectors, joins and severity cases of the rule in the unit
}

func newEvaluator(u Unit, env Env) *evaluator {
	return &evaluator{unit: u, env: env, roots: make([]*model.Value, len(u.Nodes)), contexts: new(int)}
}

// spend counts one value context against the limit of the rule and unit
// (scan-engine §4.3 step 2); it is false once the limit is exceeded.
func (e *evaluator) spend() bool {
	*e.contexts++
	return *e.contexts <= MaxContexts
}

func (e *evaluator) root(i int) model.Value {
	if e.roots[i] == nil {
		root := e.unit.Roots.Root(e.unit.Nodes, i)
		e.roots[i] = &root
	}
	return *e.roots[i]
}

// unparsed reports whether a file that would have produced a node of one of
// the kinds failed to parse, and calls record for each such file.
func (e *evaluator) unparsed(kinds []string, record func(path string)) bool {
	found := false
	for _, f := range e.unit.Unparsed {
		if slices.ContainsFunc(f.Kinds, func(k string) bool { return slices.Contains(kinds, k) }) {
			found = true
			record(f.Path)
		}
	}
	return found
}

// planContext is a value context with the bindings of its selector. Inside
// the where of a join there are no bindings and captures are dropped.
type planContext struct {
	valueContext

	ev   *evaluator
	lets map[string]verdict
	caps map[string]model.Value
}

// Evaluate runs every selector of the plan over u (scan-engine §4.3
// steps 1 to 5). It is total: it returns no error and does not panic. The
// context limit holds for the rule, over all its branches and joins.
func (p *Plan) Evaluate(u Unit, env Env) PlanResult {
	return p.EvaluateContext(context.Background(), u, env)
}

// EvaluateContext evaluates a plan with cancellation and the detector deadline.
func (p *Plan) EvaluateContext(ctx context.Context, u Unit, env Env) PlanResult {
	var (
		rec Result
		out PlanResult
	)
	if p != nil && p.Rule.Match.Detector != "" {
		out = p.evaluateDetector(ctx, u, env)
		rec.NotAssessed = out.NotAssessed
	} else if p == nil || len(p.selectors) == 0 {
		rec.unassessed("", reasonUnsupported)
	} else {
		e := newEvaluator(u, env)
		for _, s := range p.selectors {
			if !e.run(s, &rec, &out) {
				break
			}
		}
	}
	out.NotAssessed = rec.NotAssessed
	switch {
	case len(out.Hits) > 0:
		out.Outcome = OutcomeMatch
	case len(out.NotAssessed) > 0:
		out.Outcome = OutcomeNotAssessed
	default:
		out.Outcome = OutcomeNoMatch
	}
	return out
}

// run evaluates one selector; it returns false when the context limit of the
// rule is reached.
func (e *evaluator) run(s planSelector, rec *Result, out *PlanResult) bool {
	kinds := s.sel.Subject.Kind.Values
	e.unparsed(kinds, func(path string) { rec.unassessed(path, reasonUnparsed) })
	for i, n := range e.unit.Nodes {
		if !slices.Contains(kinds, n.Kind) {
			continue
		}
		if v := selected(s.sel.Subject.Filter, e.root(i)); v.tri != True {
			if v.tri == Unknown {
				rec.unassessed(n.File, v.reason)
			}
			continue
		}
		for _, vc := range contextsOf(s.sel.Subject.Each.Values, e.root(i)) {
			if !e.spend() {
				rec.unassessed(n.File, reasonLimit)
				return false
			}
			c := &planContext{valueContext: vc, ev: e, lets: map[string]verdict{}, caps: map[string]model.Value{}}
			v := verdict{tri: True}
			if vc.value.IsUnknown() {
				v = verdict{reason: vc.value.UnknownReason()}
			} else {
				for _, name := range s.lets {
					binding := s.sel.Let[name]
					c.lets[name] = c.cond(&binding)
				}
				if s.sel.Where != nil {
					v = c.cond(s.sel.Where)
				}
			}
			switch v.tri {
			case True:
				lets := make(map[string]Tri, len(c.lets))
				for name, l := range c.lets {
					lets[name] = l.tri
				}
				out.Hits = append(out.Hits, PlanHit{
					Hit:   Hit{Node: n, Pointer: vc.pointer, EachKey: vc.eachKey, Value: vc.value},
					Index: i, Branch: s.branch, Lets: lets, Captures: c.caps, budget: e.contexts,
				})
			case Unknown:
				rec.unassessed(n.File, v.reason)
			case False:
			}
		}
	}
	return true
}

// When evaluates a condition of a severity case in the context of the hit
// (scan-engine §4.6): its node and value, its let bindings, the unit for
// joins, and env.Evidence for the source evidence. A nil condition is U. Its
// joins spend what is left of the context limit of the evaluation that made
// the hit.
func (h PlanHit) When(cond *Condition, u Unit, env Env) Tri {
	if cond == nil {
		return Unknown
	}
	if h.Detector != nil {
		var members []model.Member
		for _, key := range slices.Sorted(maps.Keys(h.Detector.Evidence)) {
			members = append(members, model.Member{Key: key, Value: h.Detector.Evidence[key]})
		}
		env.Evidence = model.NewMap(members, model.Loc{})
	}
	e := newEvaluator(u, env)
	if h.budget != nil {
		e.contexts = h.budget
	}
	c := &planContext{
		valueContext: valueContext{node: h.Node.Root(), value: h.Value, pointer: h.Pointer, eachKey: h.EachKey},
		ev:           e, lets: map[string]verdict{},
	}
	for name, tri := range h.Lets {
		c.lets[name] = verdict{tri: tri}
	}
	return c.cond(cond).tri
}

// cond evaluates a condition in the context (scan-engine §4.5).
func (c *planContext) cond(p *Condition) verdict {
	switch {
	case p.AllOf != nil:
		return allOf(c.conds(p.AllOf))
	case p.AnyOf != nil:
		return anyOf(c.conds(p.AnyOf))
	case p.NoneOf != nil:
		return noneOf(c.conds(p.NoneOf))
	case p.UnitHas != nil:
		return c.unitHas(p.UnitHas)
	case p.UnitLacks != nil:
		return c.unitLacks(p.UnitLacks)
	}
	return c.predicate(p)
}

func (c *planContext) conds(ps []Condition) []verdict {
	out := make([]verdict, len(ps))
	for i := range ps {
		out[i] = c.cond(&ps[i])
	}
	return out
}

// resolve returns the values of the one source of p and the root they were
// resolved against. v is set, and is U, when the source cannot be resolved.
func (c *planContext) resolve(p *Condition) (res model.Resolution, root model.Value, v *verdict) {
	sources, pointer := 0, ""
	if p.Path != nil {
		sources, root, pointer = sources+1, c.node, *p.Path
	}
	if p.Value != nil {
		sources, root, pointer = sources+1, c.value, *p.Value
	}
	if p.Config != "" {
		sources, root, pointer = sources+1, c.ev.env.Config, "/"+strings.ReplaceAll(p.Config, ".", "/")
	}
	if p.Scan != "" {
		sources, root, pointer = sources+1, c.ev.env.Scan, p.Scan
	}
	if p.Evidence != nil {
		sources, root, pointer = sources+1, c.ev.env.Evidence, *p.Evidence
	}
	if p.EachKey {
		sources++
	}
	if p.Let != "" {
		sources++
	}
	fail := unsupported()
	switch {
	case sources != 1, p.Scan != "" && !slices.Contains(scanFacts(), p.Scan):
		return res, root, &fail
	case p.EachKey:
		// Without each there is no key: not assessed, never an absent value.
		if c.pointer == "" {
			return res, root, &fail
		}
		res.Hits = []model.Hit{{Value: model.NewString(c.eachKey, "", model.Loc{})}}
		return res, root, nil
	case p.Let != "":
		binding, bound := c.lets[p.Let]
		if !bound || binding.tri == Unknown {
			if binding.reason != "" {
				fail.reason = binding.reason
			}
			return res, root, &fail
		}
		res.Hits = []model.Hit{{Value: model.NewBool(binding.tri == True, model.Loc{})}}
		return res, root, nil
	case root.IsUnknown() && root.UnknownReason() == "":
		return res, root, &fail // a configuration, fact or evidence map that was not provided
	}
	res, err := model.Resolve(root, pointer)
	if err != nil {
		return res, root, &fail
	}
	return res, root, nil
}

// predicate evaluates one predicate (scan-engine §4.3, §4.4) over the
// values of its source, each transformed first. Without every it is T when a
// value satisfies the operator; with every it is F when a value does not,
// and F when no value resolved. An Unknown on the pointer path and a secret
// probe under a transform are U unless the values that are known decide. A
// value the transform does not apply to satisfies no operator that needs a
// value, and is U for one that holds on an absent value (not_equals, not_in,
// exists: false), so that an allow-list does not pass what it cannot read.
func (c *planContext) predicate(p *Condition) verdict {
	test, onAbsent, ok := operator(p, c.ev.env.Config)
	if !ok {
		return unsupported()
	}
	res, root, fail := c.resolve(p)
	if fail != nil {
		return *fail
	}
	every := p.Every != nil && *p.Every
	satisfied, failed := 0, 0
	var first model.Value
	undecided := verdict{tri: True} // U once a value cannot be judged
	if len(res.Unknown) > 0 {
		undecided = verdict{reason: reasonAt(root, res.Unknown[0])}
	}
	for _, h := range res.Hits {
		v, applies := transform(p.Transform, h.Value)
		r := verdict{tri: False}
		switch applies {
		case Unknown:
			r = unsupported()
		case True:
			r = test(v)
		case False:
			if onAbsent {
				r = unsupported()
			}
		}
		switch r.tri {
		case Unknown:
			undecided = r
		case True:
			if satisfied++; satisfied == 1 {
				first = h.Value
			}
		case False:
			failed++
		}
	}
	var out verdict
	switch {
	case every && failed > 0:
		out.tri = False
	case !every && satisfied > 0:
		out.tri = True
	case undecided.tri == Unknown:
		return undecided
	case every && satisfied > 0, !every && len(res.Hits) == 0 && onAbsent:
		out.tri = True
	default:
		out.tri = False
	}
	if _, captured := c.caps[p.Capture]; out.tri == True && satisfied > 0 && p.Capture != "" && c.caps != nil && !captured {
		c.caps[p.Capture] = first // the value as resolved, before the transform
	}
	return out
}

// transform applies a transform to one resolved value (scan-engine §4.3).
// The result is True with the new value, False when the transform does not
// apply to the value (wrong type, not a URL, no token), and Unknown for a
// secret probe, whose text is not available, and for an unknown transform.
func transform(name string, v model.Value) (model.Value, Tri) {
	if name == "" {
		return v, True
	}
	if _, probe := v.Secret(); probe {
		return v, Unknown
	}
	s, isString := v.Str()
	str := func(out string, ok bool) (model.Value, Tri) {
		if !isString || !ok {
			return v, False
		}
		return model.NewString(out, "", v.Loc()), True
	}
	switch name {
	case "length":
		n := v.Len()
		if isString {
			n = utf8.RuneCountInString(s)
		} else if v.Kind() != model.KindList && v.Kind() != model.KindMap {
			return v, False
		}
		return model.NewInt(int64(n), v.Loc()), True
	case "lower": // ASCII only
		return str(strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + 'a' - 'A'
			}
			return r
		}, s), true)
	case "basename":
		return str(s[strings.LastIndexAny(s, `/\`)+1:], true)
	case "first_token":
		tokens := strings.Fields(s)
		return str(strings.Join(tokens[:min(len(tokens), 1)], ""), len(tokens) > 0)
	case "host", "url_path":
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return v, False
		}
		if name == "url_path" {
			return str(u.Path, true)
		}
		return str(strings.ToLower(u.Hostname()), true)
	}
	return v, Unknown
}

// escapedURLPath is the escaped path of a URL, for feed_match's path_prefix.
// It lives here because detector files may not import net/url
// (TestDetectFilesForbidUses).
func escapedURLPath(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return u.EscapedPath(), true
}
