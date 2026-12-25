// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// The least share of cases, in percent, that must assert something (checkProperty). They lie
// below the shares measured at 5000 checks when the floors were set (monotonicity 64.6 %, layer
// safety 67.7 %, observe 72.5 %, expiry 84.4 %; permitted relaxations fired in 3.2 % and 5.5 %):
// a generator change that makes a property mostly vacuous fails the test.
const (
	minAssertedMonotonicity = 50
	minAssertedLayerSafety  = 50
	minAssertedObserve      = 50
	minAssertedExpiry       = 60
)

// The property tests of policy-language A.14 (ADR 0002, NFR-0.10, PR-5, PR-6, PR-27, PR-28,
// PR-30 to PR-32, FR-3.9). Each property is a function of a generated case and an evaluator;
// the tests run it with Evaluate, and TestNegativeControlsOfTheProperties runs it with a broken
// evaluator that it must catch.

// propCase is one generated case: a policy, a subject and the seed of a shuffle.
type propCase struct {
	pol  genPolicy
	s    Subject
	seed uint64
}

// property returns why the case violates it, or one of the markers below, or "" when it holds.
type property func(tb testing.TB, eval evaluator, c propCase) string

// The markers of a case that holds: vacuous when the case asserts nothing (a precondition of
// the property does not hold, or nothing is required of the record), relaxedHolds when it holds
// while a permitted relaxation fired. runProperty counts them.
const (
	vacuous      = "\x00vacuous"
	relaxedHolds = "\x00relaxed"
)

func violated(msg string) bool { return msg != "" && msg != vacuous && msg != relaxedHolds }

// caseCount counts the cases of a run: all of them, the vacuous ones, and those in which a
// permitted relaxation fired.
type caseCount struct{ cases, vacuous, relaxed int }

func drawCase(g *drawer) propCase {
	return propCase{pol: genPolicyOf(g), s: genSubject(g), seed: g.r.Uint64()}
}

// runProperty checks the property on n generated cases and returns the first violation with
// its policy and then its subject shrunk, or "", and the counts of the cases it checked.
func runProperty(tb testing.TB, n int, eval evaluator, draw func(*drawer) propCase, prop property) (string, caseCount) {
	tb.Helper()

	var cov caseCount

	for i := range n {
		c := draw(newGen(i))
		cov.cases++

		msg := prop(tb, eval, c)
		switch msg {
		case "":
			continue
		case vacuous:
			cov.vacuous++

			continue
		case relaxedHolds:
			cov.relaxed++

			continue
		}

		c.pol = shrink(c.pol, func(p genPolicy) bool {
			d := c
			d.pol = p

			return violated(prop(tb, eval, d))
		})
		c.s = shrinkSubject(c.s, func(s Subject) bool {
			d := c
			d.s = s

			return violated(prop(tb, eval, d))
		})

		// A violation that does not occur on every run may hold here: report the first one then.
		if again := prop(tb, eval, c); violated(again) {
			msg = again
		}

		return fmt.Sprintf("check %d: %s\nshrunk counter-example: %s\n%s", i, msg, describeSubject(c.s), c.pol), cov
	}

	return "", cov
}

// checkProperty runs the property with the evaluator for -rapid.checks cases. At least minPercent of
// the cases must assert something, and with relaxations set at least one case in a hundred
// must hold while a permitted relaxation fired, so that a generator that stops producing the
// interesting cases fails instead of passing vacuously. The counts are logged (-v).
func checkProperty(t *testing.T, eval evaluator, draw func(*drawer) propCase, prop property, minPercent int, relaxations bool) {
	t.Helper()

	msg, cov := runProperty(t, checks(t), eval, draw, prop)
	if msg != "" {
		t.Error(msg)

		return
	}

	t.Logf("coverage: %d cases, %d vacuous, %d with a permitted relaxation", cov.cases, cov.vacuous, cov.relaxed)

	if asserted := cov.cases - cov.vacuous; asserted*100 < minPercent*cov.cases {
		t.Errorf("only %d of %d cases asserted anything; want at least %d%%", asserted, cov.cases, minPercent)
	}

	if relaxations && cov.relaxed*100 < cov.cases {
		t.Errorf("only %d of %d cases exercised a permitted relaxation; want at least 1%%", cov.relaxed, cov.cases)
	}
}

// strictnessOf orders the outcome of a record as strictness orders a then: auto, ask of the
// person at the keyboard, ask of approvers, ask of two approvers, blocked. auto with
// skip_native_prompt is 0 as well: "auto with and without skip_native_prompt has the same
// strictness" (A.3.1), so a rule that adds skip_native_prompt is not a loosening.
func strictnessOf(decision, route string, ask *schema.AskOptions) int {
	switch {
	case decision == string(DecisionAuto):
		return 0
	case decision != string(DecisionAsk):
		return 4
	case route == "self":
		return 1
	case ask != nil && ask.TwoPerson:
		return 3
	}

	return 2
}

func outcomeOf(d schema.Decision) string {
	out := fmt.Sprintf("%s %s by %s (enforced %t)", d.Decision, d.Route, d.RuleID, d.Enforced)
	if d.Would != nil {
		out += fmt.Sprintf(" would %s %s by %s", d.Would.Decision, d.Would.Route, d.Would.RuleID)
	}

	return out
}

// thenRank is the strictness of a then in the order of strictnessOf, written out in the test
// so that no property takes the order from the code under test (A.3.1, PR-28).
func thenRank(t Then) int {
	r := "self"
	if t.Ask.Approvers != "" {
		r = "approvers:" + t.Ask.Approvers
	}

	return strictnessOf(string(t.Decision), r, &schema.AskOptions{TwoPerson: t.Ask.TwoPerson})
}

// TestStrictnessIgnoresSkipNativePrompt pins the reading of A.3.1 that the order of the
// properties relies on, in the test and in the code: skip_native_prompt is no level of its own.
// Setting it is reported instead, by POL-I001 and by the weakening summary.
func TestStrictnessIgnoresSkipNativePrompt(t *testing.T) {
	t.Parallel()

	plain, skip := Then{Decision: DecisionAuto}, Then{Decision: DecisionAuto, SkipNativePrompt: true}
	equal(t, "order of the properties", []int{thenRank(plain), thenRank(skip)}, []int{0, 0})
	equal(t, "order of the evaluation", []int{strictness(plain), strictness(skip)}, []int{0, 0})
}

// describedRank is the strictness of the decision member of matched_rules (A.7).
func describedRank(s string) int {
	switch {
	case s == string(DecisionAuto):
		return 0
	case s == "ask(self)":
		return 1
	case strings.HasPrefix(s, "ask(approvers:") && strings.HasSuffix(s, ",two_person)"):
		return 3
	case strings.HasPrefix(s, "ask(approvers:"):
		return 2
	}

	return 4
}

// wholeRank maps a strictness to the order of whole, in which would carries no two_person.
func wholeRank(s int) int { return min(s, 2) + max(s-3, 0) }

// wouldIsStricter checks the invariant that combined relies on: would is present only when it
// is stricter than the decision (A.5.3), so it is never auto, and a blocked decision beside it
// was transformed.
func wouldIsStricter(d schema.Decision) string {
	w := d.Would
	transformed := d.UnattendedTransform != nil && *d.UnattendedTransform

	if w == nil {
		return ""
	}

	// would carries no two_person: a two-person would beside an ask of approvers ties.
	if s, ws := combined(d); w.Decision == string(DecisionAuto) || d.Decision == string(DecisionBlocked) && !transformed || ws < s || ws == s && s != 2 {
		return "the record carries a would that is not stricter than its decision: " + outcomeOf(d)
	}

	return ""
}

// combined is the strictness of the decision and of would as Combine left them, before the
// unattended transform turned an ask of route self into blocked: the transform is applied
// "after the whole decision is computed" (A.4.3) and "after Evaluate" (A.5.3), so the
// strictness order of Combine is the one in which the properties compare. The record tells
// which was transformed: would is set only when it is stricter than the decision (checked by
// wouldIsStricter), so with the transform flag a blocked decision was an ask of route self,
// and a blocked would was one exactly when the decision is auto.
func combined(d schema.Decision) (decision, would int) {
	transformed := d.UnattendedTransform != nil && *d.UnattendedTransform
	decision, would = strictnessOf(d.Decision, d.Route, d.Ask), -1

	if transformed && d.Decision == string(DecisionBlocked) {
		decision = 1
	}

	if w := d.Would; w != nil {
		if would = strictnessOf(w.Decision, w.Route, nil); transformed && w.Decision == string(DecisionBlocked) && d.Decision == string(DecisionAuto) {
			would = 1
		}
	}

	return decision, would
}

// enforcedOf is the strictness of what a record enforces: its decision when enforced is true,
// auto otherwise.
func enforcedOf(d schema.Decision) int {
	if s, _ := combined(d); d.Enforced {
		return s
	}

	return 0
}

// wholeOf is the strictness of what the whole policy decides: the stricter of the decision and
// would, in the order of wholeRank.
func wholeOf(d schema.Decision) int {
	s, w := combined(d)

	return wholeRank(max(s, w))
}

// below reports whether after is less strict than required, in what it enforces or in what
// the whole policy decides. Both are compared in Combine's order (see combined): the
// unattended transform is applied after the decision and is not monotone, because an ask of
// route self is turned into blocked while an ask of approvers is not. The unattended property
// checks the transform; the gap is a known open item.
func below(after schema.Decision, enforced, whole int) bool {
	return enforcedOf(after) < enforced || wholeOf(after) < whole
}

// relaxation is a relaxes/relaxable_by pair that the policy permits for a subject: the
// qualified ids of the relaxed rule and of the relaxing element, and the then of the latter.
type relaxation struct {
	target, by string
	then       Then
}

// oracle decides from the policy, not from a record, which relaxations ADR 0002 decision 4 and
// A.5.4 permit for a subject. It reads the compiled layers and their matchers: what matches is
// not the property under test, what may relax what is.
type oracle struct {
	p          *Policy
	s          Subject
	unattended bool
	// bound is the rank of the highest layer with a matching final rule: the elements of lower
	// layers take no part in the pass over all elements (would). enforcing is the same over the
	// final rules in enforce mode, which bind the pass over those only (hard, A.5.3).
	bound, enforcing int
}

func newOracle(tb testing.TB, pol genPolicy, s Subject) *oracle {
	tb.Helper()

	p := compiledFor(tb, Merge(pol.sources(), MergeOptions{RepoTrusted: true}))
	o := &oracle{p: p, s: s, unattended: s.Action == nil || s.Action.Session.Mode != "interactive", bound: ranks, enforcing: ranks}
	bind := func(l Layer, mode Mode) {
		o.bound = min(o.bound, rank(l))
		if mode == ModeEnforce {
			o.enforcing = min(o.enforcing, rank(l))
		}
	}

	for i, l := range p.Effective.Layers {
		for _, r := range o.rules(i) {
			if (r.Final || l.Layer == LayerBuiltin) && p.match(i, r.When, s) {
				bind(l.Layer, o.mode(i, r.Mode))
			}
		}
	}

	if fb := p.Effective.Default(s.Action, LayerUser, testDevice(tb).Builtin); fb.Final {
		bind(fb.Layer, p.Effective.Mode)
	}

	return o
}

// mode is EffMode of an element of layer i with the mode it states: builtin rules take the
// policy mode (A.5.3).
func (o *oracle) mode(i int, m Mode) Mode {
	if l := o.p.Effective.Layers[i]; l.Layer != LayerBuiltin {
		return cmp.Or(m, l.Mode)
	}

	return o.p.Effective.Mode
}

// rules are the rules of layer i that take part in the session of the subject.
func (o *oracle) rules(i int) []Rule {
	d := o.p.Effective.Layers[i].Doc
	if o.unattended && d.Unattended != nil {
		return slices.Concat(d.Rules, d.Unattended.Rules)
	}

	return d.Rules
}

// inForce returns the then of the rule with the qualified id when it matches and no final rule
// of a higher layer binds its layer.
func (o *oracle) inForce(id string) (Then, bool) {
	for i, l := range o.p.Effective.Layers {
		for _, r := range o.rules(i) {
			if l.Qualifier+r.ID == id {
				return r.Then, rank(l.Layer) <= o.bound && o.p.match(i, r.When, o.s)
			}
		}
	}

	return Then{}, false
}

// relaxations lists every permitted relaxation: a matching rule or valid exception with
// relaxes, not bound by a final rule in the pass over all elements, or in the pass over the
// enforce-mode elements when it and its target are in enforce mode, whose target (the rule with that id in the nearest layer
// above) matches, is neither final nor builtin, names the layer of the element in relaxable_by
// and is strictly stricter than it (A.5.3 step 3, A.5.4 items 1 to 4).
func (o *oracle) relaxations() []relaxation {
	var out []relaxation

	layers := o.p.Effective.Layers

	for i, l := range layers {
		type relaxer struct {
			id, relaxes string
			when        When
			then        Then
			mode        Mode
		}

		var xs []relaxer

		for _, r := range o.rules(i) {
			xs = append(xs, relaxer{r.ID, r.Relaxes, r.When, r.Then, o.mode(i, r.Mode)})
		}

		today := o.s.Now.In(o.p.matchers[i].zone).Format(time.DateOnly)
		for _, x := range l.Doc.Exceptions {
			if !o.s.Now.IsZero() && x.GrantedAt <= today && today <= x.Expires {
				xs = append(xs, relaxer{x.ID, x.Relaxes, x.When, x.Then, o.mode(i, "")})
			}
		}

		for _, x := range xs {
			if x.relaxes == "" || !o.p.match(i, x.when, o.s) {
				continue
			}

			for j := len(layers) - 1; j >= 0; j-- {
				k := slices.IndexFunc(o.rules(j), func(r Rule) bool { return r.ID == x.relaxes })
				if rank(layers[j].Layer) >= rank(l.Layer) || k < 0 {
					continue
				}

				t := o.rules(j)[k]
				free := rank(l.Layer) <= o.bound ||
					rank(l.Layer) <= o.enforcing && x.mode == ModeEnforce && o.mode(j, t.Mode) == ModeEnforce

				if free && !t.Final && layers[j].Layer != LayerBuiltin && slices.Contains(t.RelaxableBy, l.Layer) &&
					thenRank(x.then) < thenRank(t.Then) && o.p.match(j, t.When, o.s) {
					out = append(out, relaxation{target: layers[j].Qualifier + t.ID, by: l.Qualifier + x.id, then: x.then})
				}

				break
			}
		}
	}

	return out
}

// unpermitted says which relaxation the record shows that the oracle does not permit, or "".
func unpermitted(d schema.Decision, permitted []relaxation) string {
	for _, m := range d.MatchedRules {
		if m.Status == statusRelaxed && !slices.ContainsFunc(permitted, func(r relaxation) bool { return r.target == m.RuleID && r.by == m.RelaxedBy }) {
			return fmt.Sprintf("the record relaxes %s by %s, which no relaxes/relaxable_by pair permits: %s", m.RuleID, m.RelaxedBy, outcomeOf(d))
		}
	}

	return ""
}

// addedRelaxations are the permitted relaxations of after that before does not have.
func addedRelaxations(before, after []relaxation) []relaxation {
	return slices.DeleteFunc(slices.Clone(after), func(r relaxation) bool { return slices.Contains(before, r) })
}

// relaxedBound is how strict a record must stay after the relaxations fired: a relaxation
// replaces the one rule it names and reaches no further (A.5.4 item 3), so the whole decision
// is at least as strict as each relaxing element and as each element that took part before
// (applied, shadowed or observe_only, of a layer that no final rule binds) other than the
// relaxed rules, and the enforced decision at least as strict as each such enforce-mode element.
// When the enforce pass decided (mode enforce and not auto), every observe-mode element is
// observe_only whether or not it took part, so observe_only counts only otherwise.
func relaxedBound(before schema.Decision, fired []relaxation, bound int) (enforced, whole int) {
	for _, r := range fired {
		whole = max(whole, thenRank(r.then))
	}

	took := []string{statusApplied, statusShadowed, statusObserved}
	if before.Mode == string(ModeEnforce) && before.Decision != string(DecisionAuto) {
		took = took[:2]
	}

	for _, m := range before.MatchedRules {
		if rank(Layer(m.Layer)) > bound || slices.ContainsFunc(fired, func(r relaxation) bool { return r.target == m.RuleID }) ||
			!slices.Contains(took, m.Status) {
			continue
		}

		whole = max(whole, describedRank(m.Decision))
		if m.Mode == string(ModeEnforce) {
			enforced = max(enforced, describedRank(m.Decision))
		}
	}

	return enforced, wholeRank(whole)
}

// defaultAbove independently folds A.4.3 for the generated vocabulary. It calls neither
// Merge nor Evaluate nor DefaultAbove: a defect in the production default fold must not
// lower the expected floor. The generator supplies ordered layers with one organisation
// document, no registry entries and no file actions; unsupported shapes fail explicitly.
func defaultAbove(tb testing.TB, pol genPolicy, l Layer, s Subject) int {
	tb.Helper()

	if s.Action == nil {
		return 4
	}

	key, value := s.Action.Kind, DecisionAsk
	switch key {
	case "shell":
		key = "unknown"
		if sh := s.Action.Shell; sh != nil {
			key = sh.Class
		}

		switch key {
		case "read", "local":
			value = DecisionAuto
		case "outbound":
			value = DecisionBlocked
		case "publish":
		default:
			key = "unknown"
		}
	case "subagent":
		value = DecisionAuto
	case "mcp_call", "net_fetch":
	default:
		tb.Fatalf("default oracle does not support action kind %q", key)
	}

	selected := func(d *Defaults, unlisted Decision) Decision {
		if key == "mcp_call" {
			return unlisted
		}

		if d == nil {
			return ""
		}

		switch key {
		case "net_fetch":
			return d.NetFetch
		case "subagent":
			return d.Subagent
		}

		if d.Shell == nil {
			return ""
		}

		return map[string]Decision{
			"read": d.Shell.Read, "local": d.Shell.Local, "publish": d.Shell.Publish,
			"outbound": d.Shell.Outbound, "unknown": d.Shell.Unknown,
		}[key]
	}

	layers := []Layer{LayerBuiltin, LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser}
	for _, unattended := range []bool{false, true} {
		if unattended && s.Action.Session.Mode == "interactive" {
			break
		}

		for _, source := range pol {
			d := source.doc
			if slices.Index(layers, d.Layer) >= slices.Index(layers, l) {
				continue
			}

			defaults, unlisted := d.Defaults, Decision("")
			if d.MCP != nil {
				if len(d.MCP.Servers) != 0 {
					tb.Fatal("default oracle does not support registry entries")
				}

				unlisted = d.MCP.Unlisted
			}

			if unattended {
				if d.Unattended == nil {
					continue
				}

				defaults, unlisted = d.Unattended.Defaults, ""
				if d.Unattended.MCP != nil {
					unlisted = d.Unattended.MCP.Unlisted
				}
			}

			if next := selected(defaults, unlisted); next != "" &&
				(d.Layer == LayerOrg || thenRank(Then{Decision: next}) >= thenRank(Then{Decision: value})) {
				value = next
			}
		}
	}

	return thenRank(Then{Decision: value})
}

// TestDefaultFloorOracle anchors the independent fold to explicit A.4.3 examples. The
// constant-auto negative control must be rejected, even when no matching rule survives.
func TestDefaultFloorOracle(t *testing.T) {
	t.Parallel()

	doc := func(l Layer, decision Decision) genDoc {
		return genDoc{doc: Document{Layer: l, Defaults: &Defaults{NetFetch: decision}}}
	}
	orgAsk, orgAuto, orgBlock := doc(LayerOrg, DecisionAsk), doc(LayerOrg, DecisionAuto), doc(LayerOrg, DecisionBlocked)
	teamAuto, teamBlock := doc(LayerTeam, DecisionAuto), doc(LayerTeam, DecisionBlocked)
	orgUnattended := doc(LayerOrg, DecisionBlocked)
	orgUnattended.doc.Unattended = &Unattended{Defaults: &Defaults{NetFetch: DecisionAsk}}
	teamUnattended := doc(LayerTeam, DecisionAsk)
	teamUnattended.doc.Unattended = &Unattended{Defaults: &Defaults{NetFetch: DecisionAuto}}

	for _, tc := range []struct {
		name string
		pol  genPolicy
		at   Layer
		mode string
		want int
	}{
		{"product default", nil, LayerUser, "interactive", 1},
		{"organisation replaces product", genPolicy{orgAuto}, LayerUser, "interactive", 0},
		{"organisation tightens product", genPolicy{orgBlock}, LayerUser, "interactive", 4},
		{"lower cannot loosen", genPolicy{orgBlock, teamAuto}, LayerUser, "interactive", 4},
		{"lower tightens", genPolicy{orgAsk, teamBlock}, LayerUser, "interactive", 4},
		{"strictly above only", genPolicy{orgAsk, teamBlock}, LayerTeam, "interactive", 1},
		{"unattended starts at interactive", genPolicy{orgBlock}, LayerUser, "unattended", 4},
		{"unattended top replaces", genPolicy{orgUnattended}, LayerUser, "unattended", 1},
		{"unattended lower cannot loosen", genPolicy{orgBlock, teamUnattended}, LayerUser, "unattended", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Subject{Action: &schema.Action{Kind: "net_fetch", Session: schema.Session{Mode: tc.mode}}}
			got := defaultAbove(t, tc.pol, tc.at, s)
			equal(t, "independent default floor", got, tc.want)
		})
	}
}

func isDefault(rule string) bool { return strings.HasPrefix(rule, "default/") }

// shuffled is p with the documents, the rules, the unattended rules, the exceptions and the
// members of every list matcher and of relaxable_by in an order drawn from seed.
func shuffled(p genPolicy, seed uint64) genPolicy {
	r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // G404: deterministic test generator, not a secret
	mix := func(n int, swap func(i, j int)) { r.Shuffle(n, swap) }
	list := func(l []string) []string {
		l = slices.Clone(l)
		mix(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })

		return l
	}
	when := func(w When) When {
		w.Kind, w.Client, w.Class, w.TagsAny = list(w.Kind), list(w.Client), list(w.Class), list(w.TagsAny)
		w.Program, w.Subcommand, w.ArgsMatch, w.ArgsMatchNone = list(w.Program), list(w.Subcommand), list(w.ArgsMatch), list(w.ArgsMatchNone)

		if w.MCP != nil {
			m := *w.MCP
			m.Server, m.Tool = list(m.Server), list(m.Tool)
			w.MCP = &m
		}

		if w.Time != nil {
			t := *w.Time
			t.Within = list(t.Within)
			w.Time = &t
		}

		return w
	}
	rules := func(rs []Rule) []Rule {
		rs = slices.Clone(rs)
		for i := range rs {
			rs[i].When = when(rs[i].When)
			rs[i].RelaxableBy = slices.Clone(rs[i].RelaxableBy)
			mix(len(rs[i].RelaxableBy), func(a, b int) {
				rs[i].RelaxableBy[a], rs[i].RelaxableBy[b] = rs[i].RelaxableBy[b], rs[i].RelaxableBy[a]
			})
		}

		mix(len(rs), func(i, j int) { rs[i], rs[j] = rs[j], rs[i] })

		return rs
	}

	out := slices.Clone(p)
	for i := range out {
		d := &out[i].doc
		d.Rules = rules(d.Rules)

		if d.Unattended != nil {
			u := *d.Unattended
			u.Rules = rules(u.Rules)
			d.Unattended = &u
		}

		d.Exceptions = slices.Clone(d.Exceptions)
		for j := range d.Exceptions {
			d.Exceptions[j].When = when(d.Exceptions[j].When)
		}

		mix(len(d.Exceptions), func(a, b int) { d.Exceptions[a], d.Exceptions[b] = d.Exceptions[b], d.Exceptions[a] })
	}

	mix(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

	return out
}

// orderIndependence: shuffling documents, rules, tool globs and list members never changes the
// record (ADR 0002 decision 1, NFR-0.10).
func orderIndependence(tb testing.TB, eval evaluator, c propCase) string {
	want := jcs(tb, eval(tb, c.pol.sources(), c.s))
	if got := jcs(tb, eval(tb, shuffled(c.pol, c.seed).sources(), c.s)); !bytes.Equal(got, want) {
		return fmt.Sprintf("the shuffled policy decides differently:\n  original %s\n  shuffled %s", want, got)
	}

	return ""
}

// TestPropertyOrderIndependence: policy-language A.14, order independence.
func TestPropertyOrderIndependence(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawCase, orderIndependence, 100, false)
}

// added is the id of the rule that the monotonicity property adds.
const added = "rx"

// drawAdded draws a case whose policy has one more rule, with the id rx, in one of its
// documents below builtin: neither final nor a relaxation.
func drawAdded(g *drawer) propCase {
	c := drawCase(g)
	i := g.r.IntN(len(c.pol))
	if c.pol[i].doc.Layer == LayerBuiltin {
		i++ // the organisation document follows builtin
	}

	r := genRule(g, added, c.pol[i].doc.Layer)
	r.Final, r.Relaxes = false, ""

	d := &c.pol[i].doc
	if g.chance(20) && d.Unattended != nil {
		u := *d.Unattended
		u.Rules = append(slices.Clone(u.Rules), r)
		d.Unattended = &u

		return c
	}

	d.Rules = append(slices.Clone(d.Rules), r)

	// Often an element of a lower document relaxes the added rule.
	if lower := slices.IndexFunc(c.pol, func(x genDoc) bool { return rank(x.doc.Layer) > rank(d.Layer) }); lower >= 0 && g.chance(50) {
		plantRelaxation(g, c.pol, i, len(d.Rules)-1, lower+g.r.IntN(len(c.pol)-lower))
	}

	return c
}

// withoutAdded is p without the rule rx, whether p has exactly one such rule that is neither
// final nor a relaxation, and the layer of its document.
func withoutAdded(p genPolicy) (genPolicy, bool, Layer) {
	out, n, in := slices.Clone(p), 0, Layer("")
	drop := func(rs []Rule) []Rule {
		return slices.DeleteFunc(slices.Clone(rs), func(r Rule) bool {
			if r.ID == added {
				n++
				if r.Final || r.Relaxes != "" {
					n += 2
				}
			}

			return r.ID == added
		})
	}

	for i := range out {
		d := &out[i].doc
		if d.Layer == LayerBuiltin {
			continue
		}

		before := n
		d.Rules = drop(d.Rules)

		if d.Unattended != nil {
			u := *d.Unattended
			u.Rules = drop(u.Rules)
			d.Unattended = &u
		}

		if n != before {
			in = d.Layer
		}
	}

	return out, n == 1, in
}

// checkRelaxed returns the relaxations that the oracle permits with the addition and not
// without it, and the rank of the layers that no final rule binds with the addition. Which
// relaxations fire comes from the policy, not from the record: a relaxation in the pass over
// all elements is not shown in a record whose statuses are those of the enforce pass (A.5.3).
// The record is checked against the oracle: every relaxation it shows must be permitted, and
// its would must be stricter than its decision.
func checkRelaxed(tb testing.TB, base, full genPolicy, s Subject, before, after schema.Decision) ([]relaxation, int, string) {
	tb.Helper()

	o := newOracle(tb, full, s)
	was, is := newOracle(tb, base, s).relaxations(), o.relaxations()

	if msg := unpermitted(before, was); msg != "" {
		return nil, 0, "without the addition " + msg
	}

	if msg := unpermitted(after, is); msg != "" {
		return nil, 0, msg
	}

	for _, d := range []schema.Decision{before, after} {
		if msg := wouldIsStricter(d); msg != "" {
			return nil, 0, msg
		}
	}

	return addedRelaxations(was, is), o.bound, ""
}

// monotonicity: adding a rule that is neither final nor a relaxation never makes a decision
// less strict (ADR 0002 consequences, PR-27, PR-28), with two exceptions that the policy, not
// the record, decides. Where a default decided, the rule replaces it, but never below the
// default of the layers above its own (A.5.4 item 5; A.5.3 step 5 applies only "if Layer(c')
// is below the top layer", so a rule of the top layer may replace a default with anything,
// and the floor is the independent defaultAbove, not production code); and a lower element
// that the oracle permits to relax the added rule replaces it (A.5.4 item 3). In every case
// the whole decision is at least as strict as the added rule when it matches and is neither
// bound by a final rule nor relaxed. A case that requires nothing of the record (a top-layer
// rule that replaced a default and does not match) is counted as vacuous.
func monotonicity(tb testing.TB, eval evaluator, c propCase) string {
	base, ok, layer := withoutAdded(c.pol)
	if !ok {
		return vacuous
	}

	before, after := eval(tb, base.sources(), c.s), eval(tb, c.pol.sources(), c.s)

	fired, bound, msg := checkRelaxed(tb, base, c.pol, c.s, before, after)
	if msg != "" {
		return msg
	}

	enforced, whole := enforcedOf(before), wholeOf(before)

	if len(fired) > 0 {
		enforced, whole = relaxedBound(before, fired, bound)
	} else {
		floor := 0
		if layer != LayerOrg { // the top layer of every generated policy
			floor = defaultAbove(tb, base, layer, c.s)
		}

		// The floor lowers each comparison only where a default decided it: the enforced one
		// by the decision, the whole one by would when it is present.
		if isDefault(before.RuleID) {
			enforced = min(enforced, floor)
		}

		decider := before.RuleID
		if before.Would != nil {
			decider = before.Would.RuleID
		}

		if isDefault(decider) {
			whole = min(whole, wholeRank(floor))
		}

		o := newOracle(tb, c.pol, c.s)
		for _, l := range o.p.Effective.Layers {
			if then, in := o.inForce(l.Qualifier + added); in {
				whole = max(whole, wholeRank(thenRank(then)))
			}
		}
	}

	if below(after, enforced, whole) {
		return fmt.Sprintf("adding rule %s loosens %s to %s (required: enforced %d, whole %d)", added, outcomeOf(before), outcomeOf(after), enforced, whole)
	}

	return holdsWith(fired, enforced, whole)
}

// holdsWith is the marker of a case of monotonicity or layer safety that holds: relaxedHolds
// when a permitted relaxation fired, vacuous when nothing was required of the record.
func holdsWith(fired []relaxation, enforced, whole int) string {
	switch {
	case len(fired) > 0:
		return relaxedHolds
	case enforced == 0 && whole == 0:
		return vacuous
	}

	return ""
}

// TestPropertyMonotonicity: policy-language A.14, monotonicity.
func TestPropertyMonotonicity(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawAdded, monotonicity, minAssertedMonotonicity, true)
}

// drawLower draws a case whose last document is of a layer below every other document of the
// policy, which keeps its organisation document.
func drawLower(g *drawer) propCase {
	c := drawCase(g)
	l := pick(g, LayerSystem, LayerTeam, LayerRepo, LayerUser)
	c.pol = slices.DeleteFunc(c.pol, func(d genDoc) bool { return rank(d.doc.Layer) >= rank(l) })
	c.pol = append(c.pol, genLayerDoc(g, l, "low"))

	// Often an element of the lower document relaxes a rule of a document above it.
	if hi := g.r.IntN(len(c.pol) - 1); g.chance(70) {
		plantRelaxation(g, c.pol, hi, g.r.IntN(len(c.pol[hi].doc.Rules)+1)-1, len(c.pol)-1)
	}

	return c
}

// layerSafety: adding a document of a lower layer never makes a decision less strict, unless
// a relaxes/relaxable_by pair permits it (ADR 0002 decision 4, PR-27, PR-31). Whether a pair
// permits it comes from the policy (oracle), not from the record: every relaxation the record
// shows must be one the oracle permits, and a permitted relaxation loosens no further than the
// rule it names (relaxedBound).
func layerSafety(tb testing.TB, eval evaluator, c propCase) string {
	if len(c.pol) < 2 {
		return vacuous
	}

	low := c.pol[len(c.pol)-1]
	base := c.pol[:len(c.pol)-1]

	if !slices.ContainsFunc(base, func(d genDoc) bool { return d.doc.Layer == LayerOrg }) ||
		slices.ContainsFunc(base, func(d genDoc) bool { return rank(d.doc.Layer) >= rank(low.doc.Layer) }) {
		return vacuous
	}

	before, after := eval(tb, base.sources(), c.s), eval(tb, c.pol.sources(), c.s)

	fired, bound, msg := checkRelaxed(tb, base, c.pol, c.s, before, after)
	if msg != "" {
		return msg
	}

	enforced, whole := enforcedOf(before), wholeOf(before)
	if len(fired) > 0 {
		enforced, whole = relaxedBound(before, fired, bound)
	}

	if below(after, enforced, whole) {
		return fmt.Sprintf("adding the %s document loosens %s to %s (required: enforced %d, whole %d)", low.doc.Layer, outcomeOf(before), outcomeOf(after), enforced, whole)
	}

	return holdsWith(fired, enforced, whole)
}

// TestPropertyLayerSafety: policy-language A.14, layer safety.
func TestPropertyLayerSafety(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawLower, layerSafety, minAssertedLayerSafety, true)
}

// observing is p with every document and every rule in observe mode: a rule states observe
// or, every other one, inherits it from its document.
func observing(p genPolicy) genPolicy {
	out := slices.Clone(p)
	set := func(rs []Rule) []Rule {
		rs = slices.Clone(rs)
		for i := range rs {
			rs[i].Mode = []Mode{"", ModeObserve}[i%2]
		}

		return rs
	}

	for i := range out {
		d := &out[i].doc
		d.Mode, d.Rules = ModeObserve, set(d.Rules)

		if d.Unattended != nil {
			u := *d.Unattended
			u.Rules = set(u.Rules)
			d.Unattended = &u
		}
	}

	return out
}

// observeNeverEnforces: with every mode observe, no decision other than auto is enforced
// (PR-6, FR-3.9).
func observeNeverEnforces(tb testing.TB, eval evaluator, c propCase) string {
	d := eval(tb, observing(c.pol).sources(), c.s)
	if d.Decision == string(DecisionAuto) {
		return vacuous // the property speaks of non-auto decisions only
	}

	if d.Enforced || d.Mode != string(ModeObserve) {
		return "an observing policy enforces " + outcomeOf(d) + " in mode " + d.Mode
	}

	return ""
}

// TestPropertyObserveNeverEnforces: policy-language A.14, observe never enforces.
func TestPropertyObserveNeverEnforces(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawCase, observeNeverEnforces, minAssertedObserve, false)
}

// drawUnattended draws a case whose session is not interactive.
func drawUnattended(g *drawer) propCase {
	c := drawCase(g)
	a := *c.s.Action
	a.Session.Mode = pick(g, "unattended", "unattended", "", "batch")
	c.s.Action = &a

	return c
}

// unattended: in a session that is not interactive no record asks the person at the keyboard,
// neither in its decision nor in would (PR-5, ADR 0002 decision 6).
func unattended(tb testing.TB, eval evaluator, c propCase) string {
	d := eval(tb, c.pol.sources(), c.s)

	switch {
	case d.SessionMode != "unattended":
		return fmt.Sprintf("session mode %q is recorded as %q", c.s.Action.Session.Mode, d.SessionMode)
	case d.Decision == string(DecisionAsk) && d.Route == "self":
		return "an unattended record asks self: " + outcomeOf(d)
	case d.Would != nil && d.Would.Decision == string(DecisionAsk) && d.Would.Route == "self":
		return "an unattended record would ask self: " + d.Would.RuleID
	}

	return ""
}

// TestPropertyUnattendedNeverAsksSelf: policy-language A.14, unattended.
func TestPropertyUnattendedNeverAsksSelf(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawUnattended, unattended, 100, false)
}

// determinism: two evaluations, and evaluations of one compiled policy from several goroutines
// at once, give byte-identical records in canonical JSON (NFR-0.10). The concurrent calls
// expose state shared between calls (with -race, also unsynchronised state); a dependence on
// the wall clock, which two calls a microsecond apart cannot expose, is excluded by
// TestEvaluateReadsNoClock. policy_hash is part of the record, so the evaluator must merge and
// compile the documents anew for each call and leave the computed hash in place (evaluateBound).
func determinism(tb testing.TB, eval evaluator, c propCase) string {
	d := eval(tb, c.pol.sources(), c.s)
	if !isDigest(d.PolicyHash) || d.PolicyHash == fixedHash {
		return fmt.Sprintf("the record carries no computed policy_hash: %q", d.PolicyHash)
	}

	first, second := jcs(tb, d), jcs(tb, eval(tb, c.pol.sources(), c.s))
	if !bytes.Equal(first, second) {
		return fmt.Sprintf("two evaluations differ:\n  %s\n  %s", first, second)
	}

	p := boundFor(tb, c.pol.sources())
	want := jcs(tb, p.Evaluate(c.s))
	records := make([][]byte, 4)

	var wg sync.WaitGroup
	for i := range records {
		wg.Go(func() { records[i], _ = canon.Marshal(p.Evaluate(c.s)) })
	}

	wg.Wait()

	for _, got := range records {
		if !bytes.Equal(got, want) {
			return fmt.Sprintf("concurrent evaluations of one compiled policy differ:\n  %s\n  %s", want, got)
		}
	}

	return ""
}

// TestPropertyDeterminism: NFR-0.10, two evaluations give byte-identical JCS records.
func TestPropertyDeterminism(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluateBound, drawCase, determinism, 100, false)
}

// clockReads lists the reads of the wall clock, of a random source and the goroutine starts in
// a Go source file, by line: the ways in which Evaluate's record could depend on the time of
// day or on scheduling (NFR-0.10) that no pair of evaluations can reliably expose.
func clockReads(name string, src any) ([]string, error) {
	fset := gotoken.NewFileSet()

	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	var out []string

	for _, imp := range f.Imports {
		if path := strings.Trim(imp.Path.Value, `"`); path == "math/rand" || path == "math/rand/v2" || path == "crypto/rand" {
			out = append(out, fmt.Sprintf("%s: imports %s", fset.Position(imp.Pos()), path))
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.GoStmt:
			out = append(out, fmt.Sprintf("%s: starts a goroutine", fset.Position(x.Pos())))
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name == "time" &&
				slices.Contains([]string{"Now", "Since", "Until", "After", "Tick", "NewTimer", "NewTicker"}, x.Sel.Name) {
				out = append(out, fmt.Sprintf("%s: calls time.%s", fset.Position(x.Pos()), x.Sel.Name))
			}
		}

		return true
	})

	return out, nil
}

// TestEvaluateReadsNoClock: no source file of the package reads the wall clock or a random
// source or starts a goroutine (NFR-0.10: no time-of-day dependence except explicit time
// conditions, which read Subject.Now). The negative control is a source that does each.
func TestEvaluateReadsNoClock(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files: %v", err)
	}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		reads, err := clockReads(name, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		for _, r := range reads {
			t.Error(r)
		}
	}

	broken := "package p\nimport (\"math/rand\"; \"time\")\nfunc f() int64 { go f(); return time.Now().Unix() + rand.Int63() }\n"
	if reads, err := clockReads("broken.go", broken); err != nil || len(reads) != 3 {
		t.Errorf("negative control: got %q, %v; want the import, the goroutine and time.Now", reads, err)
	}
}

// withoutOutdated is p without every exception that is not valid at now in its document's
// zone (UTC without a time block, A.5.4 item 4): expired, or granted later. Both dates are
// inclusive. A zone that does not load fails the test instead of skipping the case.
func withoutOutdated(tb testing.TB, p genPolicy, now time.Time) (genPolicy, int) {
	tb.Helper()

	out, n := slices.Clone(p), 0

	for i := range out {
		d := &out[i].doc
		zone := time.UTC

		if d.Time != nil && d.Time.Zone != "" {
			z, err := time.LoadLocation(d.Time.Zone)
			if err != nil {
				tb.Fatalf("time zone %q does not load: %v", d.Time.Zone, err)
			}

			zone = z
		}

		today := now.In(zone).Format(time.DateOnly)
		d.Exceptions = slices.DeleteFunc(slices.Clone(d.Exceptions), func(x Exception) bool {
			outdated := x.Expires < today || today < x.GrantedAt
			if outdated {
				n++
			}

			return outdated
		})
	}

	return out, n
}

// exceptionExpiry: an exception that has expired, or is not yet granted, changes nothing in
// the record (A.5.4 item 4, PR-30).
func exceptionExpiry(tb testing.TB, eval evaluator, c propCase) string {
	valid, n := withoutOutdated(tb, c.pol, c.s.Now)
	if n == 0 {
		return vacuous
	}

	if with, without := jcs(tb, eval(tb, c.pol.sources(), c.s)), jcs(tb, eval(tb, valid.sources(), c.s)); !bytes.Equal(with, without) {
		return fmt.Sprintf("%d outdated exceptions change the record:\n  with    %s\n  without %s", n, with, without)
	}

	return ""
}

// TestPropertyExpiredExceptionChangesNothing: policy-language A.14, exceptions.
func TestPropertyExpiredExceptionChangesNothing(t *testing.T) {
	t.Parallel()
	checkProperty(t, evaluate, drawCase, exceptionExpiry, minAssertedExpiry, false)
}

// TestExceptionValidityInDocumentZone: an exception is valid from granted_at to expires
// inclusive, in the zone of its own document (A.5.4 item 4), not in UTC and not in the zone of
// the organisation. The user document is in Berlin (UTC+1 in November); 2026-11-24T22:30Z is
// the last hour of the expiry day there and 2026-11-24T23:30Z the first of the next day.
func TestExceptionValidityInDocumentZone(t *testing.T) {
	t.Parallel()

	org := Document{Layer: LayerOrg, File: "org.yaml", Version: 1, Mode: ModeEnforce, Rules: []Rule{{
		ID: "r0", When: When{Kind: []string{"net_fetch"}}, Then: Then{Decision: DecisionAsk},
		RelaxableBy: []Layer{LayerUser}, Reason: "Ask.",
	}}}
	user := Document{Layer: LayerUser, File: "user.yaml", Version: 1, Mode: ModeEnforce, Exceptions: []Exception{{
		ID: "exc-00000001", Relaxes: "r0", When: When{Kind: []string{"net_fetch"}}, Then: Then{Decision: DecisionAuto},
		Reason: "Exception.", GrantedAt: "2026-11-20", Expires: "2026-11-24",
	}}}

	for _, tc := range []struct {
		name string
		zone string
		at   time.Time
		want Decision
	}{
		{"granted day, first minute in Berlin", "Europe/Berlin", time.Date(2026, 11, 19, 23, 0, 0, 0, time.UTC), DecisionAuto},
		{"day before granted in Berlin", "Europe/Berlin", time.Date(2026, 11, 19, 22, 30, 0, 0, time.UTC), DecisionAsk},
		{"expiry day, last hour in Berlin", "Europe/Berlin", time.Date(2026, 11, 24, 22, 30, 0, 0, time.UTC), DecisionAuto},
		{"day after expiry in Berlin, expiry day in UTC", "Europe/Berlin", time.Date(2026, 11, 24, 23, 30, 0, 0, time.UTC), DecisionAsk},
		{"expiry day in UTC without a time block", "", time.Date(2026, 11, 24, 23, 30, 0, 0, time.UTC), DecisionAuto},
		{"day after expiry in UTC, expiry day in Los Angeles", "America/Los_Angeles", time.Date(2026, 11, 25, 0, 30, 0, 0, time.UTC), DecisionAuto},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := user
			if tc.zone != "" {
				u.Time = &Time{Zone: tc.zone}
			}

			s := Subject{Action: &schema.Action{
				Kind: "net_fetch", Client: "claude-code", Fingerprint: pushPrint,
				Session: schema.Session{Mode: "interactive"},
			}, Now: tc.at}
			d := evaluate(t, genPolicy{{doc: org}, {doc: u}}.sources(), s)
			equal(t, "decision", d.Decision, string(tc.want))
		})
	}
}

// corruptFirstMatchRecord overwrites Evaluate's decision, route and rule id with those of
// the first matching rule in the order of the documents and of their rules: the ordered first
// match that ADR 0002 rejects, as a sabotage of the record, kept as a permanent control of the
// order-independence property. It is not Combine with strictest replaced by first match:
// TestCombineStrictestSelection substitutes that at the combine seam.
func corruptFirstMatchRecord(tb testing.TB, docs []Source, s Subject) schema.Decision {
	tb.Helper()

	p := compiledFor(tb, Merge(docs, MergeOptions{RepoTrusted: true}))
	d := Evaluate(s, p)

	for _, src := range docs {
		i := slices.IndexFunc(p.Effective.Layers, func(l EffectiveLayer) bool { return l.Doc.File == src.Doc.File })
		if i < 0 {
			continue
		}

		for _, r := range src.Doc.Rules {
			if p.match(i, r.When, s) {
				d.Decision, d.Route, d.RuleID = string(word(r.Then)), route(r.Then), p.Effective.Layers[i].Qualifier+r.ID

				return d
			}
		}
	}

	return d
}

// TestNegativeControlsOfTheProperties: each property catches an evaluator broken in the way it
// guards against, and reports a shrunk counter-example.
func TestNegativeControlsOfTheProperties(t *testing.T) {
	t.Parallel()

	calls := 0
	for _, tc := range []struct {
		name string
		draw func(*drawer) propCase
		prop property
		eval evaluator
	}{
		{"record overwritten with first matching rule", drawCase, orderIndependence, corruptFirstMatchRecord},
		{"loosest wins", drawAdded, monotonicity, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluate(tb, docs, s)
			if slices.ContainsFunc(d.MatchedRules, func(m schema.MatchedRule) bool { return m.Decision == string(DecisionAuto) }) {
				d.Decision, d.Route, d.Would = string(DecisionAuto), "", nil
			}

			return d
		}},
		{"the lowest layer decides", drawLower, layerSafety, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluate(tb, docs, s)
			if n := len(d.MatchedRules); n > 0 && d.MatchedRules[n-1].Decision == string(DecisionAuto) {
				d.Decision, d.Route, d.Would = string(DecisionAuto), "", nil
			}

			return d
		}},
		{"relaxable_by not checked", drawLower, layerSafety, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			for i, src := range docs { // every rule names every lower layer: any relaxes is accepted
				doc := *src.Doc
				doc.Rules = slices.Clone(doc.Rules)

				for j := range doc.Rules {
					doc.Rules[j].RelaxableBy = []Layer{LayerSystem, LayerTeam, LayerRepo, LayerUser}
				}

				docs[i].Doc = &doc
			}

			return evaluate(tb, docs, s)
		}},
		{"no default floor", drawAdded, monotonicity, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluate(tb, docs, s) // a rule that step 5 rejected decides after all
			if i := slices.IndexFunc(d.MatchedRules, func(m schema.MatchedRule) bool {
				return m.Status == statusRejected && m.Decision == string(DecisionAuto)
			}); i >= 0 && isDefault(d.RuleID) {
				d.Decision, d.Route, d.RuleID, d.DefaultUsed, d.Would = string(DecisionAuto), "", d.MatchedRules[i].RuleID, "", nil
			}

			return d
		}},
		{"observe mode enforced", drawCase, observeNeverEnforces, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluate(tb, docs, s)
			d.Enforced = true

			return d
		}},
		{"no unattended transform", drawUnattended, unattended, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluate(tb, docs, s)
			if d.UnattendedTransform != nil && d.Decision == string(DecisionBlocked) {
				d.Decision, d.Route = string(DecisionAsk), "self"
			}

			return d
		}},
		{"a record that varies between calls", drawCase, determinism, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluateBound(tb, docs, s)
			if calls++; calls%2 == 0 {
				slices.Reverse(d.MatchedRules)
				d.MatchedRules = append(d.MatchedRules, schema.MatchedRule{RuleID: "org/varies", Status: statusShadowed})
			}

			return d
		}},
		{"a policy_hash over an unordered list", drawCase, determinism, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			d := evaluateBound(tb, docs, s) // the names of the windows in the order of a map
			names := []string{"night", "office"}
			if calls++; calls%2 == 0 {
				slices.Reverse(names)
			}

			d.PolicyHash = Digest([]byte(d.PolicyHash + strings.Join(names, ",")))

			return d
		}},
		{"a constant policy_hash", drawCase, determinism, evaluate},
		{"expiry ignored", drawCase, exceptionExpiry, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			for i, src := range docs {
				doc := *src.Doc
				doc.Exceptions = slices.Clone(doc.Exceptions)

				for j := range doc.Exceptions {
					doc.Exceptions[j].GrantedAt, doc.Exceptions[j].Expires = "2000-01-01", "2099-12-31"
				}

				docs[i].Doc = &doc
			}

			return evaluate(tb, docs, s)
		}},
		{"exception validity read in UTC", drawCase, exceptionExpiry, func(tb testing.TB, docs []Source, s Subject) schema.Decision {
			for i, src := range docs { // every zone dropped: the dates of exceptions are read in UTC
				doc := *src.Doc
				if doc.Time != nil {
					tm := *doc.Time
					tm.Zone = ""
					doc.Time = &tm
				}

				docs[i].Doc = &doc
			}

			return evaluate(tb, docs, s)
		}},
	} {
		if msg, _ := runProperty(t, 2000, tc.eval, tc.draw, tc.prop); !strings.Contains(msg, "shrunk counter-example") {
			t.Errorf("%s: the property did not catch the broken evaluator", tc.name)
		} else {
			t.Logf("%s:\n%s", tc.name, msg)
		}
	}
}

// combineSelectionViolation checks step 4 directly. Evaluate sorts matches by layer and id,
// so shuffling source rules alone cannot expose a first-match mutation inside combine.
// These candidates share a layer and have no final rules, relaxations or default floor.
func combineSelectionViolation(combine func([]element) (outcome, bool)) string {
	candidates := []element{
		{id: "org/allow", layer: LayerOrg, then: Then{Decision: DecisionAuto}, mode: ModeEnforce},
		{id: "org/deny", layer: LayerOrg, then: Then{Decision: DecisionBlocked}, mode: ModeEnforce},
	}

	for _, reversed := range []bool{false, true} {
		m := slices.Clone(candidates)
		if reversed {
			slices.Reverse(m)
		}

		got, exists := combine(m)
		if !exists || got.then.Decision != DecisionBlocked || got.rule != "org/deny" {
			return fmt.Sprintf("reversed=%t: got exists=%t decision=%s rule=%s; want exists=true decision=blocked rule=org/deny",
				reversed, exists, got.then.Decision, got.rule)
		}
	}

	return ""
}

// TestCombineStrictestSelection checks the real Combine entry point, including the
// ordering that Evaluate's canonical sort would hide from the end-to-end shuffle property.
// The permanent negative control substitutes first-match selection at this narrow seam;
// it is not the scratch-branch mutation of production Combine required by AC2.
func TestCombineStrictestSelection(t *testing.T) {
	t.Parallel()
	p := compiledFor(t, Merge(genPolicy{{doc: Document{Layer: LayerOrg, File: "org.yaml", Mode: ModeEnforce}}}.sources(), MergeOptions{}))
	first := func(m []element) (outcome, bool) {
		return outcome{then: m[0].then, rule: m[0].id, mode: m[0].mode}, true
	}
	t.Run("production", func(t *testing.T) {
		if msg := combineSelectionViolation(func(m []element) (outcome, bool) {
			return p.combine(m, nil, false)
		}); msg != "" {
			t.Fatal(msg)
		}
	})
	t.Run("first_match_negative_control", func(t *testing.T) {
		if msg := combineSelectionViolation(first); msg == "" {
			t.Fatal("first-match selection escaped the strictest-selection check")
		} else {
			t.Log(msg)
		}
	})
}
