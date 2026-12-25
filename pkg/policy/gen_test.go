// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// checksFlag is the number of generated cases per property (policy-language A.14). The flag
// carries the name of pgregory.net/rapid's flag, so that a rapid-style command works unchanged.
// rapid itself is not a dependency of the module, so this package draws with math/rand until
// the dependency is approved. Check i draws from
// a generator seeded with i, so a failure names the check that reproduces it; a failing case is
// shrunk, first its policy (shrink) and then its subject (shrinkSubject), before it is reported.
const checksFlag = "rapid.checks"

func TestMain(m *testing.M) {
	// Registered only when absent: should rapid be imported later, its own registration of the
	// flag (package init) comes first and is read by checks instead of a second definition,
	// which would panic.
	if flag.Lookup(checksFlag) == nil {
		flag.Int(checksFlag, 100, "number of generated policies and actions per property")
	}

	m.Run()
}

func checks(tb testing.TB) int {
	tb.Helper()

	n, err := strconv.Atoi(flag.Lookup(checksFlag).Value.String())
	if err != nil || n < 1 {
		tb.Fatalf("-%s must be a positive integer", checksFlag)
	}

	return n
}

// drawer draws the values of one case.
type drawer struct{ r *rand.Rand }

func newGen(i int) *drawer {
	return &drawer{rand.New(rand.NewPCG(223, uint64(i)))} //nolint:gosec // G404: deterministic test generator, not a secret
}

func (g *drawer) chance(percent int) bool { return g.r.IntN(100) < percent }

func pick[T any](g *drawer, list ...T) T { return list[g.r.IntN(len(list))] }

// some is up to n distinct members of list, in a random order.
func some[T any](g *drawer, n int, list ...T) []T {
	out := slices.Clone(list)
	g.r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

	return out[:min(len(out), 1+g.r.IntN(n))]
}

// The vocabulary of the generator: small, so that rules match the generated actions often.
var (
	genKinds    = []string{"shell", "net_fetch", "mcp_call", "subagent"}      //nolint:gochecknoglobals // immutable data list
	genClients  = []string{"claude-code", "cursor", "codex"}                  //nolint:gochecknoglobals // immutable data list
	genClasses  = []string{"read", "local", "publish", "outbound", "unknown"} //nolint:gochecknoglobals // immutable data list
	genTags     = []string{"network", "destructive"}                          //nolint:gochecknoglobals // immutable data list
	genPrograms = []string{"git", "curl", "rm"}                               //nolint:gochecknoglobals // immutable data list
	genSubs     = []string{"push", "status", "fetch"}                         //nolint:gochecknoglobals // immutable data list
	genWords    = []string{"origin", "main", "--force", "-rf", "x"}           //nolint:gochecknoglobals // immutable data list
	genServers  = []string{"github", "jira"}                                  //nolint:gochecknoglobals // immutable data list
	genTools    = []string{"get_issue", "create_issue", "delete_repo"}        //nolint:gochecknoglobals // immutable data list
	// rx is the rule the monotonicity property adds.
	genIDs  = []string{"r0", "r1", "r2", "r3", "u0", "u1", "rx", "nope"} //nolint:gochecknoglobals // immutable data list
	genDays = []string{                                                  //nolint:gochecknoglobals // immutable data list
		"2026-10-10", "2026-11-01", "2026-11-20", "2026-11-23", "2026-11-24", "2026-11-25", "2026-11-28", "2026-12-20",
	}
	// genTimes: Monday 10:00 in the window and the freeze, Wednesday 08:30, Saturday 20:00, and
	// two times near midnight whose date differs between the zones of genZones: Tuesday 23:30
	// (Wednesday 00:30 in Berlin, Wednesday 12:30 in Auckland; inside the night window) and
	// Wednesday 00:30 (Tuesday 16:30 in Los Angeles; inside the night window in UTC).
	genTimes = []time.Time{ //nolint:gochecknoglobals // immutable data list
		time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 25, 8, 30, 0, 0, time.UTC),
		time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 24, 23, 30, 0, 0, time.UTC),
		time.Date(2026, 11, 25, 0, 30, 0, 0, time.UTC),
	}
	// genZones are the zones of the time blocks: UTC when absent, and zones ahead of and behind
	// UTC, so that the validity of an exception is read in the zone of its own document.
	genZones = []string{"", "UTC", "Europe/Berlin", "Pacific/Auckland", "America/Los_Angeles"} //nolint:gochecknoglobals // immutable data list
)

// genDoc is one document of a generated policy.
type genDoc struct {
	team string // the team of an overlay
	doc  Document
}

// genPolicy is a generated policy: its documents, highest layer first.
type genPolicy []genDoc

// genThen is a then form; the less strict forms are drawn more often.
func genThen(g *drawer) Then {
	switch g.r.IntN(6) {
	case 0:
		return Then{Decision: DecisionAuto, SkipNativePrompt: g.chance(30)}
	case 1:
		return Then{Decision: DecisionAsk}
	case 2:
		return Then{Decision: DecisionAsk, Ask: AskOptions{Approvers: pick(g, "leads", "ops"), TwoPerson: g.chance(30)}}
	case 3:
		return Then{Decision: DecisionBlocked}
	}

	return Then{Decision: DecisionAuto}
}

// genWhen draws up to four matchers of A.3.2 with lists of one to three members.
func genWhen(g *drawer) When {
	var w When
	if g.chance(70) {
		w.Kind = some(g, 2, genKinds...)
	}

	for range g.r.IntN(4) {
		switch g.r.IntN(10) {
		case 0:
			w.Client = some(g, 2, genClients...)
		case 1:
			w.Class = some(g, 3, genClasses...)
		case 2:
			w.TagsAny = some(g, 2, genTags...)
		case 3:
			w.Program = some(g, 3, "git", "g*", "rm", "curl", "*")
		case 4:
			w.Subcommand = some(g, 2, genSubs...)
		case 5:
			w.ArgsMatch = some(g, 3, "main", "--force*", "origin main", "-rf")
		case 6:
			w.ArgsMatchNone = some(g, 2, "main", "--force*")
		case 7:
			w.MCP = &MCPMatcher{Server: some(g, 2, genServers...), Tool: some(g, 3, "get_*", "create_issue", "*_repo", "*")}
		case 8:
			w.Session = &SessionMatcher{Mode: pick(g, "interactive", "unattended")}
		default:
			w.Time = pick(g, &TimeMatcher{Within: some(g, 2, "office", "night")}, &TimeMatcher{Outside: []string{"office"}},
				&TimeMatcher{InFreeze: []string{"release"}})
		}
	}

	return w
}

// genRule draws a rule with the id; final, relaxable_by, relaxes and mode are drawn
// independently, so that permitted and rejected relaxations both occur.
func genRule(g *drawer, id string, l Layer) Rule {
	r := Rule{ID: id, When: genWhen(g), Then: genThen(g), Reason: "Reason of " + id + "."}
	r.Final = l == LayerBuiltin || g.chance(15)

	if g.chance(30) {
		r.RelaxableBy = some(g, 3, LayerSystem, LayerTeam, LayerRepo, LayerUser)
	}

	if l != LayerBuiltin && g.chance(25) {
		r.Relaxes = pick(g, genIDs...)
	}

	r.Mode = pick(g, Mode(""), Mode(""), ModeObserve, ModeEnforce)

	return r
}

// genException draws an exception of a document; its dates lie around the evaluation times.
func genException(g *drawer, n int) Exception {
	granted := pick(g, genDays[:6]...)

	return Exception{
		ID: fmt.Sprintf("exc-%08x", n), Relaxes: pick(g, genIDs...), When: genWhen(g), Then: genThen(g),
		Reason: "Exception " + fmt.Sprint(n) + ".", GrantedAt: granted, Expires: pick(g, genDays...),
	}
}

// genDecision is a default value, mostly absent.
func genDecision(g *drawer) Decision {
	return pick(g, Decision(""), "", "", DecisionAuto, DecisionAsk, DecisionBlocked)
}

func genDefaults(g *drawer) *Defaults {
	if !g.chance(40) {
		return nil
	}

	return &Defaults{
		NetFetch: genDecision(g), Subagent: genDecision(g), Other: genDecision(g),
		Shell: &ShellDefaults{Publish: genDecision(g), Unknown: genDecision(g), Read: genDecision(g)},
	}
}

// genLayerDoc draws the document of a layer: zero to four rules, unattended rules, exceptions,
// defaults and, for the organisation, the time block that the time matchers name.
func genLayerDoc(g *drawer, l Layer, team string) genDoc {
	d := Document{Layer: l, File: string(l) + team + ".yaml", Version: 1, Mode: pick(g, ModeObserve, ModeEnforce, "")}

	for i := range g.r.IntN(5) {
		d.Rules = append(d.Rules, genRule(g, fmt.Sprintf("r%d", i), l))
	}

	if l == LayerBuiltin {
		return genDoc{team, d}
	}

	if d.Defaults = genDefaults(g); g.chance(30) {
		u := &Unattended{Defaults: genDefaults(g)}
		for i := range g.r.IntN(3) {
			u.Rules = append(u.Rules, genRule(g, fmt.Sprintf("u%d", i), l))
		}

		d.Unattended = u
	}

	if l != LayerSystem {
		for i := range g.r.IntN(3) {
			d.Exceptions = append(d.Exceptions, genException(g, i))
		}
	}

	// A lower document's time block names only its zone: the windows and the freeze belong to
	// the organisation; the zone decides the validity of the document's exceptions.
	if l != LayerOrg && g.chance(30) {
		d.Time = &Time{Zone: pick(g, genZones...)}
	}

	if l == LayerOrg {
		d.Time = &Time{
			Zone:    pick(g, genZones...),
			Windows: map[string]Window{"office": {Weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, Hours: "09:00-17:00"}, "night": {Hours: "22:00-06:00"}},
			Freezes: []Freeze{{Name: "release", From: "2026-11-23T00:00", To: "2026-11-24T00:00"}},
		}
	}

	return genDoc{team, d}
}

// plantRelaxation makes rule ti of document hi (a new rule when ti is negative) the target of
// an element of document lo: the rule mostly names the layer of lo in relaxable_by, and a new rule or exception of lo
// relaxes it, mostly with a less strict then and often with the same when. Relaxations that
// are permitted, and each reason to reject one (final, not named, not less strict, not
// matching), then occur often enough for the properties to see them.
func plantRelaxation(g *drawer, p genPolicy, hi, ti, lo int) {
	h, l := &p[hi].doc, &p[lo].doc
	h.Rules = slices.Clone(h.Rules)
	if ti < 0 {
		h.Rules, ti = append(h.Rules, genRule(g, "pt", h.Layer)), len(h.Rules)
	}

	t := &h.Rules[ti]

	// relaxes resolves to the nearest layer with the id: an id of its own makes t the target.
	if t.ID != added && g.chance(80) {
		t.ID = "pt"
	}

	if g.chance(80) && !slices.Contains(t.RelaxableBy, l.Layer) {
		t.RelaxableBy = append(slices.Clone(t.RelaxableBy), l.Layer)
	}

	if g.chance(60) {
		t.When = When{} // matches every action
	}

	when, then := t.When, pick(g, Then{Decision: DecisionAuto}, Then{Decision: DecisionAsk}, genThen(g))
	if g.chance(20) {
		when = genWhen(g)
	}

	if l.Layer != LayerSystem && g.chance(50) {
		x := genException(g, 9)
		x.Relaxes, x.When, x.Then = t.ID, when, then
		l.Exceptions = append(slices.Clone(l.Exceptions), x)

		return
	}

	l.Rules = append(slices.Clone(l.Rules), Rule{ID: "p0", When: when, Then: then, Reason: "Planted.", Relaxes: t.ID})
}

// genPolicyOf draws a policy that always has an organisation document, so that adding a lower
// document never changes the top layer; the other layers are present at random.
func genPolicyOf(g *drawer) genPolicy {
	p := genPolicy{}
	if g.chance(60) {
		p = append(p, genLayerDoc(g, LayerBuiltin, ""))
	}

	p = append(p, genLayerDoc(g, LayerOrg, ""))

	for _, l := range []Layer{LayerSystem, LayerTeam, LayerTeam, LayerRepo, LayerUser} {
		if g.chance(50) {
			team := ""
			if l == LayerTeam {
				team = fmt.Sprint("t", len(p))
			}

			p = append(p, genLayerDoc(g, l, team))
		}
	}

	return p
}

// genSubject draws a classified action of one of the kinds with its argument words.
func genSubject(g *drawer) Subject {
	mode := pick(g, "interactive", "interactive", "unattended")
	if g.chance(3) {
		mode = pick(g, "", "batch") // not interactive: treated as unattended
	}

	a := &action.Action{
		Kind: pick(g, genKinds...), Client: pick(g, genClients...), NativeTool: "Bash", Fingerprint: pushPrint,
		Session: schema.Session{Mode: mode, ClientPermission: "default"},
	}
	s := Subject{Action: a, Now: pick(g, genTimes...)}

	switch a.Kind {
	case "shell":
		sh := &schema.ActionShell{Dialect: "posix", Class: pick(g, genClasses...), Tags: some(g, 2, genTags...)}
		var words []string

		for range 1 + g.r.IntN(2) {
			seg := schema.Segment{Program: pick(g, genPrograms...), Subcommand: pick(g, append(genSubs, "")...), Class: sh.Class}
			args := some(g, 3, genWords...)

			sh.Segments, s.Args, s.Written = append(sh.Segments, seg), append(s.Args, args), append(s.Written, seg.Program)
			words = append(append(words, seg.Program, seg.Subcommand), args...)
		}

		sh.Command = strings.Join(words, " ")
		a.Shell = sh
	case "mcp_call":
		a.NativeTool = "mcp__x"
		a.MCP = &schema.ActionMCP{Server: pick(g, genServers...), Tool: pick(g, genTools...), ArgKeys: []string{}}
	}

	return s
}

// sources are the documents of p for Merge, each a copy with its own rule slices.
func (p genPolicy) sources() []Source {
	out := make([]Source, 0, len(p))
	for _, d := range p {
		doc := d.doc
		doc.Rules, doc.Exceptions = slices.Clone(doc.Rules), slices.Clone(doc.Exceptions)
		out = append(out, Source{Doc: &doc, Team: d.team})
	}

	return out
}

// evaluator decides a subject under the documents; the properties take it as a parameter so
// that the negative controls can hand them a broken one.
type evaluator func(tb testing.TB, docs []Source, s Subject) schema.Decision

// evaluate merges the documents (a repository document is trusted), compiles them for the
// device of compiled() and evaluates.
func evaluate(tb testing.TB, docs []Source, s Subject) schema.Decision {
	tb.Helper()

	return Evaluate(s, compiledFor(tb, Merge(docs, MergeOptions{RepoTrusted: true})))
}

// evaluateBound decides as evaluate does, but through the compiled form that the hook binds, so
// that the record carries the policy_hash that Compile computed instead of fixedHash.
func evaluateBound(tb testing.TB, docs []Source, s Subject) schema.Decision {
	tb.Helper()

	return boundFor(tb, docs).Evaluate(s)
}

func boundFor(tb testing.TB, docs []Source) *Compiled {
	tb.Helper()

	c := compileOf(tb, Merge(docs, MergeOptions{RepoTrusted: true}))
	if err := c.Bind(testDevice(tb)); err != nil {
		tb.Fatalf("Bind: %v", err)
	}

	return c
}

func compiledFor(tb testing.TB, e *Effective) *Policy {
	tb.Helper()

	p, err := NewPolicy(e, testDevice(tb))
	if err != nil {
		tb.Fatalf("NewPolicy: %v", err)
	}

	p.Hash = fixedHash

	return p
}

// jcs is the record in canonical JSON (RFC 8785).
func jcs(tb testing.TB, d schema.Decision) []byte {
	tb.Helper()

	b, err := canon.Marshal(d)
	if err != nil {
		tb.Fatalf("canon.Marshal: %v", err)
	}

	return b
}

// shrinkSubject removes shell segments (with their argument words) and tags one at a time
// while fails holds, and returns the smallest subject it reached.
func shrinkSubject(s Subject, fails func(Subject) bool) Subject {
	for progress := true; progress; {
		progress = false

		for _, c := range smallerSubjects(s) {
			if fails(c) {
				s, progress = c, true

				break
			}
		}
	}

	return s
}

// smallerSubjects lists the subjects with one segment or one tag of s removed. Each is a copy
// that shares neither its action nor its shell member with s.
func smallerSubjects(s Subject) []Subject {
	if s.Action == nil || s.Action.Shell == nil {
		return nil
	}

	with := func(change func(c *Subject, sh *schema.ActionShell)) Subject {
		a, sh, c := *s.Action, *s.Action.Shell, s
		a.Shell, c.Action = &sh, &a
		change(&c, &sh)

		return c
	}

	var out []Subject

	if segs := s.Action.Shell.Segments; len(segs) > 1 && len(s.Args) == len(segs) && len(s.Written) == len(segs) {
		for i := range segs {
			out = append(out, with(func(c *Subject, sh *schema.ActionShell) {
				sh.Segments = slices.Delete(slices.Clone(sh.Segments), i, i+1)
				c.Args, c.Written = slices.Delete(slices.Clone(c.Args), i, i+1), slices.Delete(slices.Clone(c.Written), i, i+1)
			}))
		}
	}

	for i := range s.Action.Shell.Tags {
		out = append(out, with(func(_ *Subject, sh *schema.ActionShell) {
			sh.Tags = slices.Delete(slices.Clone(sh.Tags), i, i+1)
		}))
	}

	return out
}

// shrink removes documents, rules, unattended rules, exceptions, defaults and matchers one at a
// time while fails holds, and returns the smallest policy it reached.
func shrink(p genPolicy, fails func(genPolicy) bool) genPolicy {
	for progress := true; progress; {
		progress = false

		for _, c := range smaller(p) {
			if fails(c) {
				p, progress = c, true

				break
			}
		}
	}

	return p
}

// smaller lists the policies with one part of p removed.
func smaller(p genPolicy) []genPolicy {
	var out []genPolicy
	with := func(i int, change func(d *Document)) {
		c := slices.Clone(p)
		change(&c[i].doc)
		out = append(out, c)
	}

	for i, d := range p {
		out = append(out, slices.Delete(slices.Clone(p), i, i+1))

		for j := range d.doc.Rules {
			with(i, func(d *Document) { d.Rules = slices.Delete(slices.Clone(d.Rules), j, j+1) })
		}

		for j := range d.doc.Exceptions {
			with(i, func(d *Document) { d.Exceptions = slices.Delete(slices.Clone(d.Exceptions), j, j+1) })
		}

		if d.doc.Unattended != nil {
			with(i, func(d *Document) { d.Unattended = nil })
		}

		if d.doc.Defaults != nil {
			with(i, func(d *Document) { d.Defaults = nil })
		}

		for j, r := range d.doc.Rules {
			if !reflect.DeepEqual(r.When, When{Kind: r.When.Kind}) {
				with(i, func(d *Document) {
					d.Rules = slices.Clone(d.Rules)
					d.Rules[j].When = When{Kind: r.When.Kind}
				})
			}
		}
	}

	return out
}

// compact is a value in JSON without its empty members, for counter-examples.
func compact(v any) string {
	b, _ := json.Marshal(v)

	var m any
	if json.Unmarshal(b, &m) != nil {
		return string(b)
	}

	b, _ = json.Marshal(pruneEmpty(m))

	return string(b)
}

func pruneEmpty(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if e = pruneEmpty(e); e == nil || e == false || e == "" || e == 0.0 {
				delete(x, k)
			} else {
				x[k] = e
			}
		}

		if len(x) == 0 {
			return nil
		}
	case []any:
		if len(x) == 0 {
			return nil
		}

		for i := range x {
			x[i] = pruneEmpty(x[i])
		}
	}

	return v
}

// String lists the documents of a counter-example, one line per document and per rule.
func (p genPolicy) String() string {
	var b strings.Builder

	for _, d := range p {
		zone := "none"
		if d.doc.Time != nil {
			zone = fmt.Sprintf("%q", d.doc.Time.Zone)
		}

		fmt.Fprintf(&b, "  %s%s mode=%q zone=%s defaults=%s\n", d.doc.Layer, d.team, d.doc.Mode, zone, compact(d.doc.Defaults))

		var rules []Rule
		if d.doc.Unattended != nil {
			rules = d.doc.Unattended.Rules
			fmt.Fprintf(&b, "    unattended defaults=%s\n", compact(d.doc.Unattended.Defaults))
		}

		for _, r := range slices.Concat(d.doc.Rules, rules) {
			fmt.Fprintf(&b, "    rule %s when=%s then=%s final=%t relaxable_by=%v relaxes=%q mode=%q\n",
				r.ID, compact(r.When), compact(r.Then), r.Final, r.RelaxableBy, r.Relaxes, r.Mode)
		}

		for _, x := range d.doc.Exceptions {
			fmt.Fprintf(&b, "    exception %s relaxes=%s when=%s then=%s %s..%s\n",
				x.ID, x.Relaxes, compact(x.When), compact(x.Then), x.GrantedAt, x.Expires)
		}
	}

	return b.String()
}

// describeSubject is the subject of a counter-example on one line.
func describeSubject(s Subject) string {
	return fmt.Sprintf("action=%s args=%v now=%s", compact(s.Action), s.Args, s.Now.Format(time.RFC3339))
}
