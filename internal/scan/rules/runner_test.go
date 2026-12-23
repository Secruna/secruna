// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// ruleSet returns a file system with one rule file per id and body; body is
// the match (and report, requires) of ruleFile.
func ruleSet(idBody ...string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for i := 0; i+1 < len(idBody); i += 2 {
		doc := strings.Replace(string(ruleFile(idBody[i+1])), "SCN-999", idBody[i], 1)
		fsys[fmt.Sprintf("file-%02d.yaml", len(idBody)-i)] = &fstest.MapFile{Data: []byte(doc)}
	}
	return fsys
}

func newRunner(t *testing.T, fsys fstest.MapFS) *Runner {
	t.Helper()
	r, err := NewRunner(fsys, Registry{})
	if err != nil || r == nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return r
}

func run(t *testing.T, r *Runner, units ...RunUnit) Output {
	t.Helper()
	out, err := r.Run(context.Background(), units)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return out
}

// allFacts meets every requirement.
func allFacts() Facts {
	return Facts{
		Scopes: []string{"repo", "user"},
		Flags:  []string{"detect_versions", "mcp_introspect", "allow_exec", "github_settings"},
		Inputs: []string{"git_index", "codeowners", "feed", "lock", "local_filesystem"},
	}
}

// hitLines renders raw hits as rule|unit|file|pointer|value.
func hitLines(out Output) []string {
	lines := []string{}
	for _, h := range out.Hits {
		lines = append(lines, strings.Join([]string{h.Rule, h.Unit, h.Node.File, h.Pointer, h.Value.String()}, "|"))
	}
	return lines
}

const serverNamedA = "match: {subject: {kind: mcp_server}, where: {path: /name, equals: a}}"

// TestRunnerRequiresGitIndex is acceptance criterion 2: requires.inputs
// [git_index] on a unit without an index is exactly one not_assessed record
// with reason git_state_unknown, and no finding.
func TestRunnerRequiresGitIndex(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", "requires: {inputs: [git_index]}\n"+serverNamedA))
	facts := allFacts()
	facts.Inputs = []string{"local_filesystem"}
	out := run(t, r, RunUnit{ID: "u1", Unit: unitOf(node("mcp_server", "name", "a")), Facts: facts})
	want := []Record{{Rule: "SCN-501", Unit: "u1", Path: "", Reason: "git_state_unknown"}}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" {
		t.Errorf("records (-want +got):\n%s", diff)
	}
	if len(out.Hits) != 0 {
		t.Errorf("hits = %v, want none", hitLines(out))
	}
	// Control: with the index the same unit matches.
	out = run(t, r, RunUnit{ID: "u1", Unit: unitOf(node("mcp_server", "name", "a")), Facts: allFacts()})
	if len(out.Hits) != 1 || len(out.NotAssessed) != 0 {
		t.Errorf("with git_index: hits %v, records %v, want one hit", hitLines(out), out.NotAssessed)
	}
}

// TestRunnerRequiresReasons: each unmet requirement is one record with its
// reason; several unmet requirements are still one record; absent facts
// meet nothing.
func TestRunnerRequiresReasons(t *testing.T) {
	t.Parallel()
	cases := []struct {
		requires string
		facts    func(*Facts)
		reason   string
	}{
		{"{scopes: [user]}", func(f *Facts) { f.Scopes = []string{"repo"} }, "scope_not_scanned"},
		{"{flags: [mcp_introspect]}", func(f *Facts) { f.Flags = nil }, "requires_flag"},
		{"{inputs: [local_filesystem]}", func(f *Facts) { f.Inputs = []string{"git_index"} }, "unsupported_in_mode"},
		{"{inputs: [codeowners]}", func(f *Facts) { f.Inputs = nil }, "rule_skipped"},
		{"{inputs: [feed]}", func(f *Facts) { f.Inputs = nil }, "rule_skipped"},
		{"{inputs: [lock]}", func(f *Facts) { f.Inputs = nil }, "rule_skipped"},
		{"{scopes: [user], flags: [allow_exec], inputs: [git_index]}", func(f *Facts) { *f = Facts{} }, "git_state_unknown"},
		{"{inputs: [git_index]}", func(f *Facts) { *f = Facts{} }, "git_state_unknown"},
	}
	for _, c := range cases {
		r := newRunner(t, ruleSet("SCN-501", "requires: "+c.requires+"\n"+serverNamedA))
		facts := allFacts()
		c.facts(&facts)
		out := run(t, r, RunUnit{ID: "u1", Unit: unitOf(node("mcp_server", "name", "a")), Facts: facts})
		want := []Record{{Rule: "SCN-501", Unit: "u1", Reason: c.reason}}
		if diff := cmp.Diff(want, out.NotAssessed); diff != "" || len(out.Hits) != 0 {
			t.Errorf("requires %s: hits %v, records (-want +got):\n%s", c.requires, hitLines(out), diff)
		}
	}
}

// TestUnmetUsesReasonOrder: of several unmet requirements the reason that
// comes first in reasons() wins, as it does for the records of one path,
// whatever the order in the rule file.
func TestUnmetUsesReasonOrder(t *testing.T) {
	t.Parallel()
	single := []Requires{
		{Scopes: []string{"user"}},
		{Flags: []string{"allow_exec"}},
		{Inputs: []string{"git_index"}},
		{Inputs: []string{"codeowners"}},
		{Inputs: []string{"feed"}},
		{Inputs: []string{"lock"}},
		{Inputs: []string{"local_filesystem"}},
	}
	for _, a := range single {
		for _, b := range single {
			both := Requires{Scopes: slices.Concat(a.Scopes, b.Scopes), Flags: slices.Concat(a.Flags, b.Flags), Inputs: slices.Concat(a.Inputs, b.Inputs)}
			want := records("SCN-501", "u1", []NotAssessed{{Reason: Facts{}.unmet(&a)}, {Reason: Facts{}.unmet(&b)}})
			if got := (Facts{}).unmet(&both); len(want) != 1 || got != want[0].Reason {
				t.Errorf("unmet(%+v) = %q, want the reason of %v", both, got, want)
			}
		}
	}
}

// TestRunnerRecordsBesideHits: a hit in one file does not drop the record of
// another file of the unit, whether a field there is Unknown or the file did
// not parse.
func TestRunnerRecordsBesideHits(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA))
	hit, unk := node("mcp_server", "name", "a"), node("mcp_server", "name", unknown("git_state_unknown"))
	hit.File, unk.File = "a.json", "b.json"
	u := unitOf(hit, unk)
	u.Unparsed = []UnparsedFile{{Path: "c.json", Kinds: []string{"mcp_server"}}}
	out := run(t, r, RunUnit{ID: "u1", Unit: u, Facts: allFacts()})
	if len(out.Hits) != 1 || out.Hits[0].Node.File != "a.json" {
		t.Errorf("hits = %v, want one in a.json", hitLines(out))
	}
	want := []Record{
		{Rule: "SCN-501", Unit: "u1", Path: "b.json", Reason: "git_state_unknown"},
		{Rule: "SCN-501", Unit: "u1", Path: "c.json", Reason: "input_unparsed"},
	}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" {
		t.Errorf("records (-want +got):\n%s", diff)
	}
}

// TestRunnerUnparsed is acceptance criterion 3: a rule over a file that
// failed to parse yields input_unparsed for that path.
func TestRunnerUnparsed(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA))
	u := unitOf(node("mcp_server", "name", "b"))
	u.Unparsed = []UnparsedFile{{Path: ".mcp.json", Kinds: []string{"mcp_server"}}, {Path: "other.yml", Kinds: []string{"step"}}}
	out := run(t, r, RunUnit{ID: "u1", Unit: u, Facts: allFacts()})
	want := []Record{{Rule: "SCN-501", Unit: "u1", Path: ".mcp.json", Reason: "input_unparsed"}}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" || len(out.Hits) != 0 {
		t.Errorf("hits %v, records (-want +got):\n%s", hitLines(out), diff)
	}
}

// TestRequiresFields guards Facts.unmet: Requires has exactly scopes, flags
// and inputs, and the schema refuses any other requirement, so no
// requirement is ignored at run time.
func TestRequiresFields(t *testing.T) {
	t.Parallel()
	var got []string
	typ := reflect.TypeFor[Requires]()
	for i := range typ.NumField() {
		got = append(got, typ.Field(i).Name)
	}
	if want := []string{"Scopes", "Flags", "Inputs"}; !slices.Equal(got, want) {
		t.Errorf("Requires fields = %v, want %v: extend Facts.unmet", got, want)
	}
	if _, err := NewRunner(ruleSet("SCN-501", "requires: {permissions: [admin]}\n"+serverNamedA), Registry{}); err == nil {
		t.Error("a rule with an unknown requirement was accepted")
	}
}

// TestRunnerNotAssessedDeduplicated checks one record per (rule, unit, path)
// and the deterministic tie-break (not specified by §4.5). A reason outside
// the supported list is rule_skipped and ranks below every real reason, so
// it never hides one.
func TestRunnerNotAssessedDeduplicated(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA))
	at := func(file string, reason string) model.Node {
		n := node("mcp_server", "name", unknown(reason))
		n.File = file
		return n
	}
	u := unitOf(at("a.json", "git_state_unknown"), at("a.json", "input_unparsed"), at("a.json", "git_state_unknown"),
		at("b.json", "not-a-reason"), at("b.json", "tree_truncated"), at("b.json", "tree_truncated"), at("c.json", "not-a-reason"))
	out := run(t, r, RunUnit{ID: "u1", Unit: u, Facts: allFacts()})
	want := []Record{
		{Rule: "SCN-501", Unit: "u1", Path: "a.json", Reason: "input_unparsed"},
		{Rule: "SCN-501", Unit: "u1", Path: "b.json", Reason: "tree_truncated"},
		{Rule: "SCN-501", Unit: "u1", Path: "c.json", Reason: "rule_skipped"},
	}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" {
		t.Errorf("records (-want +got):\n%s", diff)
	}
	if got := records("SCN-501", "u1", []NotAssessed{{Path: "d.json", Reason: ""}, {Path: "d.json", Reason: "tree_truncated"}}); len(got) != 1 || got[0].Reason != "tree_truncated" {
		t.Errorf("an empty reason outranked tree_truncated: %v", got)
	}
}

// TestRecordsUnknownReasonAlone: a reason outside the list on its own is
// still a record, never dropped (fail closed).
func TestRecordsUnknownReasonAlone(t *testing.T) {
	t.Parallel()
	got := records("SCN-501", "u1", []NotAssessed{{Path: "c.json", Reason: "not-a-reason"}, {Path: "e.json"}})
	want := []Record{
		{Rule: "SCN-501", Unit: "u1", Path: "c.json", Reason: "rule_skipped"},
		{Rule: "SCN-501", Unit: "u1", Path: "e.json", Reason: "rule_skipped"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("records (-want +got):\n%s", diff)
	}
}

// TestRunnerNotAssessedReasons covers every reason named in §4.5 without
// deriving the expected set from the implementation's reasons() helper.
func TestRunnerNotAssessedReasons(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA))
	for _, reason := range []string{
		"input_unparsed", "git_state_unknown", "requires_flag", "requires_permission", "scope_not_scanned",
		"unsupported_in_mode", "tree_truncated", "detector_error", "rule_limit_exceeded",
		"introspection_unavailable", "rule_skipped",
	} {
		t.Run(reason, func(t *testing.T) {
			n := node("mcp_server", "name", unknown(reason))
			out := run(t, r, RunUnit{ID: "u1", Unit: unitOf(n, n), Facts: allFacts()})
			want := []Record{{Rule: "SCN-501", Unit: "u1", Path: "settings.json", Reason: reason}}
			if diff := cmp.Diff(want, out.NotAssessed); diff != "" {
				t.Errorf("records (-want +got):\n%s", diff)
			}
			if len(out.Hits) != 0 {
				t.Fatal("Unknown input produced a hit")
			}
		})
	}
}

// TestRunnerRuleOrder: the rules of a unit run in rule-id order whatever
// the order of their files, and the output is in unit-id order.
func TestRunnerRuleOrder(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-503", serverNamedA, "SCN-501", serverNamedA, "SCN-502", serverNamedA))
	u := unitOf(node("mcp_server", "name", "a"))
	out := run(t, r, RunUnit{ID: "u2", Unit: u, Facts: allFacts()}, RunUnit{ID: "u1", Unit: u, Facts: allFacts()})
	want := []string{
		"SCN-501|u1|settings.json||" + u.Nodes[0].Root().String(),
		"SCN-502|u1|settings.json||" + u.Nodes[0].Root().String(),
		"SCN-503|u1|settings.json||" + u.Nodes[0].Root().String(),
		"SCN-501|u2|settings.json||" + u.Nodes[0].Root().String(),
		"SCN-502|u2|settings.json||" + u.Nodes[0].Root().String(),
		"SCN-503|u2|settings.json||" + u.Nodes[0].Root().String(),
	}
	if diff := cmp.Diff(want, hitLines(out)); diff != "" {
		t.Errorf("hits (-want +got):\n%s", diff)
	}
}

// corpus is a fixed set of units drawn from a seed: mcp_server and other
// nodes with known, absent and Unknown fields, and some unparsed files.
func corpus() []RunUnit {
	g := gen{r: rand.New(rand.NewPCG(55, 1))} //nolint:gosec // G404: deterministic test input, not a secret
	var units []RunUnit
	for i := range 24 {
		id := fmt.Sprintf("unit-%02d", i)
		var u Unit
		for j := range 1 + g.r.IntN(4) {
			n := node(g.pick("mcp_server", "mcp_server", "hook"), "name", g.pick("a", "b", "npx"), "command", g.value(1, 15))
			n.Unit, n.File = id, fmt.Sprintf("file-%d.json", j%2)
			u.Nodes = append(u.Nodes, n)
		}
		if g.r.IntN(5) == 0 {
			u.Unparsed = []UnparsedFile{{Path: "broken.json", Kinds: []string{"mcp_server"}}}
		}
		facts := allFacts()
		if g.r.IntN(4) == 0 {
			facts.Inputs = nil
		}
		units = append(units, RunUnit{ID: id, Unit: u, Facts: facts})
	}
	return units
}

func corpusRules() fstest.MapFS {
	return ruleSet(
		"SCN-502", serverNamedA,
		"SCN-501", "match: {subject: {kind: mcp_server, each: [/command]}, where: {any_of: [{value: \"\", type: string}, {value: \"\", equals: 1}]}}",
		"SCN-504", "requires: {inputs: [git_index]}\nmatch: {subject: {kind: mcp_server}, where: {path: /name, prefix: n}}",
		"SCN-503", "match: {subject: {kind: hook}, where: {none_of: [{path: /command, exists: true}]}}",
	)
}

// TestRunnerSyntheticUnitOrderIndependent adds generated Unknown and
// unparsed-input coverage to the on-disk fixture corpus test.
func TestRunnerSyntheticUnitOrderIndependent(t *testing.T) {
	t.Parallel()
	r := newRunner(t, corpusRules())
	units := corpus()
	first := run(t, r, units...)
	if len(first.Hits) == 0 || len(first.NotAssessed) == 0 {
		t.Fatalf("the corpus gives %d hits and %d records, want some of each", len(first.Hits), len(first.NotAssessed))
	}
	reversed := make([]RunUnit, len(units))
	for i, u := range units {
		reversed[len(units)-1-i] = u
	}
	shuffled := append([]RunUnit(nil), units...)
	rand.New(rand.NewPCG(7, 7)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] }) //nolint:gosec // G404: deterministic test input, not a secret
	for name, order := range map[string][]RunUnit{"reversed": reversed, "shuffled": shuffled, "same": units} {
		again := run(t, r, order...)
		// Every field of every raw hit, including captures, lets and the
		// private state of model values, not a projection.
		if diff := cmp.Diff(first.Hits, again.Hits, cmp.Exporter(func(reflect.Type) bool { return true })); diff != "" {
			t.Errorf("%s order: hits differ (-first +again):\n%s", name, diff)
		}
		if diff := cmp.Diff(first.NotAssessed, again.NotAssessed); diff != "" {
			t.Errorf("%s order: records differ (-first +again):\n%s", name, diff)
		}
	}
	t.Logf("%d units, %d raw hits, %d not_assessed records", len(units), len(first.Hits), len(first.NotAssessed))
}

// TestRunnerDuplicateUnit: two units with one id are refused, because their
// order could not be made deterministic.
func TestRunnerDuplicateUnit(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA))
	u := RunUnit{ID: "u1", Unit: unitOf(node("mcp_server", "name", "a")), Facts: allFacts()}
	if out, err := r.Run(context.Background(), []RunUnit{u, u}); err == nil {
		t.Errorf("Run accepted a duplicate unit id: %v", hitLines(out))
	}
}

// TestRunnerCancelled: a cancelled run gives no hit and one rule_skipped
// record per rule and unit, never a silent no match (fault injection).
func TestRunnerCancelled(t *testing.T) {
	t.Parallel()
	r := newRunner(t, ruleSet("SCN-501", serverNamedA, "SCN-502", serverNamedA))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := r.Run(ctx, []RunUnit{{ID: "u1", Unit: unitOf(node("mcp_server", "name", "a")), Facts: allFacts()}})
	want := []Record{{Rule: "SCN-501", Unit: "u1", Reason: "rule_skipped"}, {Rule: "SCN-502", Unit: "u1", Reason: "rule_skipped"}}
	if diff := cmp.Diff(want, out.NotAssessed); diff != "" || len(out.Hits) != 0 || err != nil {
		t.Errorf("hits %v, error %v, records (-want +got):\n%s", hitLines(out), err, diff)
	}
}

// TestRunnerNoPartialSet is acceptance criterion 5: one invalid rule fails
// the whole set; there is no runner that runs the valid rest.
func TestRunnerNoPartialSet(t *testing.T) {
	t.Parallel()
	fsys := ruleSet("SCN-501", serverNamedA, "SCN-502", "match: {subject: {kind: mcp_server}, where: {path: /name, matches: \"(?=a)\"}}")
	r, err := NewRunner(fsys, Registry{})
	if err == nil || r != nil {
		t.Errorf("NewRunner with one invalid rule = %v, %v; want no runner and an error", r, err)
	}
	var nilRunner *Runner
	if out, err := nilRunner.Run(context.Background(), []RunUnit{{ID: "u1"}}); err == nil || len(out.Hits) != 0 {
		t.Errorf("a nil runner ran: %v, %v", hitLines(out), err)
	}
}

// TestRunnerPropertyUnknownNeverNoMatch is the fail-closed property: no
// evaluated rule reports no match in a unit when an input it needs is
// Unknown, whether a field it reads, a file it would read that did not
// parse, or a required input, scope or flag.
func TestRunnerPropertyUnknownNeverNoMatch(t *testing.T) {
	t.Parallel()
	g := gen{r: rand.New(rand.NewPCG(4, 15))} //nolint:gosec // G404: deterministic test input, not a secret
	wheres := []string{
		`{path: /name, equals: x}`,
		`{path: /name, not_equals: x}`,
		`{path: /name, matches: "^x"}`,
		`{none_of: [{path: /name, equals: x}]}`,
		`{any_of: [{path: /name, equals: x}, {path: /name, prefix: z}]}`,
		`{all_of: [{path: /name, type: string}, {path: /name, suffix: y}]}`,
	}
	runners := map[string]*Runner{} // compiling a rule is the slow part
	for round := range 400 {
		requires := g.pick("", "requires: {inputs: [git_index]}\n", "requires: {flags: [allow_exec]}\n", "requires: {scopes: [user]}\n")
		body := requires + "match: {subject: {kind: mcp_server}, where: " + wheres[g.r.IntN(len(wheres))] + "}"
		r, ok := runners[body]
		if !ok {
			r = newRunner(t, ruleSet("SCN-501", body))
			runners[body] = r
		}
		// Each node has its own file, so each Unknown input is checked on its
		// own path: a hit or a record there, whatever the other nodes give.
		var u Unit
		var unknownPaths []string
		for j := range 1 + g.r.IntN(3) {
			var name model.Value
			file := fmt.Sprintf("n%d.json", j)
			switch g.r.IntN(4) {
			case 0:
				name, unknownPaths = unknown(g.pick("", "input_unparsed", "git_state_unknown")), append(unknownPaths, file)
			case 1:
				name = val("x")
			case 2:
				name = val("zy")
			default:
				name = val(g.r.IntN(3))
			}
			n := node("mcp_server", "name", name)
			n.File = file
			u.Nodes = append(u.Nodes, n)
		}
		if g.r.IntN(5) == 0 {
			u.Unparsed, unknownPaths = []UnparsedFile{{Path: "broken.json", Kinds: []string{"mcp_server"}}}, append(unknownPaths, "broken.json")
		}
		facts := allFacts()
		unmet := false
		if requires != "" && g.r.IntN(2) == 0 {
			facts, unmet = Facts{}, true
		}
		out := run(t, r, RunUnit{ID: "u1", Unit: u, Facts: facts})
		ruleRecord := slices.ContainsFunc(out.NotAssessed, func(rec Record) bool { return rec.Path == "" })
		for _, path := range unknownPaths {
			hit := slices.ContainsFunc(out.Hits, func(h RawHit) bool { return h.Node.File == path })
			rec := slices.ContainsFunc(out.NotAssessed, func(rec Record) bool { return rec.Path == path })
			if !hit && !rec && !ruleRecord {
				t.Fatalf("round %d: %q reports no match on %s, whose input is Unknown", round, body, path)
			}
		}
		if unmet && !ruleRecord {
			t.Fatalf("round %d: %q with unmet %q reports no record", round, body, requires)
		}
		if unmet && (len(out.Hits) != 0 || len(out.NotAssessed) != 1) {
			t.Fatalf("round %d: unmet %q gives hits %v, records %v; want one record", round, requires, hitLines(out), out.NotAssessed)
		}
	}
}
