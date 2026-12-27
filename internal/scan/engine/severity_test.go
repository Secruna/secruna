// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// tracked returns a git_tracked value; nil stands for Unknown.
func tracked(b bool) *bool { return &b }

// sevCase is a severity case whose when the stub evaluator of whenBy
// resolves by the case id.
func sevCase(id, severity, confidence, note string) rules.SeverityCase {
	c := rules.SeverityCase{ID: id, When: rules.Condition{Path: &id}, Severity: severity, Confidence: confidence}
	if note != "" {
		c.Note = &note
	}
	return c
}

// whenBy evaluates a case condition to the truth value given for its id;
// an id that is not listed is U.
func whenBy(m map[string]rules.Tri) func(*rules.Condition) rules.Tri {
	return func(c *rules.Condition) rules.Tri {
		if c == nil || c.Path == nil {
			return rules.Unknown
		}
		return m[*c.Path]
	}
}

// testFinding is the finding stage 5 built for a hit of r: severity and
// confidence are the rule defaults.
func testFinding(r *rules.Rule, id, scope string, git *bool) Finding {
	return Finding{
		ID: "f_" + id, RuleID: r.ID, RuleVersion: r.Version, Severity: r.Severity.Default, Confidence: r.Confidence,
		Unit: "repo", Client: "claude-code", Location: Location{Path: ".mcp.json"}, Scope: scope, GitTracked: git,
		Evidence: map[string]any{"server": "github"}, Fingerprint: "sha256:" + id,
	}
}

func modifiers(f Finding) []Modifier {
	m, _ := f.Evidence["severity_modifiers"].([]Modifier)
	return m
}

// TestSeverityOrder covers each step of scan-engine §4.6 and §4.7 and
// their interaction. The quoted text is the step the row tests.
func TestSeverityOrder(t *testing.T) {
	high, medium, low := "high", "medium", "low"
	type tc struct {
		name string
		// quote is the text of scan-engine §4.6 or §4.7 the row tests.
		quote      string
		def        string // severity.default
		confidence string // rule confidence
		cases      []rules.SeverityCase
		when       map[string]rules.Tri
		mods       []string
		managed    string
		scope      string
		git        *bool
		detector   string
		fallback   bool
		wantSev    string
		wantConf   string
		wantMods   []Modifier
	}
	tcs := []tc{
		{
			name: "default", quote: "1. Start from `severity.default`.",
			def: medium, confidence: high, scope: "project", wantSev: medium, wantConf: high,
		},
		{
			name: "first true case sets severity", quote: "The first case (file order) that has `severity` and whose `when` is T sets the severity",
			def: medium, confidence: high, scope: "project",
			cases:   []rules.SeverityCase{sevCase("a", "low", "", ""), sevCase("b", "high", "", "b note"), sevCase("c", "critical", "", "")},
			when:    map[string]rules.Tri{"a": rules.False, "b": rules.True, "c": rules.True},
			wantSev: high, wantConf: high, wantMods: []Modifier{{Modifier: "case:b", From: medium, To: high, Note: "b note"}},
		},
		{
			name: "case whose when is U does not apply", quote: "A case whose `when` is U does not apply.",
			def: medium, confidence: high, scope: "project",
			cases:   []rules.SeverityCase{sevCase("u", "critical", "low", ""), sevCase("t", "low", "", "")},
			when:    map[string]rules.Tri{"u": rules.Unknown, "t": rules.True},
			wantSev: low, wantConf: high, wantMods: []Modifier{{Modifier: "case:t", From: medium, To: low}},
		},
		{
			name: "every when U: no case applies", quote: "A case whose `when` is U does not apply.",
			def: medium, confidence: high, scope: "project",
			cases:   []rules.SeverityCase{sevCase("t", "low", "low", "")},
			when:    map[string]rules.Tri{"t": rules.Unknown},
			wantSev: medium, wantConf: high,
		},
		{
			name: "first true case with confidence sets confidence", quote: "the first case that has `confidence` and whose `when` is T sets the confidence",
			def: medium, confidence: high, scope: "project",
			cases:   []rules.SeverityCase{sevCase("conf", "", "low", ""), sevCase("sev", "high", "medium", "")},
			when:    map[string]rules.Tri{"conf": rules.True, "sev": rules.True},
			wantSev: high, wantConf: low, wantMods: []Modifier{{Modifier: "case:sev", From: medium, To: high}},
		},
		{
			name: "case that keeps the severity is not recorded", quote: "every step that changes severity appends `{modifier, from, to, note}`",
			def: medium, confidence: high, scope: "project",
			cases: []rules.SeverityCase{sevCase("same", "medium", "", "")}, when: map[string]rules.Tri{"same": rules.True},
			wantSev: medium, wantConf: high,
		},
		{
			name: "git_tracked raises a tracked project file", quote: "`git_tracked` raises one level (cap `critical`) when the node's scope is `project` or `local` and `git_tracked` is `true`",
			def: medium, confidence: high, mods: []string{"git_tracked"}, scope: "project", git: tracked(true),
			wantSev: high, wantConf: high, wantMods: []Modifier{{Modifier: "git_tracked", From: medium, To: high}},
		},
		{
			name: "git_tracked raises a tracked local file", quote: "when the node's scope is `project` or `local`",
			def: low, confidence: high, mods: []string{"git_tracked"}, scope: "local", git: tracked(true),
			wantSev: medium, wantConf: high, wantMods: []Modifier{{Modifier: "git_tracked", From: low, To: medium}},
		},
		{
			name: "git_tracked Unknown does not raise", quote: "and `git_tracked` is `true` (not when it is Unknown)",
			def: medium, confidence: high, mods: []string{"git_tracked"}, scope: "project", git: nil,
			wantSev: medium, wantConf: high,
		},
		{
			name: "git_tracked false does not raise", quote: "and `git_tracked` is `true`",
			def: medium, confidence: high, mods: []string{"git_tracked"}, scope: "project", git: tracked(false),
			wantSev: medium, wantConf: high,
		},
		{
			name: "git_tracked in user scope does not raise", quote: "when the node's scope is `project` or `local`",
			def: medium, confidence: high, mods: []string{"git_tracked"}, scope: "user", git: tracked(true),
			wantSev: medium, wantConf: high,
		},
		{
			name: "git_tracked caps at critical", quote: "`git_tracked` raises one level (cap `critical`)",
			def: "critical", confidence: high, mods: []string{"git_tracked"}, scope: "project", git: tracked(true),
			wantSev: "critical", wantConf: high,
		},
		{
			name: "git_tracked only when listed", quote: "3. **Standard modifiers** listed in `severity.modifiers`",
			def: medium, confidence: high, scope: "project", git: tracked(true),
			wantSev: medium, wantConf: high,
		},
		{
			name: "user_scope lowers", quote: "`user_scope` lowers one level (floor `low`; `info` stays `info`) when the node's scope is `user`",
			def: medium, confidence: high, mods: []string{"user_scope"}, scope: "user",
			wantSev: low, wantConf: high, wantMods: []Modifier{{Modifier: "user_scope", From: medium, To: low}},
		},
		{
			name: "user_scope floor low", quote: "(floor `low`; `info` stays `info`)",
			def: low, confidence: high, mods: []string{"user_scope"}, scope: "user",
			wantSev: low, wantConf: high,
		},
		{
			name: "user_scope info stays info", quote: "`info` stays `info`",
			def: "info", confidence: high, mods: []string{"user_scope"}, scope: "user",
			wantSev: "info", wantConf: high,
		},
		{
			name: "user_scope not in project scope", quote: "when the node's scope is `user`",
			def: medium, confidence: high, mods: []string{"user_scope"}, scope: "project",
			wantSev: medium, wantConf: high,
		},
		{
			name: "case then git_tracked", quote: "computed in this order … 2. Cases … 3. Standard modifiers",
			def: medium, confidence: high, mods: []string{"user_scope", "git_tracked"}, scope: "project", git: tracked(true),
			cases: []rules.SeverityCase{sevCase("up", "high", "", "")}, when: map[string]rules.Tri{"up": rules.True},
			wantSev: "critical", wantConf: high,
			wantMods: []Modifier{{Modifier: "case:up", From: medium, To: high}, {Modifier: "git_tracked", From: high, To: "critical"}},
		},
		{
			name: "case then user_scope", quote: "computed in this order … 2. Cases … 3. Standard modifiers",
			def: medium, confidence: high, mods: []string{"git_tracked", "user_scope"}, scope: "user", git: tracked(true),
			cases: []rules.SeverityCase{sevCase("up", "critical", "", "")}, when: map[string]rules.Tri{"up": rules.True},
			wantSev: high, wantConf: high,
			wantMods: []Modifier{{Modifier: "case:up", From: medium, To: "critical"}, {Modifier: "user_scope", From: "critical", To: high}},
		},
		{
			name: "managed scope is info", quote: "4. **Managed scope.** … the severity becomes `info` and the note \"set by your organisation\" is added",
			def: high, confidence: high, scope: "managed",
			wantSev: "info", wantConf: high, wantMods: []Modifier{{Modifier: "managed_scope", From: high, To: "info", Note: noteManaged}},
		},
		{
			name: "managed scope after a case", quote: "4. **Managed scope.** … the severity becomes `info`",
			def: medium, confidence: high, scope: "managed", managed: "info",
			cases: []rules.SeverityCase{sevCase("up", "critical", "", "")}, when: map[string]rules.Tri{"up": rules.True},
			wantSev: "info", wantConf: high,
			wantMods: []Modifier{{Modifier: "case:up", From: medium, To: "critical"}, {Modifier: "managed_scope", From: "critical", To: "info", Note: noteManaged}},
		},
		{
			name: "managed scope keep", quote: "and `severity.managed_scope` is `info` (the default)",
			def: high, confidence: high, scope: "managed", managed: "keep",
			wantSev: high, wantConf: high,
		},
		{
			name: "managed scope of an info default keeps the note", quote: "the note \"set by your organisation\" is added",
			def: "info", confidence: high, scope: "managed",
			wantSev: "info", wantConf: high, wantMods: []Modifier{{Modifier: "managed_scope", From: "info", To: "info", Note: noteManaged}},
		},
		{
			name: "detector lowers confidence", quote: "§4.7: lowered (never raised) by a detector per hit",
			def: medium, confidence: high, scope: "project", detector: low,
			wantSev: medium, wantConf: low,
		},
		{
			name: "detector never raises confidence", quote: "§4.7: lowered (never raised) by a detector per hit",
			def: medium, confidence: low, scope: "project", detector: high,
			wantSev: medium, wantConf: low,
		},
		{
			name: "detector after the case", quote: "§4.7: the rule's default, overridden by a case …, lowered (never raised) by a detector",
			def: medium, confidence: low, scope: "project", detector: medium,
			cases: []rules.SeverityCase{sevCase("c", "", "high", "")}, when: map[string]rules.Tri{"c": rules.True},
			wantSev: medium, wantConf: medium,
		},
		{
			name: "parse fallback caps confidence", quote: "§4.7: capped at `medium` for a hit whose subject came from a shell-parse fallback",
			def: medium, confidence: high, scope: "project", fallback: true,
			wantSev: medium, wantConf: medium,
		},
		{
			name: "parse fallback keeps low", quote: "§4.7: capped at `medium`",
			def: medium, confidence: low, scope: "project", fallback: true,
			wantSev: medium, wantConf: low,
		},
		{
			name: "parse fallback caps a case", quote: "§4.7: overridden by a case …, and capped at `medium`",
			def: medium, confidence: low, scope: "project", fallback: true,
			cases: []rules.SeverityCase{sevCase("c", "", "high", "")}, when: map[string]rules.Tri{"c": rules.True},
			wantSev: medium, wantConf: medium,
		},
	}
	for _, c := range tcs {
		t.Run(c.name, func(t *testing.T) {
			r := &rules.Rule{ID: "SCN-100", Version: 1, Confidence: c.confidence, Severity: rules.Severity{
				Default: c.def, Cases: c.cases, Modifiers: c.mods, ManagedScope: c.managed,
			}}
			f := testFinding(r, "a", c.scope, c.git)
			s, err := Score(Input{Finding: f, Rule: r, When: whenBy(c.when), DetectorConfidence: c.detector, Fallback: c.fallback})
			if err != nil {
				t.Fatalf("Score: %v (quote: %s)", err, c.quote)
			}
			got := s.Finding
			if got.Severity != c.wantSev || got.Confidence != c.wantConf {
				t.Errorf("severity, confidence = %s, %s; want %s, %s (quote: %s)", got.Severity, got.Confidence, c.wantSev, c.wantConf, c.quote)
			}
			want := c.wantMods
			if want == nil {
				want = []Modifier{}
			}
			if m := modifiers(got); !reflect.DeepEqual(m, want) {
				t.Errorf("severity_modifiers = %+v; want %+v (quote: %s)", m, want, c.quote)
			}
			if _, ok := f.Evidence["severity_modifiers"]; ok {
				t.Error("Score changed the evidence map of its input")
			}
		})
	}
}

// TestScoreFailsClosed: a severity or confidence that is not one of the
// levels is an error, never a silently kept or dropped value.
func TestScoreFailsClosed(t *testing.T) {
	ok := rules.Rule{ID: "SCN-100", Confidence: "high", Severity: rules.Severity{Default: "medium"}}
	bad := []struct {
		name string
		edit func(r *rules.Rule, in *Input)
	}{
		{"no rule", func(_ *rules.Rule, in *Input) { in.Rule = nil }},
		{"unknown default", func(r *rules.Rule, _ *Input) { r.Severity.Default = "severe" }},
		{"unknown confidence", func(r *rules.Rule, _ *Input) { r.Confidence = "sure" }},
		{"unknown case severity", func(r *rules.Rule, in *Input) {
			r.Severity.Cases = []rules.SeverityCase{sevCase("x", "severe", "", "")}
			in.When = whenBy(map[string]rules.Tri{"x": rules.True})
		}},
		{"unknown detector confidence", func(_ *rules.Rule, in *Input) { in.DetectorConfidence = "sure" }},
		{"unknown modifier", func(r *rules.Rule, _ *Input) { r.Severity.Modifiers = []string{"git_trackd"} }},
		{"unknown managed scope", func(r *rules.Rule, _ *Input) { r.Severity.ManagedScope = "drop" }},
		// A missing evaluator is a wiring error, not a U condition: a case
		// that would raise the severity must not be dropped silently.
		{"cases without an evaluator", func(r *rules.Rule, in *Input) {
			r.Severity.Cases = []rules.SeverityCase{sevCase("up", "critical", "", "")}
			in.When = nil
		}},
		// The engine writes severity_modifiers; a field of the rule or of a
		// detector with that name must not be overwritten silently.
		{"rule declares severity_modifiers", func(r *rules.Rule, _ *Input) {
			r.Report.Evidence = map[string]rules.Evidence{"severity_modifiers": {From: "path:/name"}}
		}},
		{"evidence holds severity_modifiers", func(_ *rules.Rule, in *Input) {
			in.Finding.Evidence["severity_modifiers"] = "own value"
		}},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			r := ok
			in := Input{Finding: testFinding(&r, "a", "project", nil), Rule: &r}
			c.edit(&r, &in)
			if _, err := Score(in); !errors.Is(err, ErrSeverity) {
				t.Errorf("Score error = %v; want ErrSeverity", err)
			}
		})
	}
}

// exampleRule parses one of the example rule files of scan-engine §4.2.
func exampleRule(t *testing.T, id string) *rules.Rule {
	t.Helper()
	data, err := os.ReadFile("../rules/testdata/examples/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := rules.Parse(data)
	if err != nil {
		t.Fatalf("Parse %s: %v", id, err)
	}
	return r
}

func scored(t *testing.T, in Input) Scored {
	t.Helper()
	s, err := Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	return s
}

func byID(t *testing.T, fs []Scored) map[string]Final {
	t.Helper()
	out, err := Combine(fs)
	if err != nil {
		t.Fatalf("Combine: %v", err)
	}
	m := map[string]Final{}
	for _, f := range out {
		m[f.ID] = f
	}
	return m
}

// TestCombinedSCN506SCN509: the two example rules on the same server raise
// each other from medium to high, as their combined_with entries state, and
// reference each other in related[] (scan-engine §4.6 step 5).
func TestCombinedSCN506SCN509(t *testing.T) {
	r506, r509 := exampleRule(t, "SCN-506"), exampleRule(t, "SCN-509")
	a := scored(t, Input{Finding: testFinding(r506, "506", "project", nil), Rule: r506, When: whenBy(nil), Group: Group{Server: "github"}})
	b := scored(t, Input{Finding: testFinding(r509, "509", "project", nil), Rule: r509, When: whenBy(nil), Group: Group{Server: "github"}})
	if a.Finding.Severity != "medium" || b.Finding.Severity != "medium" {
		t.Fatalf("before combined_with: %s, %s; want medium, medium", a.Finding.Severity, b.Finding.Severity)
	}
	got := byID(t, []Scored{a, b})
	f506, f509 := got["f_506"], got["f_509"]
	if f506.Severity != "high" || f509.Severity != "high" {
		t.Errorf("severities = %s, %s; want high, high", f506.Severity, f509.Severity)
	}
	if want := []Modifier{{Modifier: "combined_with:SCN-509", From: "medium", To: "high", Note: *r506.Severity.CombinedWith[0].Note}}; !reflect.DeepEqual(modifiers(f506.Finding), want) {
		t.Errorf("SCN-506 modifiers = %+v; want %+v", modifiers(f506.Finding), want)
	}
	if want := []Modifier{{Modifier: "combined_with:SCN-506", From: "medium", To: "high", Note: *r509.Severity.CombinedWith[0].Note}}; !reflect.DeepEqual(modifiers(f509.Finding), want) {
		t.Errorf("SCN-509 modifiers = %+v; want %+v", modifiers(f509.Finding), want)
	}
	if want := []Related{{RuleID: "SCN-509", Fingerprint: "sha256:509", Relation: "combined_with"}}; !reflect.DeepEqual(f506.Related, want) {
		t.Errorf("SCN-506 related = %+v; want %+v", f506.Related, want)
	}
	if want := []Related{{RuleID: "SCN-506", Fingerprint: "sha256:506", Relation: "combined_with"}}; !reflect.DeepEqual(f509.Related, want) {
		t.Errorf("SCN-509 related = %+v; want %+v", f509.Related, want)
	}

	// Another server, client or unit is another group: nothing changes.
	for name, edit := range map[string]func(*Input){
		"server": func(in *Input) { in.Group.Server = "docs" },
		"client": func(in *Input) { in.Finding.Client = "cursor" },
		"unit":   func(in *Input) { in.Finding.Unit = "other" },
		"no server name": func(in *Input) {
			in.Group.Server = ""
		},
	} {
		in := Input{Finding: testFinding(r509, "509", "project", nil), Rule: r509, When: whenBy(nil), Group: Group{Server: "github"}}
		edit(&in)
		got := byID(t, []Scored{a, scored(t, in)})
		if s := got["f_506"].Severity; s != "medium" || len(got["f_506"].Related) != 0 {
			t.Errorf("other %s: SCN-506 is %s with related %+v; want medium and none", name, s, got["f_506"].Related)
		}
	}
}

// TestCombinedNeverRaisesManaged: a managed-scope finding is info and stays
// info when its combination fires; it is still cross-referenced.
func TestCombinedNeverRaisesManaged(t *testing.T) {
	r506, r509 := exampleRule(t, "SCN-506"), exampleRule(t, "SCN-509")
	a := scored(t, Input{Finding: testFinding(r506, "506", "managed", nil), Rule: r506, When: whenBy(nil), Group: Group{Server: "github"}})
	b := scored(t, Input{Finding: testFinding(r509, "509", "project", nil), Rule: r509, When: whenBy(nil), Group: Group{Server: "github"}})
	got := byID(t, []Scored{b, a})
	f506 := got["f_506"]
	if f506.Severity != "info" {
		t.Errorf("managed SCN-506 = %s; want info", f506.Severity)
	}
	if want := []Modifier{{Modifier: "managed_scope", From: "medium", To: "info", Note: noteManaged}}; !reflect.DeepEqual(modifiers(f506.Finding), want) {
		t.Errorf("managed SCN-506 modifiers = %+v; want %+v", modifiers(f506.Finding), want)
	}
	if len(f506.Related) != 1 || got["f_509"].Severity != "high" {
		t.Errorf("SCN-509 = %s, SCN-506 related = %+v; want high and one reference", got["f_509"].Severity, f506.Related)
	}

	// A default that already is info is pinned too. Its entry from info to info
	// is the only trace of the managed scope that explains why it is not raised.
	info := *r506
	info.Severity.Default = "info"
	i := scored(t, Input{Finding: testFinding(&info, "506", "managed", nil), Rule: &info, When: whenBy(nil), Group: Group{Server: "github"}})
	fi := byID(t, []Scored{i, b})["f_506"]
	if want := []Modifier{{Modifier: "managed_scope", From: "info", To: "info", Note: noteManaged}}; fi.Severity != "info" || !reflect.DeepEqual(modifiers(fi.Finding), want) {
		t.Errorf("managed SCN-506 with default info = %s, modifiers %+v; want info, %+v", fi.Severity, modifiers(fi.Finding), want)
	}

	// managed_scope: keep is not info because of step 4, so it is raised.
	keep := *r506
	keep.Severity.ManagedScope = "keep"
	k := scored(t, Input{Finding: testFinding(&keep, "506", "managed", nil), Rule: &keep, When: whenBy(nil), Group: Group{Server: "github"}})
	if s := byID(t, []Scored{k, b})["f_506"].Severity; s != "high" {
		t.Errorf("managed keep SCN-506 = %s; want high", s)
	}
}

// TestCombinedRaiseAndGroups: raise levels with the cap, and each group key.
func TestCombinedRaiseAndGroups(t *testing.T) {
	rule := func(id, def string, cw ...rules.Combination) *rules.Rule {
		return &rules.Rule{ID: id, Confidence: "high", Severity: rules.Severity{Default: def, CombinedWith: cw}}
	}
	type side struct {
		path  string
		group Group
	}
	cases := []struct {
		name   string
		def    string
		within string
		raise  int
		sev    string
		a, b   side
		want   string
		// matches is true when the two findings are in the same group.
		matches bool
	}{
		{"raise 1", "low", "unit", 1, "", side{"a.json", Group{}}, side{"b.json", Group{}}, "medium", true},
		{"raise 2 caps at critical", "high", "unit", 2, "", side{"a.json", Group{}}, side{"b.json", Group{}}, "critical", true},
		{"severity is never lowered", "low", "unit", 0, "info", side{"a.json", Group{}}, side{"b.json", Group{}}, "low", true},
		{"file same", "low", "file", 1, "", side{"a.json", Group{}}, side{"a.json", Group{}}, "medium", true},
		{"file other", "low", "file", 1, "", side{"a.json", Group{}}, side{"b.json", Group{}}, "low", false},
		{"workflow same", "low", "workflow", 1, "", side{"w.yml", Group{Workflow: "w.yml"}}, side{"w.yml", Group{Workflow: "w.yml"}}, "medium", true},
		{"workflow unknown", "low", "workflow", 1, "", side{"w.yml", Group{}}, side{"w.yml", Group{}}, "low", false},
		{"job same", "low", "job", 1, "", side{"w", Group{Workflow: "w", Job: "j"}}, side{"w", Group{Workflow: "w", Job: "j"}}, "medium", true},
		{"job other workflow", "low", "job", 1, "", side{"w", Group{Workflow: "w", Job: "j"}}, side{"v", Group{Workflow: "v", Job: "j"}}, "low", false},
		{"step same", "low", "step", 1, "", side{"w", Group{Workflow: "w", Job: "j", Step: "0"}}, side{"w", Group{Workflow: "w", Job: "j", Step: "0"}}, "medium", true},
		{"step other", "low", "step", 1, "", side{"w", Group{Workflow: "w", Job: "j", Step: "0"}}, side{"w", Group{Workflow: "w", Job: "j", Step: "1"}}, "low", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ra := rule("SCN-001", c.def, rules.Combination{Rule: "SCN-002", Within: c.within, Raise: c.raise, Severity: c.sev})
			rb := rule("SCN-002", "low")
			fa, fb := testFinding(ra, "1", "project", nil), testFinding(rb, "2", "project", nil)
			fa.Location.Path, fb.Location.Path = c.a.path, c.b.path
			got := byID(t, []Scored{
				scored(t, Input{Finding: fa, Rule: ra, Group: c.a.group}),
				scored(t, Input{Finding: fb, Rule: rb, Group: c.b.group}),
			})
			if got["f_1"].Severity != c.want {
				t.Errorf("severity = %s; want %s", got["f_1"].Severity, c.want)
			}
			if got["f_2"].Severity != "low" {
				t.Errorf("the combined finding without an entry = %s; want low", got["f_2"].Severity)
			}
			// SCN-002 declares no reverse entry, yet it references SCN-001
			// when the groups match (§4.6 step 5: "in both directions,
			// whether or not B declares the reverse entry").
			var want1, want2 []Related
			if c.matches {
				want1 = []Related{{RuleID: "SCN-002", Fingerprint: "sha256:2", Relation: "combined_with"}}
				want2 = []Related{{RuleID: "SCN-001", Fingerprint: "sha256:1", Relation: "combined_with"}}
			}
			if !reflect.DeepEqual(got["f_1"].Related, want1) || !reflect.DeepEqual(got["f_2"].Related, want2) {
				t.Errorf("related = %+v, %+v; want %+v, %+v", got["f_1"].Related, got["f_2"].Related, want1, want2)
			}
		})
	}

	// An entry with both or neither of severity and raise is refused.
	for _, cw := range []rules.Combination{{Rule: "SCN-002", Within: "unit"}, {Rule: "SCN-002", Within: "unit", Raise: 1, Severity: "high"}, {Rule: "SCN-002", Within: "galaxy", Raise: 1}} {
		ra := rule("SCN-001", "low", cw)
		if _, err := Combine([]Scored{scored(t, Input{Finding: testFinding(ra, "1", "project", nil), Rule: ra})}); !errors.Is(err, ErrSeverity) {
			t.Errorf("Combine with entry %+v: error %v; want ErrSeverity", cw, err)
		}
	}
}

// TestCombinedWithinCheckedAtLoad: the loader accepts exactly the groups that
// Combine knows, so an unknown within is refused when the rule is loaded and
// not only when a finding of the rule exists.
func TestCombinedWithinCheckedAtLoad(t *testing.T) {
	data, err := os.ReadFile("../rules/testdata/examples/SCN-506.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const old = "within: server"
	if strings.Count(string(data), old) != 1 {
		t.Fatalf("SCN-506.yaml does not hold %q once", old)
	}
	for _, w := range append(withins(), "galaxy", `""`) {
		_, loadErr := rules.Parse([]byte(strings.Replace(string(data), old, "within: "+w, 1)))
		_, keyErr := groupKey(Scored{}, w)
		if want := slices.Contains(withins(), w); (loadErr == nil) != want || (keyErr == nil) != want {
			t.Errorf("within %s: load error %v, group error %v; want accepted = %v", w, loadErr, keyErr, want)
		}
	}
}

// TestCountsForFailOn: confidence low never counts for --fail-on
// (scan-engine §4.7, NFR-1.2); an unknown level counts (fails closed).
func TestCountsForFailOn(t *testing.T) {
	cases := []struct {
		sev, conf, failOn string
		want              bool
	}{
		{"critical", "low", "low", false},
		{"high", "low", "info", false},
		{"high", "medium", "high", true},
		{"high", "high", "critical", false},
		{"medium", "high", "high", false},
		{"critical", "high", "none", false},
		{"severe", "high", "high", true},
		{"high", "sure", "high", true},
		{"low", "high", "unknown-level", true},
	}
	for _, c := range cases {
		f := Final{Finding: Finding{Severity: c.sev, Confidence: c.conf}}
		if got := CountsForFailOn(f, c.failOn); got != c.want {
			t.Errorf("CountsForFailOn(%s, %s, --fail-on %s) = %v; want %v", c.sev, c.conf, c.failOn, got, c.want)
		}
	}
}
