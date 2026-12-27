// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

// builtinSet returns the built-in rules and SCN-501 among them.
func builtinSet(t *testing.T) ([]*rules.Rule, *rules.Rule) {
	t.Helper()
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	for _, r := range set {
		if r.ID == "SCN-501" {
			return set, r
		}
	}
	t.Fatal("SCN-501 is not a built-in rule")
	return nil, nil
}

// TestVerifyPositiveControl: a correct case passes, so that the failures of
// TestVerifyCatchesBrokenCases come from the fault and not from the setup.
func TestVerifyPositiveControl(t *testing.T) {
	t.Parallel()
	set, r := builtinSet(t)
	for _, tc := range []rules.Test{
		{Case: "ok-tp-untracked", Kind: KindTruePositive},
		{Case: "ok-tp-tracked", Kind: KindTruePositive},
		{Case: "ok-tn", Kind: KindTrueNegative},
		{Case: "ok-tp-home", Kind: KindTruePositive},
		{Case: "ok-tp-managed", Kind: KindTruePositive},
		{Case: "ok-tn-all", Kind: KindTrueNegative},
	} {
		values, err := Verify(t.Context(), set, NewCase("testdata", r, tc), t.TempDir())
		if err != nil {
			t.Errorf("%s: Verify = %v, want nil", tc.Case, err)
		}
		if tc.Kind == KindTruePositive && len(values) == 0 {
			t.Errorf("%s: no expanded value reported", tc.Case)
		}
	}
}

// TestVerifyCatchesBrokenCases is the negative control of the runner: each
// deliberately broken case under testdata/SCN-501.tests must fail Verify,
// with the reason named.
func TestVerifyCatchesBrokenCases(t *testing.T) {
	t.Parallel()
	set, r := builtinSet(t)
	for _, tc := range []struct {
		test rules.Test
		want string
	}{
		{rules.Test{Case: "bad-expected-empty", Kind: KindTruePositive}, "true_positive case has no finding"},
		{rules.Test{Case: "bad-severity", Kind: KindTruePositive}, "severity"},
		{rules.Test{Case: "bad-count", Kind: KindTruePositive}, "findings, want"},
		{rules.Test{Case: "bad-tn-finding", Kind: KindTrueNegative}, "true_negative case has"},
		{rules.Test{Case: "bad-unparsed", Kind: KindTrueNegative}, "not assessed"},
		{rules.Test{Case: "bad-template", Kind: KindTrueNegative}, "template"},
		{rules.Test{Case: "bad-no-expected", Kind: KindTrueNegative}, "expected.json"},
		{rules.Test{Case: "bad-case-yaml", Kind: KindTrueNegative}, "case.yaml"},
		{rules.Test{Case: "bad-home", Kind: KindTrueNegative}, "home"},
		{rules.Test{Case: "bad-index", Kind: KindTruePositive}, "tree.git-index.yaml"},
		{rules.Test{Case: "bad-vacuous", Kind: KindTrueNegative}, "tested nothing"},
		{rules.Test{Case: "no-such-case", Kind: KindTrueNegative}, "tree"},
		{rules.Test{Case: "bad-scope", Kind: KindTrueNegative}, "scope"},
		{rules.Test{Case: "bad-tree-user", Kind: KindTrueNegative}, "tree/ is not read in scope user"},
		{rules.Test{Case: "bad-user-empty", Kind: KindTrueNegative}, "home/ or managed/"},
		{rules.Test{Case: "bad-flags", Kind: KindTrueNegative}, "case.yaml: flags supports only detect_versions"},
		{rules.Test{Case: "bad-scan-yaml", Kind: KindTrueNegative}, "case.yaml: scan_yaml is not supported by the runner yet"},
	} {
		t.Run(tc.test.Case, func(t *testing.T) {
			t.Parallel()
			_, err := Verify(t.Context(), set, NewCase("testdata", r, tc.test), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Verify = %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

// TestVerifyNotAssessed: a rule whose requires.inputs is not met in a unit
// is not run there (scan-engine §4.2); the case passes only when case.yaml
// lists the record under expected_not_assessed, and fails when it lists one
// that the scan does not yield. SCN-106 requires git_index; a tree without
// tree.git-index.yaml has no readable index.
func TestVerifyNotAssessed(t *testing.T) {
	t.Parallel()
	set, _ := builtinSet(t)
	var r *rules.Rule
	for _, x := range set {
		if x.ID == "SCN-106" {
			r = x
		}
	}
	if r == nil {
		t.Fatal("SCN-106 is not a built-in rule")
	}
	for _, tc := range []struct {
		test rules.Test
		want string // "" passes
	}{
		{rules.Test{Case: "ok-na-no-index", Kind: KindTrueNegative}, ""},
		{rules.Test{Case: "bad-na-unlisted", Kind: KindTrueNegative}, "not assessed"},
		{rules.Test{Case: "bad-na-not-produced", Kind: KindTrueNegative}, "expected_not_assessed"},
	} {
		t.Run(tc.test.Case, func(t *testing.T) {
			t.Parallel()
			c, work := NewCase("testdata", r, tc.test), t.TempDir()
			_, verr := Verify(t.Context(), set, c, work)
			// Verify left the tree in work; the second scan must judge the
			// records the same way.
			_, _, serr := ScanMaterialised(t.Context(), c, work)
			for name, err := range map[string]error{"Verify": verr, "ScanMaterialised": serr} {
				switch {
				case tc.want == "" && err != nil:
					t.Errorf("%s = %v, want nil", name, err)
				case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
					t.Errorf("%s = %v, want an error naming %q", name, err, tc.want)
				}
			}
		})
	}
}

// TestNewCase: the seed is the case path relative to the rules directory,
// independent of where the repository is checked out.
func TestNewCase(t *testing.T) {
	t.Parallel()
	r := &rules.Rule{ID: "SCN-501"}
	a := NewCase("/a/rules", r, rules.Test{Case: "tp-1"})
	b := NewCase("other/rules", r, rules.Test{Case: "tp-1"})
	if a.Seed != "SCN-501.tests/tp-1" || a.Seed != b.Seed {
		t.Errorf("seeds %q, %q; want SCN-501.tests/tp-1", a.Seed, b.Seed)
	}
}

// TestRunFacts: the environment of scan:/environment comes from env: of
// case.yaml through parse.Environment; no host variable leaks in.
func TestRunFacts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{nil, "workstation"},
		{map[string]string{"CI": "true"}, "ci"},
		{map[string]string{"GITHUB_ACTIONS": "true"}, "ci"},
		{map[string]string{"CI": "1"}, "workstation"},
	} {
		facts := runFacts(caseConfig{Env: tc.env}, "repo")
		got, _ := facts.Get("environment")
		if s, _ := got.Str(); s != tc.want {
			t.Errorf("env %v: environment %q, want %q", tc.env, s, tc.want)
		}
	}
}

// TestVerifyNoRule fails closed without a rule.
func TestVerifyNoRule(t *testing.T) {
	t.Parallel()
	if _, err := Verify(t.Context(), nil, Case{}, t.TempDir()); err == nil {
		t.Error("Verify without a rule = nil")
	}
}

// TestCheckRedaction is the negative control of the redaction assertion: a
// rendering that holds an expanded value fails, and the error does not
// carry the value.
func TestCheckRedaction(t *testing.T) {
	t.Parallel()
	v, err := Synthetic("npm_token", "redaction", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckRedaction([]byte(`[{"message":"looks like npm_token"}]`), []string{v}); err != nil {
		t.Errorf("clean rendering: %v", err)
	}
	err = CheckRedaction([]byte(`[{"message":"value `+v+` leaked"}]`), []string{"unused", v})
	if err == nil {
		t.Fatal("leaked value not caught")
	}
	if strings.Contains(err.Error(), v) {
		t.Error("error echoes the value")
	}
}

// TestCheckAbsent is the negative control of criterion 5: a fixture file
// that holds an expanded value fails, naming the file only.
func TestCheckAbsent(t *testing.T) {
	t.Parallel()
	v, err := Synthetic("github_pat", "absent", 1)
	if err != nil {
		t.Fatal(err)
	}
	clean := fstest.MapFS{"SCN-1.tests/tp-1/tree/.mcp.json": {Data: []byte(`{"k":"{{secret:github_pat:1}}"}`)}}
	if err := CheckAbsent(clean, []string{v}); err != nil {
		t.Errorf("clean tree: %v", err)
	}
	dirty := fstest.MapFS{"SCN-1.tests/tp-1/tree/.mcp.json": {Data: []byte(`{"k":"` + v + `"}`)}}
	err = CheckAbsent(dirty, []string{v})
	if err == nil || !strings.Contains(err.Error(), "SCN-1.tests/tp-1/tree/.mcp.json") || strings.Contains(err.Error(), v) {
		t.Errorf("CheckAbsent = %v, want an error naming the file and not the value", err)
	}
}

// TestNegativeFixturesHoldNoSecret: the broken fixtures follow the same
// rule as the built-in ones. Every case directory under testdata is checked
// with its own seed (the case path), for every template and n of 1 to 9.
func TestNegativeFixturesHoldNoSecret(t *testing.T) {
	t.Parallel()
	if err := CheckAbsent(os.DirFS("testdata"), fixtureValues(t, "testdata")); err != nil {
		t.Error(err)
	}
}

// fixtureValues returns the expansions of every template, n 1 to 9, with
// the seed of every case directory under dir.
func fixtureValues(t *testing.T, dir string) []string {
	t.Helper()
	seeds := fixtureSeeds(t, dir)
	if len(seeds) < 20 {
		t.Fatalf("%d case directories under %s, want every fixture case", len(seeds), dir)
	}
	var values []string
	for _, seed := range seeds {
		for _, tp := range Templates() {
			for n := 1; n <= 9; n++ {
				v, err := Synthetic(tp.Name, seed, n)
				if err != nil {
					t.Fatal(err)
				}
				values = append(values, v)
			}
		}
	}
	return values
}

// fixtureSeeds returns the seed <rule>.tests/<case> of every case directory
// under dir.
func fixtureSeeds(t *testing.T, dir string) []string {
	t.Helper()
	ruleDirs, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var seeds []string
	for _, rd := range ruleDirs {
		if !rd.IsDir() || !strings.HasSuffix(rd.Name(), ".tests") {
			continue
		}
		cases, err := os.ReadDir(filepath.Join(dir, rd.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			if c.IsDir() {
				seeds = append(seeds, rd.Name()+"/"+c.Name())
			}
		}
	}
	return seeds
}

// TestFixtureSeedsCatchCommittedValue is the negative control of
// TestNegativeFixturesHoldNoSecret: a value expanded with the seed of a
// fixture other than ok-tp-untracked, committed in that fixture, is caught.
func TestFixtureSeedsCatchCommittedValue(t *testing.T) {
	t.Parallel()
	for _, seed := range []string{"SCN-501.tests/bad-count", "SCN-501.tests/ok-tp-tracked", "SCN-501.tests/bad-index"} {
		v, err := Synthetic("github_pat", seed, 2)
		if err != nil {
			t.Fatal(err)
		}
		dirty := fstest.MapFS{seed + "/tree/dot-mcp.json": {Data: []byte(`{"k":"` + v + `"}`)}}
		if err := CheckAbsent(dirty, fixtureValues(t, "testdata")); err == nil {
			t.Errorf("a value of the seed %s is not caught", seed)
		}
	}
}

// TestCheckSubjectsNoKinds: a rule whose match names no subject kind (no
// selector, no branch, no known detector) fails closed, so that its cases
// cannot pass vacuously.
func TestCheckSubjectsNoKinds(t *testing.T) {
	t.Parallel()
	err := checkSubjects(&rules.Rule{ID: "SCN-999"}, nil)
	if err == nil || !strings.Contains(err.Error(), "names no subject kind") {
		t.Errorf("checkSubjects = %v, want an error naming the missing subject kind", err)
	}
}

// TestAlignBuilt: scoring pairs finding i of engine.Build with group i, so a
// finding count or a file that differs from the groups fails closed.
func TestAlignBuilt(t *testing.T) {
	t.Parallel()
	group := func(file string) rules.Group {
		return rules.Group{Hits: []rules.PlanHit{{Hit: rules.Hit{Node: model.Node{File: file}}}}}
	}
	finding := func(file string) engine.Finding { return engine.Finding{Location: engine.Location{Path: file}} }
	groups := []rules.Group{group(".mcp.json"), group(".codex/config.toml")}
	for _, tc := range []struct {
		name  string
		built []engine.Finding
		want  string
	}{
		{"aligned", []engine.Finding{finding(".mcp.json"), finding(".codex/config.toml")}, ""},
		{"dropped", []engine.Finding{finding(".mcp.json")}, "1 findings for 2 groups"},
		{"reordered", []engine.Finding{finding(".codex/config.toml"), finding(".mcp.json")}, "finding 1 is at .codex/config.toml"},
	} {
		err := alignBuilt(tc.built, groups)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: alignBuilt = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestSubsetAbsent: "$absent" of an expected object names members that the
// finding must not have; a member that is present, even as null, fails, and
// so does a malformed list, which would otherwise assert nothing.
func TestSubsetAbsent(t *testing.T) {
	t.Parallel()
	const got = `{"rule_id":"SCN-501","git_tracked":null,"location":{"path":".mcp.json"}}`
	for _, tc := range []struct{ name, want, err string }{
		{"absent", `{"$absent":["suppressed"],"rule_id":"SCN-501"}`, ""},
		{"absent nested", `{"location":{"path":".mcp.json","$absent":["key","key_format"]}}`, ""},
		{"present", `{"$absent":["rule_id"]}`, "f.rule_id: present, want absent"},
		{"present as null", `{"$absent":["git_tracked"]}`, "f.git_tracked: present, want absent"},
		{"present nested", `{"location":{"$absent":["key","path"]}}`, "f.location.path: present, want absent"},
		{"not a list", `{"$absent":"key"}`, "f.$absent"},
		{"empty list", `{"$absent":[]}`, "f.$absent"},
		{"not a name", `{"$absent":[1]}`, "f.$absent"},
	} {
		var w, g any
		if err := errors.Join(json.Unmarshal([]byte(tc.want), &w), json.Unmarshal([]byte(got), &g)); err != nil {
			t.Fatal(err)
		}
		err := subset(w, g, "f")
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: subset = %v, want %q", tc.name, err, tc.err)
		}
	}
}
