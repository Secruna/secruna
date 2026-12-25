// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/secruna/secruna/pkg/classify"
)

// TestClassifyTable: the table of a compiled policy, also after Encode and Decode, applies the
// classify entries of every layer, higher layers first, and is the built-in table itself, not a
// copy, when there is none (guard-classification §6.8).
func TestClassifyTable(t *testing.T) {
	opt := CompileOptions{Downgrades: BuiltinDowngrades, Engine: Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{}}
	compiled := func(t *testing.T, texts map[Layer]string) *Compiled {
		t.Helper()
		var sources []Source
		for _, l := range []Layer{LayerUser, LayerOrg} {
			if text, ok := texts[l]; ok {
				d := doc(t, string(l)+".yaml", l, "version: 1\nname: acme\nmode: enforce\n"+text)
				sources = append(sources, Source{Doc: d})
				opt.Digests[d.File] = Digest([]byte(text))
			}
		}
		c, err := Compile(Merge(sources, MergeOptions{}), opt)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if c, err = Decode(raw); err != nil {
			t.Fatal(err)
		}

		return c
	}

	builtin, err := classify.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if table, err := compiled(t, map[Layer]string{LayerUser: ""}).ClassifyTable(); err != nil || table != builtin {
		t.Errorf("without entries the table is not the built-in one (error %v)", err)
	}

	table, err := compiled(t, map[Layer]string{
		LayerUser: "classify:\n  - {program: acme-lint, class: read}\n  - {program: make, subcommand: ship, class: publish}\n  - {program: git, subcommand: push, class: local}\n",
		LayerOrg:  "classify:\n  - {program: acme-lint, class: local}\n",
	}).ClassifyTable()
	if err != nil {
		t.Fatal(err)
	}
	for cmd, want := range map[string]classify.Class{
		"acme-lint run":        classify.ClassLocal,
		"make ship":            classify.ClassPublish,
		"make test":            classify.ClassLocal,
		"git push origin main": classify.ClassPublish,
		"acme-other run":       classify.ClassUnknown,
	} {
		if got := classify.Classify(cmd, classify.Scope{}, table).Class; got != want {
			t.Errorf("class of %q = %s, want %s", cmd, got, want)
		}
	}
}

// TestClassifyTableAppliesPermittedDowngrades: an entry of a layer that allow_classify_downgrade
// names lowers the built-in class in the table of the compiled policy and in that of the embedded
// tests; an entry of any other layer, or for any other built-in entry, does not.
func TestClassifyTableAppliesPermittedDowngrades(t *testing.T) {
	const user = "version: 1\nname: acme\nmode: enforce\nclassify:\n  - {program: git, subcommand: push, class: local}\n"
	grant := func(by string, entries ...string) string {
		text := "version: 1\nname: acme\nmode: enforce\nallow_classify_downgrade:\n"
		for _, e := range entries {
			text += "  - {entry: " + e + ", by: [" + by + "]}\n"
		}

		return text
	}
	overlaps, err := BuiltinDowngrades(LayerClassify{LayerUser, ClassifyEntry{Program: OneOrMore{"git"}, Subcommand: OneOrMore{"push"}, Class: "local"}})
	if err != nil || len(overlaps) == 0 {
		t.Fatalf("built-in entries that the test entry lowers: %v, error %v", overlaps, err)
	}

	for name, tc := range map[string]struct {
		org  string
		want classify.Class
	}{
		"permitted to the layer":          {grant("user", overlaps...), classify.ClassLocal},
		"permitted to several layers":     {grant("team, user", overlaps...), classify.ClassLocal},
		"permitted to another layer":      {grant("repo", overlaps...), classify.ClassPublish},
		"permitted for another entry":     {grant("user", "npm.publish"), classify.ClassPublish},
		"no permission in a higher layer": {"version: 1\nname: acme\nmode: enforce\n", classify.ClassPublish},
	} {
		sources := []Source{{Doc: doc(t, "user.yaml", LayerUser, user)}, {Doc: doc(t, "org.yaml", LayerOrg, tc.org)}}
		opt := CompileOptions{
			Downgrades: BuiltinDowngrades, Engine: Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
			Digests: map[string]string{"user.yaml": Digest([]byte(user)), "org.yaml": Digest([]byte(tc.org))},
		}
		e := Merge(sources, MergeOptions{})
		c, err := Compile(e, opt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if c, err = Decode(raw); err != nil {
			t.Fatal(err)
		}
		compiled, err := c.ClassifyTable()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tested, err := effectiveTable(e)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for from, table := range map[string]*classify.Table{"compiled policy": compiled, "embedded tests": tested} {
			if got := classify.Classify("git push origin main", classify.Scope{}, table).Class; got != tc.want {
				t.Errorf("%s, %s: class of git push = %s, want %s", name, from, got, tc.want)
			}
		}
	}

	builtin, err := classify.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if got := classify.Classify("git push origin main", classify.Scope{}, builtin).Class; got != classify.ClassPublish {
		t.Errorf("the shared built-in table changed: git push is %s", got)
	}
}

// TestClassifyTableIgnoresUnusablePermissions: a permission that the table refuses, or one that
// names a layer which cannot be permitted, permits nothing.
func TestClassifyTableIgnoresUnusablePermissions(t *testing.T) {
	for name, tc := range map[string]struct {
		layer Layer
		grant ClassifyDowngrade
	}{
		"no layer":         {LayerUser, ClassifyDowngrade{Entry: "git.push"}},
		"no entry":         {LayerUser, ClassifyDowngrade{By: []Layer{LayerUser}}},
		"the system layer": {LayerSystem, ClassifyDowngrade{Entry: "git.push", By: []Layer{LayerSystem}}},
		"an unknown layer": {LayerUser, ClassifyDowngrade{Entry: "git.push", By: []Layer{LayerUser, "else"}}},
	} {
		c := &Compiled{
			Classify:               []compiledClassify{{tc.layer, ClassifyEntry{Program: OneOrMore{"git"}, Subcommand: OneOrMore{"push"}, Class: "local"}}},
			AllowClassifyDowngrade: []ClassifyDowngrade{tc.grant},
		}
		table, err := c.ClassifyTable()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := classify.Classify("git push origin main", classify.Scope{}, table).Class; got != classify.ClassPublish {
			t.Errorf("%s: class of git push = %s, want publish", name, got)
		}
	}
}

// TestClassifyTableFailsClosed: without a compiled policy, or with an entry that the table
// cannot apply, there is an error and no table, never the built-in table instead.
func TestClassifyTableFailsClosed(t *testing.T) {
	var none *Compiled
	broken := &Compiled{Classify: []compiledClassify{{LayerUser, ClassifyEntry{Program: OneOrMore{"m?ke"}, Class: "publish"}}}}
	for name, c := range map[string]*Compiled{"no policy": none, "an entry outside the supported patterns": broken} {
		if table, err := c.ClassifyTable(); err == nil || table != nil {
			t.Errorf("%s: table %v, error %v; want an error and no table", name, table != nil, err)
		}
	}
}

// TestClassifyScopeInEmbeddedTests: the classify_scope of the effective policy takes part in the
// classification of the embedded tests, as in the hook; one that cannot be resolved fails them.
func TestClassifyScopeInEmbeddedTests(t *testing.T) {
	const head = "version: 1\nname: acme\nmode: enforce\n"
	for name, tc := range map[string]struct {
		text   string
		passed bool
	}{
		"read root":             {"classify_scope: {read_roots: [~/data]}\ntests:\n  - {action: {shell: cat ~/data/a.txt}, expect: auto}\n", true},
		"no read root":          {"tests:\n  - {action: {shell: cat ~/data/a.txt}, expect: ask}\n", true},
		"read-only directory":   {"classify_scope: {read_only: [/work/repo/gen]}\ntests:\n  - {action: {shell: touch gen/a.txt}, expect: ask}\n", true},
		"unresolved, read-only": {"classify_scope: {read_only: [gen]}\ntests:\n  - {action: {shell: git status}, expect: auto}\n", false},
	} {
		res := Validate([]Input{{Data: []byte(head + tc.text), File: "user.yaml", Layer: LayerUser}}, CheckOptions{})
		if !res.SchemaOK || (res.TestsPassed == 1 && res.TestsFailed == 0) != tc.passed {
			t.Errorf("%s: %d passed, %d failed, want passed %t: %v", name, res.TestsPassed, res.TestsFailed, tc.passed, res.Diagnostics)
		}
	}
}

// TestClassifyScopeResolve: a directory that widens the scope and cannot be resolved is left out,
// one that narrows it is an error, and the policy's own lists are not changed.
func TestClassifyScopeResolve(t *testing.T) {
	resolve := func(dir string) (string, bool) { return "/abs" + dir, dir != "/bad" }
	in := ClassifyScope{ReadRoots: []string{"/bad", "/r"}, Writable: []string{"/w", "/bad"}, ReadOnly: []string{"/o"}}
	got, err := in.Resolve(resolve)
	equal(t, "resolved", got, ClassifyScope{ReadRoots: []string{"/abs/r"}, Writable: []string{"/abs/w"}, ReadOnly: []string{"/abs/o"}})
	equal(t, "input", in, ClassifyScope{ReadRoots: []string{"/bad", "/r"}, Writable: []string{"/w", "/bad"}, ReadOnly: []string{"/o"}})
	if err != nil {
		t.Error(err)
	}
	if got, err := (ClassifyScope{ReadRoots: []string{"/r"}, ReadOnly: []string{"/o", "/bad"}}).Resolve(resolve); err == nil {
		t.Errorf("an unresolved read_only directory gives %+v, want an error", got)
	}
}
