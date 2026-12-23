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
