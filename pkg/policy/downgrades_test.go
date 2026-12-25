// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"slices"
	"testing"
)

// TestBuiltinDowngrades: the check names the built-in publish and outbound entries that a
// classify entry lowers, also for a program written as a path or a prefix, and an entry that
// it cannot compare is an error, never "lowers nothing" (guard-classification §6.8 rule 2).
func TestBuiltinDowngrades(t *testing.T) {
	entry := func(program, sub, class string) ClassifyEntry {
		x := ClassifyEntry{Program: OneOrMore{program}, Class: class}
		if sub != "" {
			x.Subcommand = OneOrMore{sub}
		}

		return x
	}

	for name, tc := range map[string]struct {
		entry ClassifyEntry
		want  string // an id that is reported; "" means none is
	}{
		"a program without a row":     {entry("golangci-lint", "run", "local"), ""},
		"a class that is raised":      {entry("make", "ship", "publish"), ""},
		"a class that is kept":        {entry("git", "push", "publish"), ""},
		"git push as local":           {entry("git", "push", "local"), "git.push"},
		"git push as read":            {entry("git", "push", "read"), "git.push"},
		"every program as local":      {entry("*", "", "local"), "git.push"},
		"a path, by its base name":    {entry("./bin/git", "push", "local"), "git.push"},
		"a path prefix, git push":     {entry("/usr/b*", "push", "local"), "git.push"},
		"a path of a program unknown": {entry("./ops/tool", "", "local"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			ids, err := BuiltinDowngrades(LayerClassify{Layer: LayerUser, Entry: tc.entry})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && len(ids) != 0 || tc.want != "" && !slices.Contains(ids, tc.want) {
				t.Errorf("lowered entries %q, want %q", ids, tc.want)
			}
		})
	}

	if ids, err := BuiltinDowngrades(LayerClassify{Layer: LayerUser, Entry: entry("m?ke", "", "read")}); err == nil {
		t.Errorf("an entry that cannot be compared: %q and no error", ids)
	}
}
