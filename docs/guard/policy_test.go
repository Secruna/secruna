// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package guarddocs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// yamlBlocks returns the fenced yaml blocks of a page, in order, without the fences.
func yamlBlocks(t *testing.T, page string) []string {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	var blocks []string
	var cur []string
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case !in && strings.TrimSpace(line) == "```yaml":
			in, cur = true, nil
		case in && strings.TrimSpace(line) == "```":
			in = false
			blocks = append(blocks, strings.Join(cur, "\n")+"\n")
		case in:
			cur = append(cur, line)
		}
	}
	return blocks
}

// TestPolicyExamples: the examples of policy.md validate with secruna guard validate, and the
// decisions the page states for them hold (strictest wins; narrowing a rule). A policy whose
// test expects first-match semantics is invalid.
func TestPolicyExamples(t *testing.T) {
	blocks := yamlBlocks(t, "policy.md")
	if len(blocks) != 3 {
		t.Fatalf("policy.md has %d yaml blocks, want 3", len(blocks))
	}
	full, twoRules, narrowed := blocks[0], blocks[1], blocks[2]
	header, _, ok := strings.Cut(full, "\nrules:\n")
	if !ok {
		t.Fatal("the first example has no rules section")
	}
	header += "\n"
	gitIsFine, _, ok := strings.Cut(twoRules, "  - id: pushes-ask\n")
	if !ok {
		t.Fatal("the second example has no rule pushes-ask")
	}
	tests := func(lines ...string) string { return "tests:\n  - " + strings.Join(lines, "\n  - ") + "\n" }
	bin := build(t)
	f := newFixture(t)
	for _, tc := range []struct {
		name, doc string
		valid     bool
	}{
		{"structure", full, true},
		{"strictest wins", header + twoRules + tests(
			`{ action: { shell: "git push origin main" }, expect: ask }`,
			`{ action: { shell: "git status" }, expect: auto }`), true},
		{"not first match", header + twoRules + tests(`{ action: { shell: "git push origin main" }, expect: auto }`), false},
		{"narrowed", header + gitIsFine + strings.TrimPrefix(narrowed, "rules:\n") + tests(
			`{ action: { shell: "git push origin feature/x" }, expect: auto }`,
			`{ action: { shell: "git push origin main" }, expect: ask }`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(f.dir, strings.ReplaceAll(tc.name, " ", "-")+".yaml")
			if err := os.WriteFile(path, []byte(tc.doc), 0o600); err != nil {
				t.Fatal(err)
			}
			exit, out := f.run(t, bin, "guard", "validate", path)
			if (exit == 0) != tc.valid {
				t.Fatalf("guard validate exited %d, want valid=%v:\n%s\n%s", exit, tc.valid, out, tc.doc)
			}
		})
	}
}
