// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestMarketplaceCaseConfig(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		bad        bool
		want       []string
	}{
		{"trusted", "trusted_marketplaces: [acme]\n", false, []string{"acme"}},
		{"absent", "", false, []string{}},
		{"unknown", "unknown: true\n", true, nil},
		{"scan", "scan_yaml: {}\n", true, nil},
		{"flags", "flags: [fail_on]\n", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "case.yaml"), []byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			cfg, err := readCaseConfig(dir)
			if tc.bad {
				if err == nil {
					t.Fatal("invalid field accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			v, st := scanConfig(cfg).Get("trusted_marketplaces")
			if st != model.StatusFound || v.Kind() != model.KindList {
				t.Fatal("trusted_marketplaces is not a list")
			}
			got := []string{}
			for _, item := range v.Items() {
				s, _ := item.Str()
				got = append(got, s)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

func TestDocumentCaseNodes(t *testing.T) {
	for _, tc := range []struct {
		path, data, kind string
		unknown          bool
	}{
		{".claude/agents/acme.md", "---\npermissionMode: bypassPermissions\n---\n", "agent", false},
		{".claude/skills/acme/SKILL.md", "---\nallowed-tools: Bash(git status)\n---\n", "skill", false},
		{".claude/agents/acme.md", "---\nhooks: [\n---\n", "agent", true},
	} {
		t.Run(tc.kind+tc.data, func(t *testing.T) {
			work := t.TempDir()
			if err := writeGit(t.TempDir(), filepath.Join(work, unitDir)); err != nil {
				t.Fatal(err)
			}
			if err := writeFile(filepath.Join(work, unitDir, tc.path), []byte(tc.data)); err != nil {
				t.Fatal(err)
			}
			units, err := scanUnits(t.Context(), work, caseConfig{})
			if err != nil {
				t.Fatal(err)
			}
			nodes := model.NewIndex(units[0].unit.Nodes...).ByKind(parse.KindAgentDoc)
			if len(nodes) != 1 {
				t.Fatalf("agent_doc nodes = %d, want 1", len(nodes))
			}
			kind, _ := nodes[0].Root().Get("doc_kind")
			got, _ := kind.Str()
			if diff := cmp.Diff(tc.kind, got); diff != "" {
				t.Fatal(diff)
			}
			front, _ := nodes[0].Root().Get("front_matter")
			if (front.Kind() == model.KindUnknown) != tc.unknown {
				t.Fatal("front matter assessment differs")
			}
		})
	}
}

// scanSCN108 writes files (unit-relative path to content) into one unit,
// scans it and evaluates SCN-108; it returns the paths of the findings in
// order and the not_assessed records.
func scanSCN108(t *testing.T, files map[string]string) (paths, na []string) {
	t.Helper()
	work := t.TempDir()
	if err := writeGit(t.TempDir(), filepath.Join(work, unitDir)); err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := writeFile(filepath.Join(work, unitDir, name), []byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == "SCN-108" })
	if i < 0 {
		t.Fatal("SCN-108 has no built-in plan")
	}
	units, err := scanUnits(t.Context(), work, caseConfig{})
	if err != nil {
		t.Fatal(err)
	}
	finals, na, err := evaluate(t.Context(), plans[i:i+1], units)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range finals {
		paths = append(paths, f.Location.Path)
	}
	return paths, na
}

// TestSCN108NotAssessed: front matter that does not parse is not assessed,
// never a silent pass.
func TestSCN108NotAssessed(t *testing.T) {
	paths, na := scanSCN108(t, map[string]string{
		".claude/agents/acme.md":       "---\npermissionMode: [\n---\n",
		".claude/skills/acme/SKILL.md": "---\nallowed-tools: [\n---\n",
	})
	if len(paths) != 0 {
		t.Fatalf("findings on unparsed front matter: %v", paths)
	}
	for _, p := range []string{".claude/agents/acme.md", ".claude/skills/acme/SKILL.md"} {
		if !slices.ContainsFunc(na, func(s string) bool { return strings.Contains(s, p) }) {
			t.Errorf("%s is not reported not assessed: %v", p, na)
		}
	}
}

// TestSCN108AllowedToolsLists: every entry of the data lists that SCN-105's
// interpreter, downloader, package-runner and publish patterns are made of
// is matched in allowed-tools, with the wildcard and the legacy colon form;
// specific commands are not.
func TestSCN108AllowedToolsLists(t *testing.T) {
	broad := []string{"Bash", "Bash(*)", "PowerShell", "PowerShell(*)", "WebFetch"}
	for _, list := range []string{"interpreter_programs", "downloader_programs", "package_runners"} {
		values := rules.BuiltinListValues(list)
		if len(values) == 0 {
			t.Fatalf("data list %s is empty", list)
		}
		for _, v := range values {
			broad = append(broad, "Bash("+v+" *)", "Bash("+v+":*)")
		}
	}
	for _, v := range rules.BuiltinListValues("publish_command_prefixes") {
		broad = append(broad, "Bash("+v+"*)", "Bash("+v+" --force *)")
	}
	narrow := []string{"Read", "Bash(git status)", "Bash(npm run test:*)", "Bash(python scripts/gen.py *)", "WebFetch(domain:example.com)", "Bash(git pushd)"}
	files := map[string]string{}
	want := map[string]bool{}
	for i, tool := range append(slices.Clone(broad), narrow...) {
		name := fmt.Sprintf(".claude/skills/s%03d/SKILL.md", i)
		files[name] = "---\nallowed-tools: [" + strconv.Quote(tool) + "]\n---\n"
		want[name] = i < len(broad)
	}
	paths, na := scanSCN108(t, files)
	if len(na) > 0 {
		t.Fatalf("not assessed: %v", na)
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		tool := files[name]
		if got := slices.Contains(paths, name); got != want[name] {
			t.Errorf("%q: finding = %v, want %v", tool, got, want[name])
		}
	}
}

func TestT080RuleSuites(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"SCN-108", "SCN-109"} {
		t.Run(id, func(t *testing.T) {
			var rule *rules.Rule
			for _, r := range set {
				if r.ID == id {
					rule = r
				}
			}
			if rule == nil {
				t.Fatal("rule missing from embedded catalogue")
			}
			if rule.Priority != "should" {
				t.Fatalf("priority = %s, want should", rule.Priority)
			}
			for _, tc := range rule.Tests {
				t.Run(tc.Case, func(t *testing.T) {
					if _, err := Verify(t.Context(), set, NewCase("../../../../rules", rule, tc), t.TempDir()); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}
