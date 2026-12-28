// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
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
		{"scan", "scan_yaml: {}\n", false, []string{}},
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

// scanRule writes files (unit-relative path to content) into one unit,
// scans it and evaluates the built-in rule id; it returns the findings in
// order and the not_assessed records.
func scanRule(t *testing.T, id string, files map[string]string) (finals []engine.Final, na []string) {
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
	i := slices.IndexFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == id })
	if i < 0 {
		t.Fatalf("%s has no built-in plan", id)
	}
	units, err := scanUnits(t.Context(), work, caseConfig{})
	if err != nil {
		t.Fatal(err)
	}
	finals, na, err = evaluate(t.Context(), plans[i:i+1], units)
	if err != nil {
		t.Fatal(err)
	}
	return finals, na
}

// TestSCN105AllowRuleLists: every entry of the data lists behind the
// interpreter, downloader and publish branches is a finding of its category
// when a wildcard follows it, after a space or attached to the name, in any
// letter case and in the legacy colon form; the same programs with a
// specific command are not.
func TestSCN105AllowRuleLists(t *testing.T) {
	want := map[string]string{
		"Bash(python* *)": "interpreter", "Bash(node* *)": "interpreter", "Bash(python3.11 *)": "interpreter",
		"Bash(eval *)": "interpreter", "Bash(sudo *)": "interpreter", "Bash(ssh *)": "interpreter",
		"Bash(eval*)": "interpreter", "Bash(sudo*)": "interpreter", "Bash(ssh*)": "interpreter",
		"Bash(python3.11*)": "interpreter", "Bash(curl* *)": "downloader",
		"PowerShell(Invoke-WebRequest *)": "downloader",
	}
	narrow := []string{
		"Bash(pnpm run test *)", "Bash(pnpm dlx cowsay *)", "Bash(pipx list *)", "Bash(uv tool list *)",
		"Bash(python scripts/gen.py *)", "Bash(python3.11 scripts/gen.py *)", "Bash(pythonic *)",
		"Bash(curl https://api.example.com/*)", "Bash(git pushd *)", "Bash(git push)",
		"Bash(nodemon*)", "Bash(shellcheck*)", "Bash(ssh-keygen*)", "Bash(pnpm run*)", "Bash(./scripts/*)",
	}
	for list, category := range map[string]string{
		"interpreter_programs": "interpreter", "package_runners": "interpreter", "downloader_programs": "downloader",
	} {
		for _, v := range rules.BuiltinListValues(list) {
			want["Bash("+v+" *)"], want["Bash("+v+":*)"] = category, category
			want["Bash("+v+"*)"], want["PowerShell("+strings.ToUpper(v)+"*)"] = category, category
			want["PowerShell("+strings.ToUpper(v)+" *)"] = category
			narrow = append(narrow, "Bash("+v+" ./acme.txt)")
		}
	}
	for _, v := range rules.BuiltinListValues("publish_command_prefixes") {
		want["Bash("+v+"*)"], want["Bash("+v+":*)"], want["Bash("+v+" --force *)"] = "publish", "publish", "publish"
		narrow = append(narrow, "Bash("+v+")")
	}
	allow, err := json.Marshal(append(slices.Sorted(maps.Keys(want)), narrow...))
	if err != nil {
		t.Fatal(err)
	}
	finals, na := scanRule(t, "SCN-105", map[string]string{
		".claude/settings.json": `{"permissions": {"allow": ` + string(allow) + `}}`,
	})
	if len(na) > 0 {
		t.Fatalf("not assessed: %v", na)
	}
	got := map[string]string{}
	for _, f := range finals {
		data, err := json.Marshal(f.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		var ev struct{ Rule, Category string }
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatal(err)
		}
		if _, dup := got[ev.Rule]; dup {
			t.Errorf("%s has more than one finding", ev.Rule)
		}
		got[ev.Rule] = ev.Category
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("rule to category (-want +got):\n%s", diff)
	}
}

// TestDocumentRulesNotAssessed: a document or settings file that does not
// parse, or is over the size limit and so not read, is not assessed, never a
// silent pass.
func TestDocumentRulesNotAssessed(t *testing.T) {
	large := strings.Repeat("a", discover.MaxCandidateBytes+1)
	for _, tc := range []struct{ name, rule, path, data string }{
		{"agent front matter", "SCN-108", ".claude/agents/acme.md", "---\npermissionMode: [\n---\n"},
		{"skill front matter", "SCN-108", ".claude/skills/acme/SKILL.md", "---\nallowed-tools: [\n---\n"},
		{"agent too large", "SCN-108", ".claude/agents/acme.md", "---\npermissionMode: bypassPermissions\n---\n" + large},
		{"command too large", "SCN-108", ".claude/commands/acme.md", "---\nallowed-tools: Bash\n---\n" + large},
		{"settings syntax", "SCN-109", ".claude/settings.json", `{"extraKnownMarketplaces": [`},
		{"settings too large", "SCN-109", ".claude/settings.json", `{"enabledPlugins": {"audit@acme": true}, "x": "` + large + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finals, na := scanRule(t, tc.rule, map[string]string{tc.path: tc.data})
			if len(finals) != 0 {
				t.Errorf("%d findings on a file that was not assessed", len(finals))
			}
			if !slices.ContainsFunc(na, func(s string) bool { return strings.HasPrefix(s, tc.rule+" "+tc.path+": ") }) {
				t.Errorf("%s is not reported not assessed: %v", tc.path, na)
			}
		})
	}
}

// TestSCN108AllowedToolsLists: every entry of the data lists that SCN-105's
// interpreter, downloader, package-runner and publish patterns are made of
// is matched in allowed-tools, with the wildcard and the legacy colon form;
// specific commands are not. Every tool that SCN-105 reports in
// permissions.allow is reported in allowed-tools too.
func TestSCN108AllowedToolsLists(t *testing.T) {
	broad := []string{
		"Bash", "Bash(*)", "PowerShell", "PowerShell(*)", "WebFetch", "WebFetch(*)",
		"Bash(python* *)", "Bash(node* *)", "Bash(node*:*)", "Bash(curl  *)", "PowerShell(iwr *)",
		"Bash(eval *)", "Bash(sudo *)", "Bash(ssh *)",
	}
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
		broad = append(broad, "Bash("+v+"*)", "Bash("+v+" --force *)", "Bash("+v+":*)")
	}
	narrow := []string{
		"Read", "Write", "Edit", "BashOutput", "Bash(git status)", "Bash(npm run test:*)", "Bash(python scripts/gen.py *)",
		"Bash(nodemon *)", "Bash(shellcheck *)", "Bash(git pushd)", "Bash(git pushd *)", "Bash(git push origin main)",
		"WebFetch(domain:example.com)", "WebFetch(domain:*.example.com)",
	}
	tools := append(slices.Clone(broad), narrow...)
	files := map[string]string{}
	for i, tool := range tools {
		files[fmt.Sprintf(".claude/skills/s%03d/SKILL.md", i)] = "---\nallowed-tools: [" + strconv.Quote(tool) + "]\n---\n"
	}
	finals, na := scanRule(t, "SCN-108", files)
	if len(na) > 0 {
		t.Fatalf("not assessed: %v", na)
	}
	found := map[string]bool{}
	for _, f := range finals {
		found[f.Location.Path] = true
	}
	allow, err := json.Marshal(map[string]any{"permissions": map[string]any{"allow": tools}})
	if err != nil {
		t.Fatal(err)
	}
	finals, na = scanRule(t, "SCN-105", map[string]string{".claude/settings.json": string(allow)})
	if len(finals) == 0 || len(na) > 0 {
		t.Fatalf("SCN-105: %d findings, not assessed: %v", len(finals), na)
	}
	allowed := map[string]bool{}
	for _, f := range finals {
		rule, _ := f.Evidence["rule"].(string)
		allowed[rule] = true
	}
	for i, tool := range tools {
		got := found[fmt.Sprintf(".claude/skills/s%03d/SKILL.md", i)]
		if want := i < len(broad); got != want {
			t.Errorf("%q: finding = %v, want %v", tool, got, want)
		}
		if allowed[tool] && !got {
			t.Errorf("%q is reported by SCN-105 and not by SCN-108", tool)
		}
	}
}

func TestDocumentRuleSuites(t *testing.T) {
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
