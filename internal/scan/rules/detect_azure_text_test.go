// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// TestAzureTextVariableProvenance requires distinguishable detector inputs
// for contributor text and a fixed value carried by the same variable.
// UNVERIFIED Azure reference sections 4 and 5, A7 and A17.
func TestAzureTextVariableProvenance(t *testing.T) {
	const pipeline = `variables:
  TEXT: SOURCE
jobs:
- job: review
  steps:
  - bash: claude -p "$(TEXT)"
`
	input := func(source string) []model.Node {
		t.Helper()
		p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
			Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject,
			Data: []byte(strings.Replace(pipeline, "SOURCE", source, 1)),
		}, nil)
		if len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 || len(p.Nodes) != 3 {
			t.Fatalf("unexpected model: nodes=%d diagnostics=%v unparsed=%v", len(p.Nodes), p.Diagnostics, p.Unparsed)
		}
		return p.Nodes
	}
	if cmp.Equal(input("$(Build.SourceVersionMessage)"), input("fixed"), cmp.Comparer(func(a, b model.Value) bool {
		return reflect.DeepEqual(a, b)
	})) {
		t.Fatal("contributor-controlled and fixed variable values produce identical CI nodes; SCN-634 cannot distinguish their prompt flows")
	}
}

func azureInput(t *testing.T, file string) rules.DetectInput {
	t.Helper()
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
		Path: azPath, Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte(file),
	}, nil)
	if len(p.Nodes) == 0 {
		t.Fatalf("the fixture does not parse: %v", p.Diagnostics)
	}
	return rules.DetectInput{
		Rule: rules.RuleRef{ID: "SCN-634", Version: 1}, Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"},
		Lists:  rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")}),
	}
}

func azureTextDetector(t *testing.T) rules.Detector {
	t.Helper()
	d, ok := rules.BuiltinDetectors().Lookup("azure_untrusted_text")
	if !ok {
		t.Fatal("azure_untrusted_text is not registered")
	}
	return d
}

// azureView is the part of a hit the tests compare: the line, then the
// value, syntax and sink of the evidence.
func azureView(h rules.DetectHit) string {
	ev := func(k string) string { s, _ := h.Evidence[k].Str(); return s }
	return fmt.Sprintf("%d %s %s %s", h.Location.Line, ev("value"), ev("syntax"), ev("sink"))
}

// TestAzureTextFixtures checks the release metadata of SCN-634 and runs its
// cases; SCN-633 stays unused.
func TestAzureTextFixtures(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-634" })
	if i < 0 {
		t.Fatal("SCN-634 is missing")
	}
	r := set[i]
	if r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
		t.Fatalf("unexpected release metadata: %+v", r)
	}
	if active, err := rules.InBuild(r.Release, "scan-0.1"); err != nil || active {
		t.Fatalf("scan-0.1 inclusion: %v, %v", active, err)
	}
	selected, err := rules.Select(set, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == "SCN-634" }) {
		t.Fatal("experimental rule selected by default")
	}
	selected, err = rules.Select(set, rules.Selection{Experimental: true, Rules: []string{"SCN-634"}})
	if err != nil || len(selected.Run) != 1 {
		t.Fatalf("explicit experimental selection: %v, %v", selected, err)
	}
	if slices.ContainsFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-633" }) {
		t.Fatal("unused rule is implemented")
	}
	tp, tn := 0, 0
	for _, tc := range r.Tests {
		if tc.Kind == "true_positive" {
			tp++
		} else {
			tn++
		}
		t.Run(tc.Case, func(t *testing.T) {
			if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(rulesDir, r, tc), t.TempDir()); err != nil {
				t.Fatal(err)
			}
		})
	}
	if tp < 3 || tn < 3 {
		t.Errorf("%d true-positive and %d true-negative cases, want at least 3 each", tp, tn)
	}
}

// UNVERIFIED Azure reference sections 4 and 5, A6, A7, A17, A32 and A35:
// the sources, syntaxes and sinks of SCN-634 and its exclusions.
func TestAzureTextCases(t *testing.T) {
	d := azureTextDetector(t)
	const head = "jobs:\n- job: review\n  steps:\n"
	step := func(script string) string {
		return "  - bash: |\n      " + strings.ReplaceAll(script, "\n", "\n      ") + "\n"
	}
	const msgEnv = "    env:\n      MSG: $(Build.SourceVersionMessage)\n"
	const alias = "variables:\n  TEXT: 'PR $(Build.SourceVersionMessage)'\n"
	const hook = "resources:\n  webhooks:\n  - webhook: issueHook\n    connection: acme\n"
	for _, tc := range []struct {
		name, file string
		want       []string
	}{
		{"macro prompt", head + step(`claude -p "$(Build.SourceVersionMessage)"`), []string{"4 Build.SourceVersionMessage macro prompt"}},
		{"macro args", head + step(`claude -p review --append-system-prompt="$(Build.SourceVersionAuthor)"`), []string{"4 Build.SourceVersionAuthor macro args"}},
		{"macro case-insensitive", head + step(`claude -p "$(build.requestedfor)"`), []string{"4 Build.RequestedFor macro prompt"}},
		{"macro script", head + step("echo \"$(System.PullRequest.SourceBranch)\"\nclaude -p review"), []string{"4 System.PullRequest.SourceBranch macro script"}},
		{"macro eval", head + step("eval \"$(Build.QueuedBy)\"\nclaude -p review"), []string{"4 Build.QueuedBy macro eval"}},
		{"webhook template", hook + head + step(`claude -p "${{ parameters.issueHook.resource.title }}"`), []string{"8 parameters.issueHook template prompt"}},
		{"variable alias macro", alias + head + step(`claude -p "$(TEXT)"`), []string{"6 Build.SourceVersionMessage macro prompt"}},
		{"variable alias template", alias + head + step(`claude -p "${{ variables.TEXT }}"`), []string{"6 Build.SourceVersionMessage template prompt"}},
		{"build number from branch", "name: $(Build.SourceBranchName)-$(Rev:r)\n" + head + step(`claude -p "$(Build.BuildNumber)"`), []string{"5 Build.BuildNumber macro prompt"}},
		{"env prompt", head + step(`claude -p "$MSG"`) + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"predefined env", head + step(`claude -p "$BUILD_SOURCEVERSIONMESSAGE"`), []string{"4 Build.SourceVersionMessage env prompt"}},
		{"variable alias env", alias + head + step(`claude -p "${TEXT}"`), []string{"6 Build.SourceVersionMessage env prompt"}},
		{"env eval", head + step("eval \"$MSG\"\nclaude -p review") + msgEnv, []string{"4 Build.SourceVersionMessage env eval"}},
		{"env shell string", head + step("bash -c \"echo $MSG\"\nclaude -p review") + msgEnv, []string{"4 Build.SourceVersionMessage env shell_string"}},
		{"env unquoted", head + step("echo $MSG\nclaude -p review") + msgEnv, []string{"4 Build.SourceVersionMessage env unquoted"}},
		{"env through shell variable", head + step("T=\"$MSG\"\nclaude -p \"$T\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},

		{"macro in single quotes", head + step(`claude -p '$(Build.SourceVersionMessage)'`), []string{"4 Build.SourceVersionMessage macro prompt"}},
		{"macro in single-quoted args", head + step(`claude -p review --append-system-prompt='$(Build.QueuedBy)'`), []string{"4 Build.QueuedBy macro args"}},
		{"macro in single-quoted eval", head + step("eval 'echo $(Build.QueuedBy)'\nclaude -p review"), []string{"4 Build.QueuedBy macro eval"}},
		{"macro in single-quoted shell string", head + step("bash -c 'echo $(Build.QueuedBy)'\nclaude -p review"), []string{"4 Build.QueuedBy macro shell_string"}},
		{"macros on several lines", head + step("echo \"$(Build.QueuedBy)\"\necho \"$(Build.RequestedFor)\"\necho \"$(Build.QueuedBy) again\"\nclaude -p review"), []string{
			"4 Build.QueuedBy macro script", "4 Build.RequestedFor macro script",
		}},
		{"macros on one line", head + step("echo \"$(Build.QueuedBy) $(Build.RequestedFor)\"\nclaude -p review"), []string{
			"4 Build.QueuedBy macro script", "4 Build.RequestedFor macro script",
		}},
		{"script macro beside a prompt macro", head + step("echo \"$(Build.QueuedBy)\"\nclaude -p \"$(Build.RequestedFor)\""), []string{
			"4 Build.RequestedFor macro prompt", "4 Build.QueuedBy macro script",
		}},

		// A plain assignment replaces the env value; one that may not run,
		// that runs in another shell or that is not plain text does not.
		{"env overridden", head + step("MSG=fixed\nclaude -p \"$MSG\"") + msgEnv, nil},
		{"env overridden by export", head + step("export MSG='a fixed text'; claude -p \"$MSG\"") + msgEnv, nil},
		{"env overridden before a shell document", head + step("MSG=fixed\nbash <<'EOF'\nclaude -p \"$MSG\"\nEOF") + msgEnv, nil},
		{"env used before the override", head + step("claude -p \"$MSG\"\nMSG=fixed") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden after a test", head + step("[ -n \"$MSG\" ] || MSG=fixed\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden after a broken line", head + step("test -f x &&\nMSG=fixed\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in a branch", head + step("if test -f x; then\nMSG=fixed\nfi\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in a subshell", head + step("(\nMSG=fixed\n)\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in a pipe", head + step("MSG=fixed | true\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in the background", head + step("MSG=fixed &\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in a child shell", head + step("bash <<'EOF'\nMSG=fixed\nEOF\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env shortened", head + step("MSG=\"${MSG:0:80}\"\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env prefix assignment", head + step("MSG=fixed claude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden then read", head + step("MSG=fixed\nread -r MSG < title.txt\nclaude -p \"$MSG\"") + msgEnv, []string{"4 Build.SourceVersionMessage env prompt"}},
		{"env overridden in another step", head + step("MSG=fixed") + msgEnv + step(`claude -p "$BUILD_SOURCEVERSIONMESSAGE"`), []string{"8 Build.SourceVersionMessage env prompt"}},

		{"runtime parameter", "parameters:\n- name: text\n  type: string\n" + head + step(`claude -p "${{ parameters.text }}"`), nil},
		{"source branch", head + step(`claude -p "$(Build.SourceBranch) $(Build.SourceBranchName)"`), nil},
		{"build number fixed", head + step(`claude -p "$(Build.BuildNumber)"`), nil},
		{"quoted env outside agent", head + step("echo \"$MSG\"\nclaude -p review") + msgEnv, nil},
		{"fixed variable", "variables:\n  TEXT: fixed\n" + head + step(`claude -p "$(TEXT)"`), nil},
		{"setvariable", head + step(`echo "##vso[task.setvariable variable=T]x"`) + step(`claude -p "$(T)"`), nil},
		{"single-quoted env", head + step(`claude -p '$MSG'`) + msgEnv, nil},
		{"no agent", head + step(`eval "$(Build.SourceVersionMessage)"`), nil},
		{"other job", "jobs:\n- job: a\n  steps:\n" + step(`eval "$(Build.SourceVersionMessage)"`) + "- job: b\n  steps:\n" + step("claude -p review"), nil},
		{"env of another step", head + "  - bash: echo\n" + msgEnv + step(`claude -p "$MSG"`), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, azureInput(t, tc.file))
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed %v", out.Unassessed)
			}
			got := []string{}
			for _, h := range out.Hits {
				got = append(got, azureView(h))
				want := []string{"file", "job", "line", "sink", "syntax", "value"}
				if diff := cmp.Diff(want, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
					t.Errorf("evidence fields (-want +got):\n%s", diff)
				}
				if h.Location.Path != azPath {
					t.Errorf("location %+v", h.Location)
				}
			}
			if diff := cmp.Diff(append([]string{}, tc.want...), got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
		})
	}
}

// An agent job whose variable values or scripts the model does not hold is
// not assessed, never clean.
func TestAzureTextUnknown(t *testing.T) {
	d := azureTextDetector(t)
	const vars, env, script = "a variable value of the agent job cannot be read",
		"a step env of the agent job cannot be read", "a script of the job cannot be read"
	for _, tc := range []struct {
		name, file string
		want       []string
	}{
		{"variable value", "variables:\n  TEXT: {nested: 1}\nsteps:\n- bash: claude -p review\n", []string{vars}},
		{"conditional list entry", "variables:\n- ${{ if eq(1, 1) }}:\n  - name: TEXT\n    value: $(Build.SourceVersionMessage)\nsteps:\n- bash: claude -p \"$(TEXT)\"\n", []string{vars}},
		{"conditional value of a list entry", "variables:\n- name: TEXT\n  ${{ if eq(1, 1) }}:\n    value: $(Build.SourceVersionMessage)\nsteps:\n- bash: claude -p \"$(TEXT)\"\n", []string{vars}},
		{"conditional mapping entry", "variables:\n  ${{ if eq(1, 1) }}:\n    TEXT: $(Build.SourceVersionMessage)\nsteps:\n- bash: claude -p \"$(TEXT)\"\n", []string{vars}},
		{"step env", "steps:\n- bash: claude -p \"$MSG\"\n  env: [MSG]\n", []string{env}},
		{"step env value", "steps:\n- bash: claude -p \"$MSG\"\n  env: {MSG: [x]}\n", []string{env}},
		{"variable value and step env", "variables:\n  TEXT: [x]\nsteps:\n- bash: claude -p \"$MSG\"\n  env: [MSG]\n", []string{env, vars}},
		{"script", "steps:\n- bash: claude -p review\n- bash: [x]\n", []string{script}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, azureInput(t, tc.file))
			got := []string{}
			for _, u := range out.Unassessed {
				if u.Path != azPath || u.Reason != "input_unparsed" {
					t.Errorf("unassessed %+v, want reason input_unparsed at %s", u, azPath)
				}
				got = append(got, u.Detail)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" || len(out.Hits) != 0 {
				t.Fatalf("hits=%v, unassessed (-want +got):\n%s", out.Hits, diff)
			}
		})
	}
}

// Other platforms are not evaluated, and malformed scripts stay bounded.
func TestAzureTextIsolationAndBounds(t *testing.T) {
	d := azureTextDetector(t)
	out := dettest.Run(t, d, textInput(t, "pipelines:\n  default:\n    - step:\n        script:\n          - claude -p \"$(git log -1 --format=%B)\"\n"))
	if len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Fatal("other platform was evaluated")
	}
	for _, script := range []string{
		strings.Repeat("$(Build.QueuedBy)", 200), strings.Repeat("${{", 300), strings.Repeat("$(", 300),
		"claude -p \"${{ parameters.issueHook", "bash <<EOF\nclaude -p \"$(Build.QueuedBy)\"\nEOF\n", "\x00$(${{}})",
	} {
		file := "steps:\n- bash: " + fmt.Sprintf("%q", script) + "\n"
		if err := dettest.Check(t.Context(), d, azureInput(t, file)); err != nil {
			t.Fatalf("script %.40q: %v", script, err)
		}
	}
}
