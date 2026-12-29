// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

func azureOutputInput(t *testing.T, file string) rules.DetectInput {
	t.Helper()
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "unit"}, parse.FileInput{
		Path: "azure-pipelines.yml", Data: []byte(file), Scope: model.ScopeProject,
	}, nil)
	return rules.DetectInput{
		Nodes:  model.NewIndex(p.Nodes...),
		Params: map[string]any{"agent_clis": "gha_agent_clis"}, Lists: rules.BuiltinLists(),
	}
}

func TestAzureOutputRelease(t *testing.T) {
	var cat rules.Catalogue
	all, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == "SCN-639" })
	if i < 0 {
		t.Fatal("SCN-639 missing")
	}
	r := all[i]
	active, err := rules.InBuild(r.Release, "scan-0.1")
	if err != nil || active || r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" || r.Severity.Default != "high" {
		t.Fatalf("unexpected release metadata: %+v; %v", r, err)
	}
	selected, err := rules.Select(all, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == rID639 }) {
		t.Fatal("selected by default")
	}
	built, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(built, func(r *rules.Rule) bool { return r.ID == rID639 }) {
		t.Fatal("active in current build")
	}
	keys := []string{"commands_restricted", "env_secrets", "file", "job", "log_visibility", "step", "token_to_agent"}
	if diff := cmp.Diff(keys, slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
		t.Fatal(diff)
	}
	counts := map[string]int{}
	for _, c := range r.Tests {
		counts[c.Kind]++
	}
	if counts["true_positive"] < 3 || counts["true_negative"] < 3 {
		t.Fatalf("fixture counts: %v", counts)
	}
}

const rID639 = "SCN-639"

type azureOutputFiles fstest.MapFS

func (f azureOutputFiles) Open(name string) (io.ReadCloser, error) {
	return fstest.MapFS(f).Open(name)
}

func TestAzureOutputLocationsAndJobs(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("azure_logging_commands")
	if !ok {
		t.Fatal("missing detector")
	}
	files := azureOutputFiles{"steps.yml": {Data: []byte("steps:\n- bash: claude -p review\n  env: {DEPLOY_TOKEN: '$(deployToken)'}\n")}}
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "unit"}, parse.FileInput{Path: "azure-pipelines.yml", Data: []byte("jobs:\n- job: review\n  steps:\n  - template: steps.yml\n")}, files)
	in := azureOutputInput(t, "steps: []")
	in.Nodes = model.NewIndex(p.Nodes...)
	out := dettest.Run(t, d, in)
	if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
		t.Fatalf("template result: %+v", out)
	}
	h := out.Hits[0]
	if h.Location.Path != "steps.yml" || h.Location.Line != 2 {
		t.Fatalf("template location: %+v", h.Location)
	}
	if file, _ := h.Evidence["file"].Str(); file != "steps.yml" {
		t.Fatalf("file = %q", file)
	}
	// Identically named jobs in different stages must not share credentials.
	in = azureOutputInput(t, "stages:\n- stage: publish\n  jobs:\n  - job: review\n    steps:\n    - checkout: self\n      persistCredentials: true\n    - bash: echo publish\n- stage: inspect\n  jobs:\n  - job: review\n    steps:\n    - bash: claude -p review\n")
	if out := dettest.Run(t, d, in); len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Fatalf("job isolation: %+v", out)
	}
	// The Azure detector must not report a GitHub node with similar fields.
	in.Nodes = model.NewIndex(model.Node{Kind: model.KindCIStep, Fields: []model.Member{
		{Key: "platform", Value: model.NewString("github-actions", "", model.Loc{})},
		{Key: "script", Value: model.NewString("claude -p '$(System.AccessToken)'", "", model.Loc{})},
	}})
	if out := dettest.Run(t, d, in); len(out.Hits) != 0 {
		t.Fatalf("other platform: %+v", out)
	}
}

func TestAzureOutputTemplateIsolation(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("azure_logging_commands")
	if !ok {
		t.Fatal("missing detector")
	}
	files := azureOutputFiles{
		"publish.yml": {Data: []byte("jobs:\n- job: review\n  steps:\n  - bash: echo publish\n    env: {DEPLOY_TOKEN: '$(deployToken)'}\n")},
		"inspect.yml": {Data: []byte("jobs:\n- job: review\n  steps:\n  - bash: claude -p review\n")},
	}
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "unit"}, parse.FileInput{Path: "azure-pipelines.yml", Data: []byte("stages:\n- stage: publish\n  jobs:\n  - template: publish.yml\n- stage: inspect\n  jobs:\n  - template: inspect.yml\n")}, files)
	in := azureOutputInput(t, "steps: []")
	in.Nodes = model.NewIndex(p.Nodes...)
	if out := dettest.Run(t, d, in); len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Fatalf("template job isolation: %+v", out)
	}
}

// One agent-step template expanded in two stages gives hits with the same file,
// line and evidence; each expansion keeps its own finding.
func TestAzureOutputRepeatedTemplateIdentity(t *testing.T) {
	plan := circleAgentPlan(t, rID639)
	files := azureOutputFiles{"steps.yml": {Data: []byte("steps:\n- bash: claude -p review\n  env: {DEPLOY_TOKEN: '$(deployToken)'}\n")}}
	stage := func(name string) string {
		return "- stage: " + name + "\n  jobs:\n  - job: review\n    steps:\n    - template: steps.yml\n"
	}
	build := func(stages string) []engine.Finding {
		t.Helper()
		p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
			Path: "azure-pipelines.yml", Data: []byte("stages:\n" + stages), Scope: model.ScopeProject,
		}, files)
		res := plan.EvaluateContext(t.Context(), rules.Unit{ID: "local/acme-app", Nodes: p.Nodes}, rules.Env{})
		var raws []engine.Raw
		for _, h := range res.Hits {
			raws = append(raws, engine.Raw{Hit: h.Hit})
		}
		found, err := engine.Build(plan.Rule, raws)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	one, two := build(stage("build")), build(stage("build")+stage("inspect"))
	if len(one) != 1 || len(two) != 2 {
		t.Fatalf("findings: %d for one stage, %d for two", len(one), len(two))
	}
	if two[0].Fingerprint == two[1].Fingerprint || two[0].ID == two[1].ID {
		t.Fatalf("expansions share an identity: %s", two[0].ID)
	}
	if one[0].Fingerprint != two[0].Fingerprint {
		t.Fatal("a second expansion changes the identity of the first")
	}
	for _, f := range two {
		if f.Location.Path != "steps.yml" || f.Location.StartLine != 2 {
			t.Fatalf("location: %+v", f.Location)
		}
	}
}

// Variable names are case-insensitive, and a declared variable may stand for
// the job token.
func TestAzureOutputTokenReferences(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("azure_logging_commands")
	if !ok {
		t.Fatal("missing detector")
	}
	const agent = "steps:\n- bash: claude -p '$(tok)'\n"
	for _, tc := range []struct {
		name, file          string
		hit, unknown, token bool
		names               []string
	}{
		{name: "script case", file: "steps:\n- bash: claude -p '$(system.accesstoken)'\n", hit: true, token: true},
		{name: "env case", file: "steps:\n- bash: claude -p review\n  env: {SYSTEM_ACCESSTOKEN: '$(SYSTEM.ACCESSTOKEN)'}\n", hit: true, token: true},
		{name: "other env name", file: "steps:\n- bash: claude -p review\n  env: {GH_TOKEN: '$(System.AccessToken)'}\n", hit: true, token: true, names: []string{"GH_TOKEN"}},
		{name: "embedded in env", file: "steps:\n- bash: claude -p review\n  env: {HEADER: 'bearer $(System.AccessToken)'}\n", hit: true, token: true, names: []string{"HEADER"}},
		{name: "model key name", file: "steps:\n- bash: claude -p review\n  env: {OPENAI_API_KEY: '$(System.AccessToken)'}\n", hit: true, token: true},
		{name: "alias map", file: "variables: {tok: '$(System.AccessToken)'}\n" + agent, hit: true, token: true},
		{name: "alias list", file: "variables:\n- name: TOK\n  value: $(System.AccessToken)\n" + agent, hit: true, token: true},
		{name: "alias chain", file: "variables: {tok: '$(inner)', inner: '$(System.AccessToken)'}\n" + agent, hit: true, token: true},
		{name: "alias runtime expression", file: "variables: {tok: \"$[variables['System.AccessToken']]\"}\n" + agent, hit: true, token: true},
		{name: "alias in env", file: "variables: {tok: '$(System.AccessToken)'}\nsteps:\n- bash: claude -p review\n  env: {OPENAI_API_KEY: '$(tok)'}\n", hit: true, token: true},
		{name: "alias cycle", file: "variables: {tok: '$(inner)', inner: '$(tok)'}\n" + agent},
		{name: "literal variable", file: "variables: {tok: review}\n" + agent},
		{name: "job overrides alias", file: "variables: {tok: '$(System.AccessToken)'}\njobs:\n- job: review\n  variables: {TOK: review}\n  steps:\n  - bash: claude -p '$(tok)'\n"},
		{name: "alias of another job", file: "jobs:\n- job: publish\n  variables: {tok: '$(System.AccessToken)'}\n  steps:\n  - bash: echo publish\n- job: review\n  steps:\n  - bash: claude -p '$(tok)'\n"},
		{name: "similar name", file: "steps:\n- bash: claude -p '$(MySystem.AccessToken)'\n"},
		{name: "unreadable variables", file: "variables: acme\n" + agent, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, azureOutputInput(t, tc.file))
			if (len(out.Hits) == 1) != tc.hit || len(out.Hits) > 1 || (len(out.Unassessed) > 0) != tc.unknown {
				t.Fatalf("output: %+v", out)
			}
			if !tc.hit {
				return
			}
			if token, _ := out.Hits[0].Evidence["token_to_agent"].Bool(); token != tc.token {
				t.Fatalf("token = %v", token)
			}
			var names []string
			for _, v := range out.Hits[0].Evidence["env_secrets"].Items() {
				s, _ := v.Str()
				names = append(names, s)
			}
			if diff := cmp.Diff(tc.names, names); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

func TestAzureOutput(t *testing.T) {
	d, ok := rules.BuiltinDetectors().Lookup("azure_logging_commands")
	if !ok {
		t.Fatal("missing azure_logging_commands")
	}
	for _, tc := range []struct {
		name, steps         string
		hit, unknown, token bool
		names               []string
	}{
		{name: "token macro", steps: "- bash: claude -p '$(System.AccessToken)'\n", hit: true, token: true},
		{name: "env token", steps: "- bash: claude -p review\n  env: {SYSTEM_ACCESSTOKEN: '$(System.AccessToken)'}\n", hit: true, token: true},
		{name: "persist before", steps: "- checkout: self\n  persistCredentials: true\n- bash: claude -p review\n", hit: true, token: true},
		{name: "persist after", steps: "- bash: claude -p review\n- checkout: self\n  persistCredentials: true\n"},
		{name: "other step mapping", steps: "- bash: echo publish\n  env: {Z: '$(z)', A: '$(a)'}\n- bash: codex exec review\n", hit: true, names: []string{"A", "Z"}},
		{name: "model alias", steps: "- bash: claude -p review\n  env: {ANTHROPIC_API_KEY: '$(modelKey)'}\n"},
		{name: "literal env", steps: "- bash: claude -p review\n  env: {MODE: review}\n"},
		{name: "restricted", steps: "- bash: claude -p '$(System.AccessToken)'\n  target: {commands: restricted}\n"},
		{name: "settable only", steps: "- bash: claude -p '$(System.AccessToken)'\n  target: {settableVariables: []}\n", hit: true, token: true},
		{name: "dynamic restriction", steps: "- bash: claude -p '$(System.AccessToken)'\n  target: {commands: '${{ parameters.mode }}'}\n", unknown: true},
		{name: "invalid restriction", steps: "- bash: claude -p '$(System.AccessToken)'\n  target: {commands: []}\n", unknown: true},
		{name: "unknown env", steps: "- bash: claude -p review\n  env: []\n", unknown: true},
		{name: "unknown script", steps: "- bash: [claude, -p]\n", unknown: true},
		{name: "unresolved template", steps: "- template: steps.yml@acme\n", unknown: true},
		{name: "unknown task", steps: "- task: acme@1\n  inputs: {script: 'claude -p review'}\n", unknown: true},
		{name: "inline Bash task", steps: "- task: Bash@3.231.0\n  inputs: {targetType: inline, script: 'claude -p $(System.AccessToken)'}\n", hit: true, token: true},
		{name: "inline PowerShell task", steps: "- task: PowerShell@2\n  inputs: {targetType: Inline, script: 'claude -p $(System.AccessToken)'}\n", hit: true, token: true},
		{name: "command line task", steps: "- task: CmdLine@2\n  inputs: {script: 'claude -p $(System.AccessToken)'}\n", hit: true, token: true},
		{name: "inline Azure CLI task", steps: "- task: AzureCLI@2\n  inputs: {scriptLocation: inlineScript, script: ignored, inlineScript: 'claude -p $(System.AccessToken)'}\n", hit: true, token: true},
		{name: "task runs a file", steps: "- task: Bash@3\n  inputs: {targetType: filePath, filePath: review.sh, script: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "task runs a file by default", steps: "- task: PowerShell@2\n  inputs: {filePath: review.ps1, script: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "task without inline script", steps: "- task: Bash@3\n  inputs: {filePath: review.sh}\n", unknown: true},
		{name: "Azure CLI task runs a file", steps: "- task: AzureCLI@2\n  inputs: {scriptLocation: scriptPath, scriptPath: review.sh, inlineScript: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "dynamic task mode", steps: "- task: Bash@3\n  inputs: {targetType: $(mode), script: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "other task major", steps: "- task: Bash@4\n  inputs: {targetType: inline, script: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "task without version", steps: "- task: Bash\n  inputs: {targetType: inline, script: 'claude -p $(System.AccessToken)'}\n", unknown: true},
		{name: "package runner", steps: "- bash: npx -y @anthropic-ai/claude-code@1.0.0 -p '$(System.AccessToken)'\n", hit: true, token: true},
		{name: "installed binary by path", steps: "- bash: node_modules/.bin/claude -p '$(System.AccessToken)'\n", hit: true, token: true},
		{name: "extensionless program", steps: "- bash: ./tools/review\n", unknown: true},
		{name: "shell on a file", steps: "- bash: bash tools/review\n", unknown: true},
		{name: "sourced file", steps: "- bash: . tools/env\n", unknown: true},
		{name: "interpreter on a file", steps: "- bash: python tools/review.py\n", unknown: true},
		{name: "nested program", steps: "- bash: bash -c './tools/review'\n", unknown: true},
		{name: "variable as shell body", steps: "- bash: bash -c \"$REVIEW\"\n", unknown: true},
		{name: "variable as eval words", steps: "- bash: eval \"$REVIEW\"\n", unknown: true},
		{name: "script piped into a shell", steps: "- bash: cat review.txt | bash\n", unknown: true},
		{name: "script piped into an interpreter", steps: "- bash: cat review.txt | python\n", unknown: true},
		{name: "literal shell body", steps: "- bash: bash -c 'echo review'\n"},
		{name: "system program by path", steps: "- bash: /usr/bin/git status\n"},
		{name: "dynamic program", steps: "- bash: $AGENT -p review\n", unknown: true},
		{name: "repository script", steps: "- bash: ./review.sh\n", unknown: true},
		{name: "invalid shell", steps: "- bash: claude -p 'unterminated\n", unknown: true},
		{name: "oversize", steps: "- bash: " + strings.Repeat("x", rules.MaxMatchInput+1) + "\n", unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, azureOutputInput(t, "steps:\n"+tc.steps))
			if (len(out.Hits) == 1) != tc.hit || len(out.Hits) > 1 || (len(out.Unassessed) > 0) != tc.unknown {
				t.Fatalf("output: %+v", out)
			}
			if !tc.hit {
				return
			}
			h := out.Hits[0]
			keys := []string{"commands_restricted", "env_secrets", "file", "job", "log_visibility", "step", "token_to_agent"}
			if diff := cmp.Diff(keys, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Fatal(diff)
			}
			if token, _ := h.Evidence["token_to_agent"].Bool(); token != tc.token {
				t.Fatalf("token = %v", token)
			}
			var names []string
			for _, v := range h.Evidence["env_secrets"].Items() {
				s, _ := v.Str()
				names = append(names, s)
			}
			if diff := cmp.Diff(tc.names, names); diff != "" {
				t.Fatal(diff)
			}
			if s, _ := h.Evidence["log_visibility"].Str(); s != "not_assessed" {
				t.Fatalf("visibility %q", s)
			}
			if h.Location.Path != "azure-pipelines.yml" || h.Location.Line < 2 {
				t.Fatalf("location %+v", h.Location)
			}
		})
	}
	for _, file := range []string{"", "steps: [", "steps: []", "name: acme"} {
		out := dettest.Run(t, d, azureOutputInput(t, file))
		if len(out.Hits) != 0 || len(out.Unassessed) == 0 {
			t.Fatalf("absent or malformed input: %+v", out)
		}
	}
}
