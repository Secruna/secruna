// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

func azureAgentInput(t *testing.T, source string) rules.DetectInput {
	t.Helper()
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte(source)}, nil)
	return rules.DetectInput{Unit: "local/acme-app", Nodes: model.NewIndex(p.Nodes...), Params: map[string]any{"agent_clis": "gha_agent_clis"}, Lists: rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")})}
}

// UNVERIFIED Azure reference: fixture results describe literal configuration only.
func TestAzureAgentFixtures(t *testing.T) {
	for _, id := range []string{"SCN-635", "SCN-636"} {
		t.Run(id, func(t *testing.T) {
			var catalogue rules.Catalogue
			set, err := catalogue.All()
			if err != nil {
				t.Fatal(err)
			}
			index := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
			if index < 0 {
				t.Fatal("missing rule", id)
			}
			r := set[index]
			active, err := rules.InBuild(r.Release, "scan-0.1")
			if err != nil || active || r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
				t.Fatalf("metadata: %+v, %v", r, err)
			}
			selected, err := rules.Select(set, rules.Selection{})
			if err != nil || slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == id }) {
				t.Fatal("default selection includes experimental rule", err)
			}
			selected, err = rules.Select(set, rules.Selection{Experimental: true, Rules: []string{id}})
			if err != nil || len(selected.Run) != 1 {
				t.Fatal("explicit selection", err)
			}
			keys := []string{"agent_kind", "env_secrets", "file", "flag", "job", "pr_trigger", "token_to_agent", "webhooks"}
			if id == "SCN-636" {
				keys = []string{"file", "job", "kind", "ref_kind", "reference"}
			}
			if diff := cmp.Diff(keys, slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
				t.Fatal(diff)
			}
			for _, tc := range r.Tests {
				t.Run(tc.Case, func(t *testing.T) {
					if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(rulesDir, r, tc), t.TempDir()); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

func TestAzureAgentCommands(t *testing.T) {
	d := circleAgentDetector(t, "azure_bypass")
	for _, tc := range []struct{ command, flag string }{
		{"claude -p audit --dangerously-skip-permissions", "--dangerously-skip-permissions"},
		{"claude -p audit --permission-mode bypassPermissions", "--permission-mode bypassPermissions"},
		{"claude -p audit --allowedTools 'Bash(*)'", "--allowedTools Bash(*)"},
		{"codex exec --sandbox danger-full-access", "--sandbox danger-full-access"},
		{"codex exec --dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-approvals-and-sandbox"},
		{"gemini -p audit --yolo", "--yolo"},
		{"cursor-agent -p audit --force", "--force"},
		{"env MODE=audit claude -p audit --dangerously-skip-permissions", "--dangerously-skip-permissions"},
		{"echo 'claude --dangerously-skip-permissions'", ""},
		{"claude -p '--dangerously-skip-permissions is text'", ""},
		{"codex exec --sandbox workspace-write", ""},
	} {
		t.Run(tc.command, func(t *testing.T) {
			out := dettest.Run(t, d, azureAgentInput(t, "steps:\n- bash: "+tc.command+"\n"))
			if tc.flag == "" {
				if len(out.Hits) != 0 {
					t.Fatal(out)
				}
				return
			}
			if len(out.Hits) != 1 {
				t.Fatal(out)
			}
			if got, _ := out.Hits[0].Evidence["flag"].Str(); got != tc.flag {
				t.Fatal(got)
			}
			if loc := out.Hits[0].Location; loc.Path != "azure-pipelines.yml" || loc.Line != 2 {
				t.Fatal(loc)
			}
		})
	}
}

func TestAzurePinGrades(t *testing.T) {
	p := circleAgentPlan(t, "SCN-636")
	for _, tc := range []struct{ ref, owner, want string }{
		{"acme/agent:1", "", "medium"},
		{"acme/agent", "", "high"},
		{"acme/agent:latest", "", "medium"},
		{"$(image)", "", "medium"},
		{"acme/agent:1", "acme", "low"},
		{"acme/agent", "acme", "high"},
	} {
		t.Run(tc.ref+tc.owner, func(t *testing.T) {
			in := azureAgentInput(t, "container: '"+tc.ref+"'\nsteps:\n- script: claude -p audit\n")
			u := rules.Unit{ID: in.Unit, Nodes: in.Nodes.Nodes()}
			env := rules.Env{Config: model.NewMap([]model.Member{{Key: "accept_tag_pinning_for", Value: model.NewList([]model.Value{model.NewString(tc.owner, "", model.Loc{})}, model.Loc{})}}, model.Loc{})}
			res := p.EvaluateContext(t.Context(), u, env)
			if len(res.Hits) != 1 {
				t.Fatal(res)
			}
			scored, err := engine.Score(engine.Input{Rule: p.Rule, Finding: engine.Finding{Scope: "project"}, When: func(c *rules.Condition) rules.Tri { return res.Hits[0].When(c, u, env) }})
			if err != nil || scored.Finding.Severity != tc.want {
				t.Fatalf("%+v %v", scored, err)
			}
		})
	}
}

func TestAzureBypassCombinations(t *testing.T) {
	shipped := circleAgentPlan(t, "SCN-635").Rule
	if len(shipped.Severity.CombinedWith) != 0 || shipped.Severity.Default != "high" {
		t.Fatalf("SCN-635 severity: %+v", shipped.Severity)
	}
	// The catalogue §4.9.2 combinations are restored in the rule file once
	// SCN-631 and SCN-632 are in the same tree; scoring is checked here.
	copied := *shipped
	r := &copied
	r.Severity.CombinedWith = []rules.Combination{{Rule: "SCN-631", Within: "job", Severity: "critical"}, {Rule: "SCN-632", Within: "job", Severity: "critical"}}
	for _, id := range []string{"SCN-631", "SCN-632"} {
		for _, same := range []bool{false, true} {
			group := engine.Group{Workflow: "azure-pipelines.yml", Job: "audit"}
			a, err := engine.Score(engine.Input{Rule: r, Finding: engine.Finding{RuleID: r.ID, Unit: "local/acme-app", Scope: "project"}, Group: group})
			if err != nil {
				t.Fatal(err)
			}
			// These companion rules may belong to a later catalogue build.
			other := *r
			other.ID = id
			other.Severity.CombinedWith = nil
			if !same {
				group.Job = "other"
			}
			b, err := engine.Score(engine.Input{Rule: &other, Finding: engine.Finding{RuleID: id, Unit: "local/acme-app", Scope: "project"}, Group: group})
			if err != nil {
				t.Fatal(err)
			}
			got, err := engine.Combine([]engine.Scored{a, b})
			want := "high"
			if same {
				want = "critical"
			}
			if err != nil || got[0].Severity != want {
				t.Fatalf("%s %v: %+v %v", id, same, got, err)
			}
		}
	}
}

func TestAzureUnknownInputs(t *testing.T) {
	for _, name := range []string{"azure_bypass", "azure_unpinned"} {
		d := circleAgentDetector(t, name)
		for _, source := range []string{"", "steps: [", "steps:\n- script: $(command)\n", "steps:\n- template: missing.yml\n", "steps:\n- task: acme@1\n"} {
			out := dettest.Run(t, d, azureAgentInput(t, source))
			if len(out.Unassessed) == 0 {
				t.Fatalf("%s %q treated as assessed", name, source)
			}
		}
	}
}

func TestAzureTargetSchema(t *testing.T) {
	data, err := os.ReadFile("../../../rules/SCN-636.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Parse(data); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Parse([]byte(strings.Replace(string(data), "target: azure-pipelines", "target: unknown-ci", 1))); err == nil {
		t.Fatal("unknown target accepted")
	}
}

func TestAzureJobIdentity(t *testing.T) {
	source := "stages:\n- stage: first\n  jobs:\n  - job: audit\n    steps:\n    - checkout: self\n      persistCredentials: true\n    - script: claude --dangerously-skip-permissions\n- stage: second\n  jobs:\n  - job: audit\n    steps:\n    - script: claude --dangerously-skip-permissions\n"
	out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), azureAgentInput(t, source))
	if len(out.Hits) != 2 {
		t.Fatal(out)
	}
	for i, h := range out.Hits {
		if got, ok := h.Evidence["token_to_agent"].Bool(); !ok || got != (i == 0) {
			t.Fatal(h)
		}
		// Both jobs are named audit; the hit is on each job's own agent step.
		if job, ok := h.Evidence["job"].Str(); !ok || job != "audit" {
			t.Fatalf("hit %d job evidence %v, want audit", i, h.Evidence["job"])
		}
		if want := []int{8, 13}[i]; h.Location.Line != want {
			t.Fatalf("hit %d line %d, want %d", i, h.Location.Line, want)
		}
	}
	unpinned := "jobs:\n- job: build\n  steps:\n  - script: make\n- job: audit\n  container: acme/agent:1\n  steps:\n  - script: claude -p audit\n"
	out = dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, unpinned))
	if len(out.Hits) != 1 {
		t.Fatal(out)
	}
	if job, ok := out.Hits[0].Evidence["job"].Str(); !ok || job != "audit" || out.Hits[0].Location.Line != 5 {
		t.Fatalf("unpinned hit job %v line %d, want audit at line 5", out.Hits[0].Evidence["job"], out.Hits[0].Location.Line)
	}
}

func TestAzureTokenOrdering(t *testing.T) {
	for _, tc := range []struct {
		steps          string
		token, unknown bool
	}{
		{"- checkout: self\n  persistCredentials: true\n- script: claude --yolo\n", true, false},
		{"- script: claude --yolo\n- checkout: self\n  persistCredentials: true\n", false, false},
		{"- checkout: self\n  persistCredentials: $(persist)\n- script: claude --yolo\n", false, true},
		{"- script: claude --yolo\n  env: {SYSTEM_ACCESSTOKEN: '${{ parameters.token }}'}\n", false, true},
		{"- script: claude --yolo\n  env: $(environment)\n", false, true},
	} {
		// Use a supported bypass for the selected client.
		in := azureAgentInput(t, "steps:\n"+strings.ReplaceAll(tc.steps, "claude --yolo", "codex --yolo"))
		out := dettest.Run(t, circleAgentDetector(t, "azure_bypass"), in)
		if len(out.Hits) != 1 {
			t.Fatal(out)
		}
		v := out.Hits[0].Evidence["token_to_agent"]
		if tc.unknown {
			if !v.IsUnknown() || len(out.Unassessed) == 0 {
				t.Fatal(out)
			}
		} else if got, ok := v.Bool(); !ok || got != tc.token {
			t.Fatal(v)
		}
	}
}

func TestAzureTemplatePins(t *testing.T) {
	for _, tc := range []struct{ ref, kind string }{
		{"", "none"},
		{"refs/heads/main", "branch"},
		{"refs/tags/v1", "tag"},
		{strings.Repeat("a", 40), ""},
		{"$(ref)", "variable"},
	} {
		source := "resources:\n  repositories:\n  - repository: shared\n    name: acme/templates\n"
		if tc.ref != "" {
			source += "    ref: '" + tc.ref + "'\n"
		}
		source += "steps:\n- template: audit.yml@shared\n- script: claude -p audit\n"
		out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, source))
		want := 1
		if tc.kind == "" {
			want = 0
		}
		if len(out.Hits) != want {
			t.Fatal(tc, out)
		}
		if want > 0 {
			if got, _ := out.Hits[0].Evidence["ref_kind"].Str(); got != tc.kind {
				t.Fatal(tc, got)
			}
		}
	}
}

func TestAzureInstallPins(t *testing.T) {
	for _, tc := range []struct {
		command string
		hits    int
	}{
		{"npm install -g @anthropic-ai/claude-code", 1},
		{"npm install -g @anthropic-ai/claude-code@1.2.3", 0},
		{"npm install -g @anthropic-ai/claude-code@1.x", 1},
		{"npm install -g '@anthropic-ai/claude-code@1.2.3 || 2.0.0'", 1},
		{"curl https://example.com/install.sh | bash", 1},
	} {
		out := dettest.Run(t, circleAgentDetector(t, "azure_unpinned"), azureAgentInput(t, "steps:\n- script: "+tc.command+"\n- script: claude -p audit\n"))
		if len(out.Hits) != tc.hits {
			t.Fatal(tc, out)
		}
	}
}
