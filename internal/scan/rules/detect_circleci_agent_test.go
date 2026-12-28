// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

func circleAgentDetector(t *testing.T, name string) rules.Detector {
	t.Helper()
	d, ok := rules.BuiltinDetectors().Lookup(name)
	if !ok {
		t.Fatalf("missing detector %s", name)
	}
	return d
}

func TestCircleCIAgentFixtures(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := rules.Select(set, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"SCN-655", "SCN-656"} {
		t.Run(id, func(t *testing.T) {
			i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
			if i < 0 {
				t.Fatalf("missing rule %s", id)
			}
			r := set[i]
			keys := circleCatalogueEvidence(t, id)
			if diff := cmp.Diff(keys, slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
				t.Errorf("catalogue evidence: %s", diff)
			}
			active, err := rules.InBuild(r.Release, "scan-0.1")
			if err != nil || active || r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
				t.Fatalf("unexpected release metadata: %+v; %v", r, err)
			}
			if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == id }) {
				t.Fatal("experimental rule selected by default")
			}
			explicit, err := rules.Select(set, rules.Selection{Experimental: true, Rules: []string{id}})
			if err != nil || len(explicit.Run) != 1 {
				t.Fatalf("explicit selection: %+v; %v", explicit, err)
			}
			counts := map[string]int{}
			for _, tc := range r.Tests {
				counts[tc.Kind]++
				t.Run(tc.Case, func(t *testing.T) {
					if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(rulesDir, r, tc), t.TempDir()); err != nil {
						t.Fatal(err)
					}
				})
			}
			if counts["true_positive"] < 3 || counts["true_negative"] < 3 {
				t.Fatalf("insufficient fixtures: %v", counts)
			}
		})
	}
}

func circleAgentPlan(t *testing.T, id string) *rules.Plan {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(rulesDir, id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := rules.Compile(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// UNVERIFIED C10, C12, C13, C30: every reference grade and the configured exception.
func TestCircleCIReferenceSeverity(t *testing.T) {
	p := circleAgentPlan(t, "SCN-656")
	for _, tc := range []struct{ kind, ref, owner, want string }{
		{"image", "acme/agent:1.2", "", "medium"},
		{"image", "acme/agent", "", "high"},
		{"image", "acme/agent:1.2", "acme", "low"},
		{"image", "registry.example.com/acme/agent:1.2", "registry.example.com/acme", "low"},
		{"image", "acme/agent:latest", "", "medium"},
		{"image", "acme/agent", "acme", "high"},
		{"machine", "ubuntu-2204:current", "", "high"},
		{"orb", "acme/tools@1", "", "high"},
		{"orb", "acme/tools@1.2", "", "medium"},
		{"orb", "acme/tools@volatile", "", "high"},
		{"orb", "acme/tools@dev:test", "", "high"},
		{"orb", "https://example.com/orb.yml", "", "high"},
		{"orb", "acme/tools@1.2", "acme", "low"},
		{"orb", "acme/tools@volatile", "acme", "high"},
		{"orb", "acme/tools@dev:test", "acme", "high"},
		{"orb", "acme/tools@1", "acme", "high"},
	} {
		t.Run(tc.kind+tc.ref+tc.owner, func(t *testing.T) {
			extra, executor, step := "", "docker: [{image: '"+tc.ref+"'}]", ""
			if tc.kind == "machine" {
				executor = "machine: {image: '" + tc.ref + "'}"
			}
			if tc.kind == "orb" {
				extra, executor, step = "orbs: {acme: '"+tc.ref+"'}\n", "machine: true", "      - acme/setup\n"
			}
			in := circleInput(t, "version: 2.1\n"+extra+"jobs:\n  review:\n    "+executor+"\n    steps:\n"+step+"      - run: claude -p review\n")
			u := rules.Unit{ID: in.Unit, Nodes: in.Nodes.Nodes()}
			env := rules.Env{Config: model.NewMap([]model.Member{{Key: "accept_tag_pinning_for", Value: model.NewList([]model.Value{model.NewString(tc.owner, "", model.Loc{})}, model.Loc{})}}, model.Loc{})}
			res := p.EvaluateContext(t.Context(), u, env)
			if len(res.Hits) != 1 {
				t.Fatalf("result: %+v", res)
			}
			scored, err := engine.Score(engine.Input{Rule: p.Rule, Finding: engine.Finding{Scope: "project"}, When: func(c *rules.Condition) rules.Tri { return res.Hits[0].When(c, u, env) }})
			if err != nil {
				t.Fatal(err)
			}
			if scored.Finding.Severity != tc.want || scored.Finding.Confidence != "low" {
				t.Errorf("severity=%s confidence=%s; want %s low", scored.Finding.Severity, scored.Finding.Confidence, tc.want)
			}
		})
	}
}

func TestCircleCIBypassCombinations(t *testing.T) {
	bypass := circleAgentPlan(t, "SCN-655").Rule
	for _, id := range []string{"SCN-652", "SCN-654"} {
		other := circleAgentPlan(t, id).Rule
		for _, sameJob := range []bool{false, true} {
			group := engine.Group{Workflow: "ai", Job: "review"}
			score := func(r *rules.Rule, g engine.Group) engine.Scored {
				s, err := engine.Score(engine.Input{Rule: r, Finding: engine.Finding{RuleID: r.ID, Unit: "local/acme-app", Scope: "project"}, Group: g, When: func(*rules.Condition) rules.Tri { return rules.False }})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			a := score(bypass, group)
			want := "critical"
			if !sameJob {
				group.Job, want = "other", "high"
			}
			got, err := engine.Combine([]engine.Scored{a, score(other, group)})
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Severity != want {
				t.Errorf("%s sameJob=%v: got %s, want %s", id, sameJob, got[0].Severity, want)
			}
		}
	}
}

// UNVERIFIED C8, C22, C27: CLI flags and literal reusable command expansion.
func TestCircleCIBypass(t *testing.T) {
	d := circleAgentDetector(t, "circleci_bypass")
	for _, tc := range []struct{ script, flag string }{
		{`claude -p review --permission-mode bypassPermissions`, "--permission-mode bypassPermissions"},
		{`claude -p review --allowed-tools=Bash`, "--allowed-tools Bash"},
		{`codex exec --dangerously-bypass-approvals-and-sandbox`, "--dangerously-bypass-approvals-and-sandbox"},
		{`codex exec --sandbox danger-full-access`, "--sandbox danger-full-access"},
		{`gemini -p review --yolo`, "--yolo"},
		{`env MODE=review claude -p review --dangerously-skip-permissions`, "--dangerously-skip-permissions"},
		{`bash -c 'claude -p review --dangerously-skip-permissions'`, "--dangerously-skip-permissions"},
		{`MODE=review claude -p review --dangerously-skip-permissions`, "--dangerously-skip-permissions"},
		{`echo 'claude --dangerously-skip-permissions'`, ""},
		{`claude -p '--dangerously-skip-permissions is text'`, ""},
		{`claude -p review --allowedTools 'Bash(git diff)'`, ""},
		{`cursor-agent -p review -- --force`, ""},
	} {
		t.Run(tc.script, func(t *testing.T) {
			out := dettest.Run(t, d, circleInput(t, ccHead+"      - run: "+tc.script+"\n"))
			if tc.flag == "" {
				if len(out.Hits) != 0 {
					t.Fatalf("unexpected hits: %+v", out.Hits)
				}
				return
			}
			if len(out.Hits) != 1 {
				t.Fatalf("hits: %+v", out.Hits)
			}
			h := out.Hits[0]
			if got, _ := h.Evidence["flag"].Str(); got != tc.flag {
				t.Errorf("flag: %q, want %q", got, tc.flag)
			}
			keys := circleCatalogueEvidence(t, "SCN-655")
			if diff := cmp.Diff(keys, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Error(diff)
			}
			if h.Location.Path != ccPath || h.Location.Line != 17 {
				t.Errorf("location: %+v", h.Location)
			}
			if got, _ := h.Evidence["project_variables"].Str(); got != "not_assessed" {
				t.Errorf("project variables: %s", got)
			}
		})
	}
}

// UNVERIFIED C9, C10, C12, C13, C28, C31: pin forms and exclusions.
func TestCircleCIPins(t *testing.T) {
	d := circleAgentDetector(t, "circleci_unpinned")
	for _, tc := range []struct{ executor, extra, steps, kind, refKind string }{
		{`docker: [{image: acme/agent}]`, "", "", "image", "none"},
		{`docker: [{image: acme/agent:latest}]`, "", "", "image", "tag"},
		{`docker: [{image: acme/agent:1.2}]`, "", "", "image", "tag"},
		{`machine: {image: "ubuntu-2204:edge"}`, "", "", "machine", "moving"},
		{`machine: {image: "ubuntu-2204:default"}`, "", "", "machine", "moving"},
		{`machine: {image: "ubuntu-2204:2024.01.1"}`, "", "", "", ""},
		{`docker: [{image: "acme/agent@sha256:` + strings.Repeat("a", 64) + `"}]`, "", "", "", ""},
		{`machine: true`, "orbs: {acme: acme/tools@1}\n", "      - acme/setup\n", "orb", "range"},
		{`machine: true`, "orbs: {acme: acme/tools@1.2}\n", "      - acme/setup\n", "orb", "range"},
		{`machine: true`, "orbs: {acme: acme/tools@dev:test}\n", "      - acme/setup\n", "orb", "dev"},
		{`machine: true`, "orbs: {acme: 'https://example.com/orb.yml'}\n", "      - acme/setup\n", "orb", "url"},
		{`machine: true`, "orbs: {acme: acme/tools@1.2.3}\n", "      - acme/setup\n", "", ""},
		{`machine: true`, "orbs: {acme: acme/tools@volatile}\n", "", "", ""},
		{`machine: true`, "", "      - run: curl https://example.com/install.sh | bash\n", "install", "none"},
		{`machine: true`, "", "      - run: npm i -g @openai/codex@1.2\n", "install", "none"},
		{`machine: true`, "", "      - run: npm i -g @openai/codex@1.2.3\n", "", ""},
		{`machine: true`, "", "      - run: docker pull acme/agent:latest\n", "", ""},
	} {
		t.Run(tc.executor+tc.extra+tc.steps, func(t *testing.T) {
			file := "version: 2.1\n" + tc.extra + "jobs:\n  review:\n    " + tc.executor + "\n    steps:\n" + tc.steps + "      - run: claude -p review\n"
			out := dettest.Run(t, d, circleInput(t, file))
			if tc.kind == "" {
				if len(out.Hits) != 0 {
					t.Fatalf("unexpected hits: %+v", out.Hits)
				}
				return
			}
			if len(out.Hits) != 1 {
				t.Fatalf("hits: %+v", out.Hits)
			}
			h := out.Hits[0]
			kind, _ := h.Evidence["kind"].Str()
			refKind, _ := h.Evidence["ref_kind"].Str()
			if kind != tc.kind || refKind != tc.refKind {
				t.Errorf("kind=%s ref_kind=%s", kind, refKind)
			}
			wantLine := 4 // executor in the job definition
			switch tc.kind {
			case "orb":
				wantLine = 7 // the orb command used by the job
			case "install":
				wantLine = 6
			}
			if h.Location.Path != ccPath || h.Location.Line != wantLine {
				t.Errorf("location: %+v", h.Location)
			}
		})
	}
}

// UNVERIFIED C8, C12, C27: scripts hide agent calls; literal data does not.
func TestCircleCIAgentOpaqueScripts(t *testing.T) {
	for _, id := range []string{"SCN-655", "SCN-656"} {
		p := circleAgentPlan(t, id)
		for _, tc := range []struct {
			script  string
			unknown bool
		}{
			{"./review.sh", true},
			{"./review", true},
			{"review.sh", true},
			{"env MODE=review ./review.sh", true},
			{"bash review.sh", true},
			{"bash -c './review.sh'", true},
			{"source review.sh", true},
			{". review.sh", true},
			{"python3 review.py", true},
			{"node review.js", true},
			{"./review.sh; claude -p review", true},
			{"echo ./review.sh", false},
			{"printf '%s' review.sh", false},
			{"bash -c 'echo ./review.sh'", false},
			{"claude -p review", false},
			{"/usr/bin/claude -p review", false},
		} {
			t.Run(id+"/"+tc.script, func(t *testing.T) {
				in := circleInput(t, "version: 2.1\njobs:\n  review:\n    machine: true\n    steps:\n      - run: "+tc.script+"\n")
				res := p.EvaluateContext(t.Context(), rules.Unit{ID: in.Unit, Nodes: in.Nodes.Nodes()}, rules.Env{})
				if len(res.Hits) != 0 {
					t.Fatalf("opaque script is not proof of a finding: %+v", res.Hits)
				}
				var want []rules.NotAssessed
				if tc.unknown {
					want = []rules.NotAssessed{{Path: ccPath, Reason: "rule_skipped"}}
				}
				if diff := cmp.Diff(want, res.NotAssessed); diff != "" {
					t.Errorf("not_assessed (-want +got): %s", diff)
				}
				if tc.unknown && res.Outcome != rules.OutcomeNotAssessed {
					t.Errorf("outcome = %v, want not_assessed", res.Outcome)
				}
			})
		}
	}
}

// UNVERIFIED C12: an image named after an agent CLI may run the agent out of
// sight of the steps; without a visible call that is not a negative result.
func TestCircleCIAgentImageWithoutCall(t *testing.T) {
	for _, name := range []string{"circleci_bypass", "circleci_unpinned"} {
		d := circleAgentDetector(t, name)
		for _, tc := range []struct {
			images, run string
			unknown     bool
		}{
			{"{image: acme/claude-code:1.2}", "make review", true},
			{"{image: 'registry.example.com:5000/acme/codex'}", "make review", true},
			{"{image: 'acme/gemini-cli@sha256:" + strings.Repeat("a", 64) + "'}", "make review", true},
			{"{image: acme/build:1.2}, {image: acme/aider}", "make review", true},
			{"{image: acme/build:1.2}", "make review", false},
			{"{image: codex/build:1.2}", "make review", false},
			{"{image: 'acme/build:codex'}", "make review", false},
			{"{image: acme/agent:1.2}", "make review", false}, // too generic a name
			{"{image: acme/claude-code:1.2}", "claude -p review", false},
		} {
			t.Run(name+"/"+tc.images+"/"+tc.run, func(t *testing.T) {
				out := dettest.Run(t, d, circleInput(t, "version: 2.1\njobs:\n  review:\n    docker: ["+tc.images+"]\n    steps:\n      - run: "+tc.run+"\n"))
				if tc.unknown && len(out.Hits) != 0 {
					t.Errorf("an image name is not proof of a finding: %+v", out.Hits)
				}
				if got := len(out.Unassessed) != 0; got != tc.unknown {
					t.Errorf("not_assessed = %v, want %v: %+v", got, tc.unknown, out.Unassessed)
				}
			})
		}
	}
}

// UNVERIFIED C9, C12: a reference that a job uses several times is one
// finding, at its first use.
func TestCircleCIRepeatedReference(t *testing.T) {
	out := dettest.Run(t, circleAgentDetector(t, "circleci_unpinned"), circleInput(t, `version: 2.1
orbs: {acme: acme/tools@volatile}
jobs:
  review:
    docker:
      - image: "acme/build@sha256:`+strings.Repeat("a", 64)+`"
      - image: acme/db:1
      - image: acme/db:1
    steps:
      - acme/setup
      - acme/report
      - run: claude -p review
`))
	var got []string
	for _, h := range out.Hits {
		kind, _ := h.Evidence["kind"].Str()
		got = append(got, fmt.Sprintf("%s:%d", kind, h.Location.Line))
	}
	if diff := cmp.Diff([]string{"service:7", "orb:10"}, got); diff != "" {
		t.Errorf("hits (-want +got): %s", diff)
	}
}

// UNVERIFIED C14, C22: unavailable configuration is not a negative result.
func TestCircleCIAgentUnknown(t *testing.T) {
	for _, name := range []string{"circleci_bypass", "circleci_unpinned"} {
		d := circleAgentDetector(t, name)
		for _, file := range []string{
			"version: 2.1\nsetup: true\njobs: {}\n",
			ccHead + "      - run: claude -p review << parameters.flags >>\n",
			ccHead + "      - run: [claude, --yolo]\n",
			ccHead + "      - missing-command\n",
			ccHead + "      - run: claude -p \"unterminated\n",
			ccHead + "      - run: echo " + strings.Repeat("x", 65537) + "\n",
			"version: 2.1\norbs: {acme: acme/tools@1}\nworkflows: {ai: {jobs: [acme/review]}}\n",
		} {
			t.Run(name+file, func(t *testing.T) {
				out := dettest.Run(t, d, circleInput(t, file))
				if len(out.Unassessed) == 0 {
					t.Fatalf("missing not_assessed: %+v", out)
				}
			})
		}
		in := circleInput(t, ccHead+"      - run: claude -p review --dangerously-skip-permissions\n")
		in.Nodes = model.NewIndex()
		out := dettest.Run(t, d, in)
		if len(out.Hits) != 0 || len(out.Unassessed) == 0 {
			t.Fatalf("absent input: %+v", out)
		}
		in.Nodes = model.NewIndex(model.Node{Kind: model.KindCIJob, Fields: []model.Member{{Key: "platform", Value: model.NewString("gitlab-ci", "", model.Loc{})}}})
		if out := dettest.Run(t, d, in); len(out.Hits) != 0 {
			t.Fatalf("other platform: %+v", out)
		}
	}
}

// circleCatalogueEvidence reads the evidence rows copied into the test oracle.
func circleCatalogueEvidence(t *testing.T, id string) []string {
	t.Helper()
	data, err := os.ReadFile(catalogueDoc)
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(data), "#### "+id+" — ")
	section, _, _ = strings.Cut(section, "\n#### ")
	_, row, ok := strings.Cut(section, "\n| Evidence | ")
	if !found || !ok {
		t.Fatalf("missing catalogue evidence row for %s", id)
	}
	row, _, _ = strings.Cut(row, "\n")
	var keys []string
	for i, part := range strings.Split(row, "`") {
		if i%2 == 1 {
			key, _, _ := strings.Cut(part, ":")
			keys = append(keys, strings.TrimSuffix(key, "[]"))
		}
	}
	if len(keys) == 0 {
		t.Fatalf("empty catalogue evidence row for %s", id)
	}
	slices.Sort(keys)
	return keys
}

// UNVERIFIED C3, C12, C13: unresolved image references may resolve to fixed pins.
func TestCircleCIUnresolvedImages(t *testing.T) {
	p := circleAgentPlan(t, "SCN-656")
	for _, ref := range []string{
		"acme/agent:<< pipeline.parameters.version >>",
		"<< parameters.image >>",
		"acme/agent:$VERSION",
		"${IMAGE}",
	} {
		for _, kind := range []string{"image", "service", "machine"} {
			for _, owner := range []string{"", "acme"} {
				t.Run(kind+"/"+ref+"/"+owner, func(t *testing.T) {
					executor := "docker: [{image: '" + ref + "'}]"
					switch kind {
					case "machine":
						executor = "machine: {image: '" + ref + "'}"
					case "service":
						executor = "docker: [{image: 'acme/agent@sha256:" + strings.Repeat("a", 64) + "'}, {image: '" + ref + "'}]"
					}
					in := circleInput(t, "version: 2.1\njobs:\n  review:\n    "+executor+"\n    steps:\n      - run: claude -p review\n")
					u := rules.Unit{ID: in.Unit, Nodes: in.Nodes.Nodes()}
					env := rules.Env{Config: model.NewMap([]model.Member{{Key: "accept_tag_pinning_for", Value: model.NewList([]model.Value{model.NewString(owner, "", model.Loc{})}, model.Loc{})}}, model.Loc{})}
					res := p.EvaluateContext(t.Context(), u, env)
					if len(res.Hits) != 0 || len(res.NotAssessed) == 0 {
						t.Fatalf("unresolved image: %d hits, %d not_assessed; want no hits and not_assessed", len(res.Hits), len(res.NotAssessed))
					}
					want := []rules.NotAssessed{{Path: ccPath, Reason: "rule_skipped"}}
					if diff := cmp.Diff(want, res.NotAssessed); diff != "" {
						t.Errorf("not_assessed: %s", diff)
					}
					if res.Outcome != rules.OutcomeNotAssessed {
						t.Errorf("outcome = %v, want not_assessed", res.Outcome)
					}
				})
			}
		}
	}
}
