// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
)

// TestAzureTokenPersistenceInput requires the CI model to distinguish checkout
// credentials retained for an agent from credentials removed after checkout.
// A pure detector cannot distinguish configurations with identical model nodes.
func TestAzureTokenPersistenceInput(t *testing.T) {
	const pipeline = "jobs:\n- job: review\n  steps:\n  - checkout: self\n    persistCredentials: true\n  - script: claude -p review\n"
	input := func(data string) parse.Produced {
		return ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
			Path: "azure-pipelines.yml", Client: ciazure.Platform,
			Scope: model.Scope("project"), Data: []byte(data),
		}, nil)
	}
	retained := input(pipeline)
	removed := input(strings.Replace(pipeline, "persistCredentials: true", "persistCredentials: false", 1))
	for _, out := range []parse.Produced{retained, removed} {
		if len(out.Diagnostics) != 0 || len(out.Unparsed) != 0 || len(out.Nodes) != 4 {
			t.Fatalf("expected a fully parsed pipeline, job and two steps: %+v", out)
		}
	}
	if reflect.DeepEqual(retained.Nodes, removed.Nodes) {
		t.Fatal("persistCredentials true and false produce identical CI nodes; SCN-637 cannot distinguish token exposure")
	}
}

func azureTokenInput(t *testing.T, data string) rules.DetectInput {
	t.Helper()
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte(data)}, nil)
	return rules.DetectInput{Nodes: model.NewIndex(p.Nodes...), Params: map[string]any{"agent_clis": "gha_agent_clis"}, Lists: rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")})}
}

func TestAzureTokenRules(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := rules.Select(set, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]string{"SCN-637": {"file", "job", "job_authorisation_scope", "step", "token_grants", "via"}, "SCN-638": {"file", "group_contents", "job", "level", "pat_suspected", "secret_names", "variable_groups"}}
	for id, want := range keys {
		t.Run(id, func(t *testing.T) {
			i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
			if i < 0 {
				t.Fatalf("missing rule %s", id)
			}
			r := set[i]
			active, err := rules.InBuild(r.Release, "scan-0.1")
			if err != nil || active || r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
				t.Fatalf("unexpected metadata: %+v", r)
			}
			if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == id }) {
				t.Fatal("selected by default")
			}
			if diff := cmp.Diff(want, slices.Sorted(maps.Keys(r.Report.Evidence))); diff != "" {
				t.Fatal(diff)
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
				t.Fatal(counts)
			}
		})
	}
}

func TestAzureExposureCases(t *testing.T) {
	for _, tc := range []struct {
		name, detector, file, key, want string
		hits                            int
	}{
		{"env", "azure_job_token", "steps: [{script: claude -p review, env: {SYSTEM_ACCESSTOKEN: '$(System.AccessToken)'}}]", "via", `"env"`, 1},
		{"macro", "azure_job_token", "steps: [{script: 'claude -p $(System.AccessToken)'}]", "via", `"macro"`, 1},
		{"before", "azure_job_token", "steps: [{checkout: self, persistCredentials: true}, {script: claude -p review}]", "via", `"persist_credentials"`, 1},
		{"after", "azure_job_token", "steps: [{script: claude -p review}, {checkout: self, persistCredentials: true}]", "", "", 0},
		{"false", "azure_job_token", "steps: [{checkout: self, persistCredentials: false}, {script: claude -p review}]", "", "", 0},
		{"none", "azure_job_token", "steps: [{checkout: none, persistCredentials: true}, {script: claude -p review}]", "", "", 0},
		{"other job", "azure_job_token", "jobs: [{job: first, steps: [{checkout: self, persistCredentials: true}]}, {job: second, steps: [{script: claude -p review}]}]", "", "", 0},
		{"task", "azure_secret_exposure", "steps: [{task: Bash@3, inputs: {script: 'claude -p $(GITHUB_TOKEN)'}}]", "pat_suspected", "true", 1},
		{"literal", "azure_secret_exposure", "steps: [{script: claude -p review, env: {MODE: review}}]", "", "", 0},
		{"mapped model", "azure_secret_exposure", "steps: [{script: 'claude -p $(modelKey)', env: {ANTHROPIC_API_KEY: '$(modelKey)'}}]", "", "", 0},
		{"stage group", "azure_secret_exposure", "stages: [{stage: build, variables: [{group: acme-stage}], jobs: [{job: review, steps: [{script: claude -p review}]}]}]", "level", `"stage"`, 1},
		{"job group", "azure_secret_exposure", "jobs: [{job: review, variables: [{group: acme-job}], steps: [{script: claude -p review}]}]", "level", `"job"`, 1},
		{"no agent", "azure_secret_exposure", "variables: [{group: acme-shared}]\nsteps: [{script: echo hi}]", "", "", 0},
		{"persist True", "azure_job_token", "steps: [{checkout: self, persistCredentials: True}, {script: claude -p review}]", "via", `"persist_credentials"`, 1},
		{"persist TRUE", "azure_job_token", "steps: [{checkout: self, persistCredentials: TRUE}, {script: claude -p review}]", "via", `"persist_credentials"`, 1},
		{"mapped model lower case", "azure_secret_exposure", "steps: [{script: claude -p review, env: {openai_api_key: '$(modelKey)'}}]", "", "", 0},
		{"unnamed jobs", "azure_job_token", "jobs: [{steps: [{script: 'claude -p $(System.AccessToken)'}]}, {steps: [{script: 'claude -p $(System.AccessToken)'}]}]", "job", "null", 2},
		{"root steps", "azure_secret_exposure", "steps: [{script: 'claude -p $(DEPLOY_KEY)'}]", "job", "null", 1},
		{"persist False", "azure_job_token", "steps: [{checkout: self, persistCredentials: False}, {script: claude -p review}]", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := circleAgentDetector(t, tc.detector)
			out := dettest.Run(t, d, azureTokenInput(t, tc.file))
			if len(out.Hits) != tc.hits || len(out.Unassessed) != 0 {
				t.Fatalf("hits=%d unassessed=%+v", len(out.Hits), out.Unassessed)
			}
			if tc.hits > 0 && out.Hits[0].Evidence[tc.key].String() != tc.want {
				t.Fatalf("%s: %s", tc.key, out.Hits[0].Evidence[tc.key].String())
			}
		})
	}
}

// TestAzurePATSuspected pins the name heuristic: the markers of the GitHub rule
// and PAT at the end of a word, in any letter case, are suspected; a longer word
// that only contains PAT, such as PATH, and other secret names are not.
func TestAzurePATSuspected(t *testing.T) {
	for name, want := range map[string]string{
		"ACME_PAT": "true", "pat_token": "true", "PERSONAL_ACCESS": "true", "GH_TOKEN": "true", "BOT_TOKEN": "true",
		"GITHUB_TOKEN": "true", "github_token_rw": "true", "DEPLOY_KEY": "false", "acmeSecret": "false", "NPM_AUTH": "false",
		"PAT": "true", "acmePat": "true", "patToken": "true", "PATToken": "true", "GITHUBPAT": "true", "acme.pat": "true", "acme-pat-rw": "true", "pat2": "true",
		"DEPLOY_PATH": "false", "artifactPath": "false", "path": "false", "PATTERN": "false", "DISPATCH_KEY": "false", "patchKey": "false",
		"DEPLOY_PATH_PAT": "true",
	} {
		t.Run(name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_secret_exposure"), azureTokenInput(t, "steps: [{script: 'claude -p $("+name+")'}]"))
			if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
				t.Fatalf("hits=%d unassessed=%+v", len(out.Hits), out.Unassessed)
			}
			if got := out.Hits[0].Evidence["pat_suspected"].String(); got != want {
				t.Fatalf("pat_suspected = %s, want %s", got, want)
			}
		})
	}
}

// TestAzureModelCredential pins the model-credential exclusion: the variable
// that a step maps, alone, into the credential of the agent it runs is no
// additional secret. The credential of another agent is reported.
func TestAzureModelCredential(t *testing.T) {
	for _, tc := range []struct{ name, script, env, want string }{
		{"claude token", "claude -p review", "{CLAUDE_CODE_OAUTH_TOKEN: '$(modelKey)'}", ""},
		{"codex", "codex exec review", "{OPENAI_API_KEY: '$(modelKey)'}", ""},
		{"gemini", "gemini -p review", "{GEMINI_API_KEY: '$(modelKey)', google_api_key: '$(otherKey)'}", ""},
		{"copilot", "copilot -p review", "{COPILOT_GITHUB_TOKEN: '$(modelKey)'}", ""},
		{"cursor", "cursor-agent -p review", "{CURSOR_API_KEY: '$(modelKey)'}", ""},
		{"two agents", "claude -p review && gemini -p review", "{ANTHROPIC_API_KEY: '$(modelKey)', GEMINI_API_KEY: '$(otherKey)'}", ""},
		{"key of another agent", "claude -p review", "{GEMINI_API_KEY: '$(modelKey)'}", `["modelKey"]`},
		{"agent without a known key", "aider --message review", "{GEMINI_API_KEY: '$(modelKey)'}", `["modelKey"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_secret_exposure"), azureTokenInput(t, "steps: [{script: '"+tc.script+"', env: "+tc.env+"}]"))
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed=%+v", out.Unassessed)
			}
			var got string
			for _, h := range out.Hits {
				got += h.Evidence["secret_names"].String()
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

// TestAzurePredefinedNames pins the exclusion of predefined variables: each
// family in any letter case is no additional secret, and a name that only
// resembles one is still reported.
func TestAzurePredefinedNames(t *testing.T) {
	for name, hits := range map[string]int{
		"System.TeamProject": 0, "build.buildid": 0, "AGENT.NAME": 0, "Pipeline.Workspace": 0, "Environment.Name": 0,
		"Release.ReleaseId": 0, "Strategy.Name": 0, "Common.TestResultsDirectory": 0, "Checks.StageAttempt": 0,
		"Resources.TriggeringAlias": 0, "TF_BUILD": 0, "tf_build": 0,
		"SystemKey": 1, "Builder.Key": 1, "TF_BUILD_KEY": 1, "CommonKey": 1, "acme.System.Key": 1,
	} {
		t.Run(name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, "azure_secret_exposure"), azureTokenInput(t, "steps: [{script: claude -p review, env: {VALUE: '$("+name+")'}}]"))
			if len(out.Hits) != hits || len(out.Unassessed) != 0 {
				t.Fatalf("hits=%d, want %d; unassessed=%+v", len(out.Hits), hits, out.Unassessed)
			}
		})
	}
}

type azureMemFiles map[string]string

func (m azureMemFiles) Open(name string) (io.ReadCloser, error) {
	s, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

// TestAzureTemplateLocation checks that a finding in a step from a local
// template points at the template file and the step's line in it, and that a
// group finding points at the job in the root file.
func TestAzureTemplateLocation(t *testing.T) {
	files := azureMemFiles{"t/steps.yml": "steps:\n- checkout: self\n  persistCredentials: true\n- script: 'claude -p $(ACME_PAT) $(System.AccessToken)'\n"}
	root := "variables: [{group: acme-shared}]\njobs:\n- job: review\n  steps:\n  - template: t/steps.yml\n"
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte(root)}, files)
	in := azureTokenInput(t, "")
	in.Nodes = model.NewIndex(p.Nodes...)
	for _, tc := range []struct {
		detector string
		want     []rules.Location
	}{
		{"azure_job_token", []rules.Location{{Path: "t/steps.yml", Line: 4}, {Path: "t/steps.yml", Line: 4}}},
		{"azure_secret_exposure", []rules.Location{{Path: "azure-pipelines.yml", Line: 3}, {Path: "t/steps.yml", Line: 4}}},
	} {
		t.Run(tc.detector, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, tc.detector), in)
			if len(out.Unassessed) != 0 {
				t.Fatalf("unassessed=%+v", out.Unassessed)
			}
			var got []rules.Location
			for _, h := range out.Hits {
				got = append(got, h.Location)
				if h.Evidence["file"].String() != `"`+h.Location.Path+`"` {
					t.Errorf("evidence file %s, location %s", h.Evidence["file"].String(), h.Location.Path)
				}
			}
			slices.SortFunc(got, func(a, b rules.Location) int {
				return strings.Compare(a.Path+fmt.Sprint(a.Line), b.Path+fmt.Sprint(b.Line))
			})
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

func TestAzureExposureUnknown(t *testing.T) {
	for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
		for _, data := range []string{"", "steps: [", "steps: [{template: remote.yml@shared}]", "steps: [{script: '$(tool) -p review'}]", "steps: [{task: acme.wrapper@1}]", "steps: [{checkout: self, persistCredentials: '$(keep)'}, {script: claude -p review}]", "steps: [{script: claude -p review, env: []}]", "variables: [{group: '$(group)'}]\nsteps: [{script: claude -p review}]", "steps: [{script: 'claude -p ${{ parameters.input }}'}]"} {
			out := dettest.Run(t, circleAgentDetector(t, name), azureTokenInput(t, data))
			if len(out.Unassessed) == 0 {
				t.Errorf("%s input %q was assessed", name, data)
			}
		}
	}
}

// TestAzureExposureUnread checks the inputs a detector cannot read beside an
// agent step that it can: each is reported as not assessed for its file, and
// the finding of the readable step stays.
func TestAzureExposureUnread(t *testing.T) {
	const agent = "{script: 'claude -p $(DEPLOY_KEY) $(System.AccessToken)'}"
	for _, tc := range []struct{ name, step string }{
		{"unknown step kind", "{acmeStep: review}"},
		{"empty script", "{script: ''}"},
		{"unterminated quote", "{script: 'claude -p \"review'}"},
		{"model credential joined with a variable", "{script: claude -p review, env: {ANTHROPIC_API_KEY: '$(modelKey)$(ACME_KEY)'}}"},
		{"malformed macro in env", "{script: claude -p review, env: {VALUE: '$(DEPLOY KEY)'}}"},
		{"runtime expression in env", "{script: claude -p review, env: {VALUE: '$[variables.key]'}}"},
		{"script over the match limit", "{script: 'claude -p " + strings.Repeat("a", rules.MaxMatchInput) + "'}"},
	} {
		for _, detector := range []string{"azure_job_token", "azure_secret_exposure"} {
			t.Run(tc.name+"/"+detector, func(t *testing.T) {
				out := dettest.Run(t, circleAgentDetector(t, detector), azureTokenInput(t, "steps: ["+agent+", "+tc.step+"]"))
				if len(out.Hits) != 1 {
					t.Errorf("hits=%d, want the one of the readable step", len(out.Hits))
				}
				if diff := cmp.Diff([]rules.Unassessed{{Path: "azure-pipelines.yml", Reason: "input_unparsed"}}, out.Unassessed); diff != "" {
					t.Error(diff)
				}
			})
		}
	}
}

// TestAzureExposureIncompleteModel removes or replaces one fact of the CI
// model. The detectors must report the file as not assessed, never as clean.
func TestAzureExposureIncompleteModel(t *testing.T) {
	const data = "variables: [{group: acme-shared}]\njobs: [{job: review, steps: [{script: claude -p review}]}]"
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	set := func(kind, key string, v model.Value) func([]model.Node) []model.Node {
		return func(nodes []model.Node) []model.Node {
			for i := range nodes {
				if nodes[i].Kind != kind {
					continue
				}
				nodes[i].Fields = slices.Clone(nodes[i].Fields)
				for j := range nodes[i].Fields {
					if nodes[i].Fields[j].Key == key {
						nodes[i].Fields[j].Value = v
					}
				}
			}
			return nodes
		}
	}
	for _, tc := range []struct {
		name, detector string
		edit           func([]model.Node) []model.Node
	}{
		{"step without its job", "azure_job_token", func(nodes []model.Node) []model.Node {
			return slices.DeleteFunc(nodes, func(n model.Node) bool { return n.Kind == model.KindCIJob })
		}},
		{"step without a kind", "azure_job_token", set(model.KindCIStep, "kind", model.NewNull(model.Loc{}))},
		{"step without a kind field", "azure_secret_exposure", func(nodes []model.Node) []model.Node {
			for i := range nodes {
				if nodes[i].Kind == model.KindCIStep {
					nodes[i].Fields = slices.DeleteFunc(slices.Clone(nodes[i].Fields), func(m model.Member) bool { return m.Key == "kind" })
				}
			}
			return nodes
		}},
		{"redacted script", "azure_secret_exposure", set(model.KindCIStep, "script", str("TOKEN=$(System.AccessToken) claude -p review"))},
		{"incomplete pipeline", "azure_job_token", set(model.KindCIPipeline, "model_complete", model.NewBool(false, model.Loc{}))},
		{"groups are no list", "azure_secret_exposure", set(model.KindCIJob, "variable_groups", str("acme-shared"))},
		{"group without a known level", "azure_secret_exposure", set(model.KindCIJob, "variable_groups", model.NewList([]model.Value{
			model.NewMap([]model.Member{{Key: "name", Value: str("acme-shared")}, {Key: "level", Value: str("organisation")}}, model.Loc{}),
		}, model.Loc{}))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := azureTokenInput(t, data)
			in.Nodes = model.NewIndex(tc.edit(slices.Clone(in.Nodes.Nodes()))...)
			out := dettest.Run(t, circleAgentDetector(t, tc.detector), in)
			if diff := cmp.Diff([]rules.Unassessed{{Path: "azure-pipelines.yml", Reason: "input_unparsed"}}, out.Unassessed); diff != "" {
				t.Error(diff)
			}
			if len(out.Hits) != 0 {
				t.Errorf("hits=%+v", out.Hits)
			}
		})
	}
}

// TestAzureExposureNoSourceFile checks that a step without its source file
// is located in the pipeline file, not at an empty path.
func TestAzureExposureNoSourceFile(t *testing.T) {
	in := azureTokenInput(t, "steps: [{script: 'claude -p $(DEPLOY_KEY) $(System.AccessToken)'}]")
	nodes := slices.Clone(in.Nodes.Nodes())
	for i := range nodes {
		nodes[i].Fields = slices.DeleteFunc(slices.Clone(nodes[i].Fields), func(m model.Member) bool { return m.Key == "source_file" })
	}
	in.Nodes = model.NewIndex(nodes...)
	for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
		t.Run(name, func(t *testing.T) {
			out := dettest.Run(t, circleAgentDetector(t, name), in)
			if len(out.Hits) != 1 {
				t.Fatalf("hits=%d", len(out.Hits))
			}
			h := out.Hits[0]
			if h.Location != (rules.Location{Path: "azure-pipelines.yml", Line: 1}) || h.Evidence["file"].String() != `"azure-pipelines.yml"` {
				t.Errorf("location=%+v file=%s", h.Location, h.Evidence["file"].String())
			}
		})
	}
}

// cancelAfter is a context that is cancelled after a number of Err calls.
type cancelAfter struct {
	context.Context
	left int
}

func (c *cancelAfter) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// TestAzureExposureCancelledInJob checks that a cancellation between two steps
// of one job is an error without findings, not a partial result.
func TestAzureExposureCancelledInJob(t *testing.T) {
	in := azureTokenInput(t, "steps: [{script: 'claude -p $(DEPLOY_KEY) $(System.AccessToken)'}, {script: echo done}]")
	for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
		t.Run(name, func(t *testing.T) {
			for left := range 4 { // the pipeline, job and two step nodes
				ctx := &cancelAfter{Context: t.Context(), left: left}
				if out, err := circleAgentDetector(t, name).Detect(ctx, in); !errors.Is(err, context.Canceled) || len(out.Hits) != 0 {
					t.Errorf("cancelled after %d checks: hits=%d err=%v", left, len(out.Hits), err)
				}
			}
		})
	}
}

func TestAzureExposureErrors(t *testing.T) {
	for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
		t.Run(name, func(t *testing.T) {
			in := azureTokenInput(t, "steps: [{script: 'claude -p $(System.AccessToken)'}]")
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if out, err := circleAgentDetector(t, name).Detect(ctx, in); !errors.Is(err, context.Canceled) || len(out.Hits) != 0 {
				t.Errorf("cancelled: hits=%d err=%v", len(out.Hits), err)
			}
			in.Params = nil
			if out, err := circleAgentDetector(t, name).Detect(t.Context(), in); err == nil || len(out.Hits) != 0 {
				t.Errorf("no params: hits=%d err=%v", len(out.Hits), err)
			}
		})
	}
}
