// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

func TestAzureExposureCancelledWithoutNodes(t *testing.T) {
	for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/empty-index=%t", name, empty), func(t *testing.T) {
				in := azureTokenInput(t, "")
				in.Nodes = nil
				if empty {
					in.Nodes = model.NewIndex()
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				out, err := circleAgentDetector(t, name).Detect(ctx, in)
				if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(out, rules.DetectOutput{}) {
					t.Fatalf("cancelled: output=%+v err=%v", out, err)
				}
			})
		}
	}
}

// Reusing a job name or a local job template in two stages must not move
// checkout credentials or variable groups from one job instance to another.
func TestAzureExposureDuplicateJobs(t *testing.T) {
	for _, templated := range []bool{false, true} {
		for _, first := range []bool{false, true} {
			t.Run(fmt.Sprintf("template=%t/exposed-first=%t", templated, first), func(t *testing.T) {
				files := azureMemFiles{"jobs.yml": "jobs:\n- job: review\n  steps:\n  - script: 'claude -p $(System.AccessToken)'\n"}
				job := "jobs: [{job: review, steps: [{script: claude -p review}]}]"
				exposedJob := "jobs: [{job: review, steps: [{checkout: self, persistCredentials: true}, {script: claude -p review}]}]"
				if templated {
					job, exposedJob = "jobs: [{template: jobs.yml}]", "jobs: [{template: jobs.yml}]"
				}
				exposed := "- stage: exposed\n  variables: [{group: acme-stage}]\n  " + exposedJob + "\n"
				other := "- stage: other\n  " + job + "\n"
				root := "stages:\n" + other + exposed
				if first {
					root = "stages:\n" + exposed + other
				}
				p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
					Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte(root),
				}, files)
				if len(p.Diagnostics)+len(p.Unparsed) != 0 {
					t.Fatalf("incomplete model: %+v", p)
				}
				in := azureTokenInput(t, "")
				in.Nodes = model.NewIndex(p.Nodes...)
				nodes := in.Nodes.Nodes()
				exposedIndex := ""
				for _, n := range nodes {
					if stage, _ := n.Root().Get("stage"); stage.String() == `"exposed"` {
						index, _ := n.Root().Get("job_index")
						exposedIndex = index.String()
					}
				}
				if exposedIndex == "" {
					t.Fatal("missing exposed job")
				}
				for _, name := range []string{"azure_job_token", "azure_secret_exposure"} {
					out := dettest.Run(t, circleAgentDetector(t, name), in)
					want := 1
					if templated && name == "azure_job_token" {
						want = 2
					}
					if len(out.Hits) != want || len(out.Unassessed) != 0 {
						t.Fatalf("%s: hits=%+v unassessed=%+v", name, out.Hits, out.Unassessed)
					}
					for _, h := range out.Hits {
						index, _ := nodes[h.Subject].Root().Get("job_index")
						if want == 1 && index.String() != exposedIndex {
							t.Errorf("%s: exposure moved to job %s, want %s", name, index.String(), exposedIndex)
						}
					}
				}
			})
		}
	}
}

func TestAzureExposureTemplateJobLocation(t *testing.T) {
	files := azureMemFiles{
		"jobs.yml":  "jobs:\n- job: review\n  variables: [{group: acme-job}]\n  steps: [{template: steps.yml}]\n",
		"steps.yml": "steps:\n- script: echo ready\n- script: 'claude -p $(DEPLOY_KEY)'\n",
	}
	p := ciazure.Model(t.Context(), parse.UnitInput{ID: "local/acme-app"}, parse.FileInput{
		Path: "azure-pipelines.yml", Client: ciazure.Platform, Scope: model.ScopeProject, Data: []byte("jobs: [{template: jobs.yml}]\n"),
	}, files)
	if len(p.Diagnostics)+len(p.Unparsed) != 0 {
		t.Fatalf("incomplete model: %+v", p)
	}
	in := azureTokenInput(t, "")
	in.Nodes = model.NewIndex(p.Nodes...)
	out := dettest.Run(t, circleAgentDetector(t, "azure_secret_exposure"), in)
	if len(out.Hits) != 2 || len(out.Unassessed) != 0 {
		t.Fatalf("hits=%+v unassessed=%+v", out.Hits, out.Unassessed)
	}
	got := map[string]rules.Location{}
	for _, h := range out.Hits {
		level, _ := h.Evidence["level"].Str()
		got[level] = h.Location
		file, _ := h.Evidence["file"].Str()
		if file != h.Location.Path {
			t.Errorf("evidence file %s, location %s", file, h.Location.Path)
		}
	}
	if diff := cmp.Diff(map[string]rules.Location{
		"job": {Path: "jobs.yml", Line: 2}, "step": {Path: "steps.yml", Line: 3},
	}, got); diff != "" {
		t.Fatal(diff)
	}
}
