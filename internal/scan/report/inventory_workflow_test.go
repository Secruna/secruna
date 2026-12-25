// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

func workflowNodes(t *testing.T, workflow string) []model.Node {
	t.Helper()

	u := parse.UnitInput{ID: acmeUnit, Kind: "repository", OS: "linux", Mode: "local"}
	p := parse.ModelWorkflowSteps(t.Context(), u, parse.FileInput{
		Path: ".github/workflows/w.yml", Client: "github-actions", Scope: model.ScopeProject, Format: "yaml",
		Size: int64(len(workflow)), Data: []byte(workflow),
	}, parse.StepInput{})

	return p.Nodes
}

// BenchmarkInventoryWorkflows builds the inventory of 2,000 workflow files, half
// of whose jobs run an agent.
func BenchmarkInventoryWorkflows(b *testing.B) {
	const files = 2000

	u := parse.UnitInput{ID: acmeUnit, Kind: "repository", OS: "linux", Mode: "local"}
	f := parse.FileInput{Client: "github-actions", Scope: model.ScopeProject, Format: "yaml", Size: int64(len(reviewWorkflow)), Data: []byte(reviewWorkflow)}

	var nodes []model.Node
	for i := range files {
		f.Path = fmt.Sprintf(".github/workflows/w%04d.yml", i)
		nodes = append(nodes, parse.ModelWorkflowSteps(b.Context(), u, f, parse.StepInput{}).Nodes...)
	}

	for b.Loop() {
		inv, _, _ := buildInventory(nil, nodes, nil)
		if len(inv.Workflows) != files {
			b.Fatalf("%d workflows, want %d", len(inv.Workflows), files)
		}
	}
}

// TestWorkflowInventoryPermissions: an agent job carries its effective token
// permissions; permissions that are not known are left out, never shown as
// none.
func TestWorkflowInventoryPermissions(t *testing.T) {
	const jobs = "jobs:\n  a:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"

	for _, tc := range []struct{ name, workflow, want string }{
		{"map", "on: push\npermissions: {contents: read, issues: write, checks: none}\n" + jobs, `{"contents":"read","issues":"write"}`},
		{"empty map", "on: push\npermissions: {}\n" + jobs, `{}`},
		{"repository default", "on: push\n" + jobs, ``},
		{"unknown level", "on: push\npermissions: {contents: read, issues: admin}\n" + jobs, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := skeletonInput()
			in.Nodes = workflowNodes(t, tc.workflow)

			res, err := Assemble(in)
			if err != nil {
				t.Fatal(err)
			}

			var inv struct {
				Workflows []struct {
					AgentJobs []struct {
						Permissions json.RawMessage `json:"permissions"`
					} `json:"agent_jobs"`
				} `json:"workflows"`
			}
			if err := json.Unmarshal(res.Inventory, &inv); err != nil {
				t.Fatal(err)
			}

			if len(inv.Workflows) != 1 || len(inv.Workflows[0].AgentJobs) != 1 {
				t.Fatalf("inventory = %s, want one agent job", res.Inventory)
			}

			if got := string(inv.Workflows[0].AgentJobs[0].Permissions); got != tc.want {
				t.Errorf("permissions = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestUnknownAgentStepIsReported: a job with a step that may or may not run an
// agent is named in a diagnostic instead of missing silently.
func TestUnknownAgentStepIsReported(t *testing.T) {
	in := skeletonInput()
	in.Nodes = workflowNodes(t, "on: push\njobs:\n  a:\n    steps:\n      - run: [claude, -p]\n  c:\n    steps:\n      - run: make\n")

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	var got []string

	for _, d := range res.Diagnostics {
		if d.Code == "workflow_agent_unknown" {
			got = append(got, d.Class+" "+d.Unit+" "+d.Path+" "+d.Key)
		}
	}

	if diff := cmp.Diff([]string{"warning " + acmeUnit + " .github/workflows/w.yml /jobs/a"}, got); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}
