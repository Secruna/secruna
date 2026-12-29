// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

// multiClientGolden is the expected result of the multi-client fixture.
// It is written from this output after review; the test never rewrites it.
const multiClientGolden = "testdata/multi-client-result.json"

const reviewWorkflow = `name: review
on: [pull_request, issue_comment]
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
`

// multiClientInput is the skeleton plus the MCP entries of every client of
// testdata/fixtures/discovery/mcp-clients, a workflow with an agent job, the
// configuration roots and the rules of the version.
func multiClientInput(t *testing.T) Input {
	t.Helper()

	in := skeletonInput()
	in.Paths.System = []string{"/etc/claude-code/managed-mcp.json", "/etc/codex/config.toml"}

	for _, f := range mcpFixtures()[1:] {
		in.Nodes = append(in.Nodes, fixtureNodes(t, f)...)
	}

	u := parse.UnitInput{ID: acmeUnit, Kind: "repository", OS: "linux", Mode: "local", Environment: "workstation"}
	data := []byte(reviewWorkflow)
	p := parse.ModelWorkflowSteps(context.Background(), u, parse.FileInput{
		Path: ".github/workflows/review.yml", Client: "github-actions", Scope: model.ScopeProject, Format: "yaml",
		Size: int64(len(data)), Data: data,
	}, parse.StepInput{})
	in.Nodes = append(in.Nodes, p.Nodes...)

	in.ConfigFiles = []ConfigFile{
		{Unit: acmeUnit, Client: "claude-code", Scope: "project", Path: ".claude/settings.json"},
		{Unit: "user", Client: "claude-code", Scope: "user", Path: "~/.claude/settings.json"},
	}
	in.ConfigRoots = []ConfigRoot{
		{Client: "claude-code", Root: "~/.claude", Variable: "CLAUDE_CONFIG_DIR", Active: true},
		{Client: "codex", Root: "~/.codex", Variable: "CODEX_HOME", Active: true},
	}

	return in
}

// TestMultiClientResult: criteria 1, 2 and 3 on the multi-client fixture,
// and the golden file.
func TestMultiClientResult(t *testing.T) {
	out := render(t, multiClientInput(t))

	if err := schema.Validate(schema.ScanV1, out); err != nil {
		t.Fatalf("output does not validate against scan-v1: %v", err)
	}

	var doc struct {
		Coverage  map[string]CoverageEntry `json:"coverage"`
		Inventory struct {
			Clients    []json.RawMessage `json:"clients"`
			MCPServers []json.RawMessage `json:"mcp_servers"`
			Workflows  []json.RawMessage `json:"workflows"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}

	if len(doc.Coverage) != asiCount {
		t.Errorf("coverage has %d keys, want %d", len(doc.Coverage), asiCount)
	}

	for i := 1; i <= asiCount; i++ {
		if _, ok := doc.Coverage[fmt.Sprintf("ASI%02d", i)]; !ok {
			t.Errorf("coverage lacks ASI%02d", i)
		}
	}

	for _, id := range []string{"ASI07", "ASI08", "ASI10"} {
		if e := doc.Coverage[id]; e.Status != "not_assessed" || e.Note != "not assessed by Scan 0.1.0" {
			t.Errorf("%s = %+v, want not_assessed with the note", id, e)
		}
	}

	// Written from the rules and the one gap of skeletonInput (SCN-702 not
	// assessed for ~/.bashrc), not from the output.
	statuses := map[string]string{
		"ASI01": "not_assessed", "ASI02": "partially_assessed", "ASI03": "partially_assessed", "ASI04": "not_assessed",
		"ASI05": "assessed", "ASI06": "assessed", "ASI07": "not_assessed", "ASI08": "not_assessed",
		"ASI09": "not_assessed", "ASI10": "not_assessed",
	}
	for id, status := range statuses {
		if got := doc.Coverage[id].Status; got != status {
			t.Errorf("%s status = %q, want %q", id, got, status)
		}
	}

	want := CoverageEntry{
		Name: "Tool Misuse", Status: "partially_assessed", Rules: []string{"SCN-702"}, RulesNotAssessed: []string{"SCN-702"}, Findings: 1,
	}
	if diff := cmp.Diff(want, doc.Coverage["ASI02"]); diff != "" {
		t.Errorf("ASI02 (-want +got):\n%s", diff)
	}

	if len(doc.Inventory.Clients) == 0 || len(doc.Inventory.MCPServers) == 0 || len(doc.Inventory.Workflows) != 1 {
		t.Errorf("inventory has %d clients, %d MCP servers, %d workflows; want some, some, 1",
			len(doc.Inventory.Clients), len(doc.Inventory.MCPServers), len(doc.Inventory.Workflows))
	}

	golden, err := os.ReadFile(multiClientGolden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	if diff := firstDiff(string(golden), string(out)); diff != "" {
		t.Errorf("output differs from %s: %s", multiClientGolden, diff)
	}
}

// TestTopRules: criterion 5. At most five rule ids, most frequent first,
// ties by rule id; hidden is the caller's count.
func TestTopRules(t *testing.T) {
	in := skeletonInput()
	in.Findings = nil
	in.Hidden = 2
	counts := map[string]int{"SCN-107": 1, "SCN-105": 2, "SCN-101": 1, "SCN-106": 2, "SCN-104": 3, "SCN-102": 1, "SCN-103": 1}

	for id, n := range counts {
		for i := range n {
			f := skeletonInput().Findings[0]
			f.RuleID, f.ID = id, fmt.Sprintf("f_%s%04d", strings.ReplaceAll(strings.ToLower(id), "scn-", "00000"), i)
			in.Findings = append(in.Findings, f)
		}
	}

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Hidden   int `json:"hidden"`
		TopRules []struct {
			RuleID string `json:"rule_id"`
			Count  int    `json:"count"`
		} `json:"top_rules"`
	}
	if err := json.Unmarshal(res.Summary, &got); err != nil {
		t.Fatal(err)
	}

	want := "SCN-104:3 SCN-105:2 SCN-106:2 SCN-101:1 SCN-102:1"

	var parts []string
	for _, r := range got.TopRules {
		parts = append(parts, fmt.Sprintf("%s:%d", r.RuleID, r.Count))
	}

	if s := strings.Join(parts, " "); s != want || got.Hidden != 2 {
		t.Errorf("top_rules = %q, hidden = %d; want %q, 2", s, got.Hidden, want)
	}
}

func TestScrubRootBoundaries(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"see /tmp/x/home/config.json", "see ~/config.json"},
		{"(/tmp/x/home)", "(~)"},
		{"/tmp/x/homeless/a", "/tmp/x/homeless/a"},
		{"/tmp/x/home-backup/a", "/tmp/x/home-backup/a"},
		{"/opt/tmp/x/home/a", "/opt/tmp/x/home/a"},
		{"/tmp/x/homeless/a /tmp/x/home/a", "/tmp/x/homeless/a ~/a"},
		{"/tmp/x/home.bak/a", "/tmp/x/home.bak/a"},
		{"It is in /tmp/x/home.", "It is in ~."},
		{"cc -I/tmp/x/home/include >/tmp/x/home/log", "cc -I~/include >~/log"},
		{"curl -d @/tmp/x/home/a file:///tmp/x/home/b", "curl -d @~/a file://~/b"},
		{"https://example.com/tmp/x/home/a https://tmp/x/home", "https://example.com/tmp/x/home/a https://tmp/x/home"},
		{"$ROOT/tmp/x/home **/tmp/x/home", "$ROOT/tmp/x/home **/tmp/x/home"},
	} {
		t.Run(tc.text, func(t *testing.T) {
			pm := homePaths()
			if got := pm.scrub(tc.text); got != tc.want {
				t.Errorf("scrub = %q, want %q", got, tc.want)
			}
			in := skeletonInput()
			in.Paths, in.Findings[0].Message = pm, tc.text
			// What is left is no host root but another path with the same
			// characters in it: it does not refuse the result.
			if _, err := Assemble(in); err != nil {
				t.Errorf("Assemble refused an unrelated path: %v", err)
			}
			// A host root in text that nothing replaces still does.
			in.Findings[0].Target = tc.text
			if _, err := Assemble(in); (tc.want != tc.text) != errors.Is(err, ErrInvalid) {
				t.Errorf("remaining host root must refuse the result: %v", err)
			}
		})
	}
}

func TestLogicalPathRejectsTraversalAndWindowsRoots(t *testing.T) {
	for _, p := range []string{"../../etc/x", "~/../..", "$CODEX_HOME/../x", `\etc\x`, `\\host\share\x`, `C:relative\x`} {
		t.Run(p, func(t *testing.T) {
			if _, err := homePaths().Logical(p); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Logical accepted a non-logical path: %v", err)
			}
		})
	}
}

func TestRunFactsConsistent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		run   Run
		valid bool
	}{
		{"offline", Run{Complete: true}, true},
		{"incomplete", Run{IncompleteReason: "walk limit reached"}, true},
		{"missing reason", Run{}, false},
		{"blank reason", Run{IncompleteReason: " "}, false},
		{"complete with reason", Run{Complete: true, IncompleteReason: "walk limit reached"}, false},
		{"network without hosts", Run{Complete: true, NetworkUsed: true}, false},
		{"hosts without network", Run{Complete: true, NetworkHosts: []string{"example.com"}}, false},
		{"blank host", Run{Complete: true, NetworkUsed: true, NetworkHosts: []string{" "}}, false},
		{"network recorded", Run{Complete: true, NetworkUsed: true, NetworkHosts: []string{"example.com"}, Flags: []string{"--mcp-introspect"}}, true},
		{"execution without flag", Run{Complete: true, Executed: []string{"claude --version"}}, false},
		{"execution with disabled flag", Run{Complete: true, Executed: []string{"claude --version"}, Flags: []string{"--detect-versions=false"}}, false},
		{"versions", Run{Complete: true, Executed: []string{"claude --version"}, Flags: []string{"--detect-versions"}}, true},
		{"versions explicit true", Run{Complete: true, Executed: []string{"claude --version"}, Flags: []string{"--detect-versions=true"}}, true},
		{"allowed execution", Run{Complete: true, Executed: []string{"acme"}, Flags: []string{"--mcp-introspect", "--allow-exec"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := skeletonInput()
			in.Run = tc.run
			_, err := Assemble(in)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalid) {
				t.Fatalf("valid=%t, got %v", tc.valid, err)
			}
		})
	}
}

func TestCoverageMissingRuleMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rules  []RuleInfo
		status string
	}{
		{"missing catalogue", nil, "not_assessed"},
		{"wrong mapping", []RuleInfo{{ID: "SCN-501", ASI: []string{"ASI02"}}}, "not_assessed"},
		{"other rule mapped", []RuleInfo{{ID: "SCN-702", ASI: []string{"ASI03"}}}, "partially_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := skeletonInput()
			in.Rules, in.NotAssessed = tc.rules, nil
			in.Findings = []schema.Finding{in.Findings[3]}
			res, err := Assemble(in)
			if err != nil {
				t.Fatal(err)
			}
			var coverage map[string]CoverageEntry
			if err := json.Unmarshal(res.Coverage, &coverage); err != nil {
				t.Fatal(err)
			}
			got := coverage["ASI03"]
			if got.Status != tc.status || got.Note != "" || got.Findings != 1 {
				t.Errorf("coverage with missing mapping = %+v", got)
			}
			if diff := cmp.Diff([]string{"SCN-501"}, got.RulesNotAssessed); diff != "" {
				t.Errorf("unassessed rules (-want +got): %s", diff)
			}
			if err := schema.Validate(schema.ScanV1, render(t, in)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHomeMCPCommandUsesBasename(t *testing.T) {
	in := skeletonInput()
	in.Paths = homePaths()
	data := []byte(`{"mcpServers":{"acme":{"command":"/tmp/x/home/bin/acme"}}}`)
	p := parse.ModelMCPServers(t.Context(), parse.UnitInput{ID: "user", Kind: "user", OS: "linux"}, parse.FileInput{
		Path: "/tmp/x/home/.mcp.json", Client: "claude-code", Scope: model.ScopeUser,
		Format: "json", Size: int64(len(data)), Data: data,
	}, mcpid.Context{Home: in.Paths.Home})
	in.Nodes = p.Nodes
	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}
	var inv inventoryJSON
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.MCPServers) != 1 || inv.MCPServers[0].Command != "acme" || inv.MCPServers[0].ConfigPath != "~/.mcp.json" {
		t.Fatalf("home MCP inventory = %+v", inv.MCPServers)
	}
	if out := render(t, in); strings.Contains(string(out), "/tmp/x") {
		t.Error("host path escaped into JSON")
	}
}

// TestWorkflowSecretNames: an agent job lists the secrets the agent gets,
// its model credential included, and those the job can reach; never
// GITHUB_TOKEN, and never those of a job without an agent.
func TestWorkflowSecretNames(t *testing.T) {
	data := []byte(`on: push
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          github_token: ${{ secrets.GITHUB_TOKEN }}
      - run: ./deploy
        env:
          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
        env:
          OTHER: ${{ secrets.OTHER }}
`)
	p := parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: acmeUnit, Kind: "repository", OS: "linux", Mode: "local"}, parse.FileInput{
		Path: ".github/workflows/a.yml", Client: "github-actions", Scope: model.ScopeProject, Format: "yaml", Size: int64(len(data)), Data: data,
	}, parse.StepInput{})
	got, _ := workflows(p.Nodes)
	if len(got) != 1 {
		t.Fatalf("%d workflows, want 1", len(got))
	}
	want := []agentJobJSON{{Job: "agent", Agents: []string{"anthropics/claude-code-action"}, SecretNames: []string{"ANTHROPIC_API_KEY", "DEPLOY_TOKEN"}}}
	if diff := cmp.Diff(want, got[0].AgentJobs); diff != "" {
		t.Errorf("agent jobs (-want +got):\n%s", diff)
	}
}
