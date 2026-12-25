// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestMCPRepositoryCodeScope(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var plan *rules.Plan
	for _, p := range plans {
		if p.Rule.ID == "SCN-505" {
			plan = p
		}
	}
	if plan == nil {
		t.Fatal("missing SCN-505")
	}
	for _, tc := range []struct {
		scope model.Scope
		want  []string
	}{
		{model.ScopeProject, []string{"repository-code"}},
		{model.ScopeUser, nil},
		{model.ScopeLocal, nil},
		{model.ScopeManaged, nil},
	} {
		t.Run(string(tc.scope), func(t *testing.T) {
			// Hold provenance true independently of the producer's scope check:
			// removing the rule's project filter must fail this test.
			n := model.Node{Kind: "mcp_server", Scope: tc.scope, Fields: []model.Member{
				{Key: "transport", Value: model.NewString("stdio", "", model.Loc{})},
				{Key: "dangerous_patterns", Value: model.NewList(nil, model.Loc{})},
				{Key: "repo_local", Value: model.NewBool(true, model.Loc{})},
			}}
			got := plan.Evaluate(rules.Unit{Nodes: []model.Node{n}}, rules.Env{})
			if len(got.NotAssessed) != 0 {
				t.Fatalf("known input is not assessed: %v", got.NotAssessed)
			}
			var branches []string
			for _, h := range got.Hits {
				branches = append(branches, h.Branch)
			}
			if diff := cmp.Diff(tc.want, branches); diff != "" {
				t.Errorf("branches (-want +got): %s", diff)
			}
		})
	}
}

func TestMCPRuleFiles(t *testing.T) {
	for _, id := range []string{"SCN-505", "SCN-506", "SCN-508", "SCN-509"} {
		if _, err := os.ReadFile(filepath.Join(rulesDir, id+".yaml")); err != nil {
			t.Error(err)
		}
	}
	// SCN-506 equals the worked example of scan-engine §4.2 apart from
	// its tests, including the combined_with block for SCN-509.
	want, got := exampleAndRule(t, "SCN-506")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("SCN-506 differs from the worked example (-want +got): %s", diff)
	}
}

// exampleAndRule returns the worked example and the shipped rule file of id,
// each cut before its tests.
func exampleAndRule(t *testing.T, id string) (example, rule string) {
	t.Helper()
	ex, err := os.ReadFile("../../../docs/examples/scan/rules/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(rulesDir, id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	example, _, _ = strings.Cut(string(ex), "tests:\n")
	rule, _, _ = strings.Cut(string(got), "tests:\n")
	return example, rule
}

// TestSCN509WorkedExample: the shipped SCN-509 is the worked example of
// scan-engine §4.2 (difference D-9) apart from its match block, which
// reads the fields the MCP producer emits (url_host, url, args,
// package.coordinate) instead of url_parts and package.name, and apart from
// its tests. The match block itself names every flag, variable and header
// of D-9.
func TestSCN509WorkedExample(t *testing.T) {
	want, got := exampleAndRule(t, "SCN-509")
	strip := func(s string) string {
		before, rest, ok := strings.Cut(s, "match:\n")
		if !ok {
			t.Fatal("no match block")
		}
		_, after, ok := strings.Cut(rest, "report:\n")
		if !ok {
			t.Fatal("no report block")
		}
		return before + "report:\n" + after
	}
	if diff := cmp.Diff(strip(want), strip(got)); diff != "" {
		t.Errorf("SCN-509 differs from the worked example outside match (-want +got): %s", diff)
	}
	// Only the match block counts: description.checks names the same
	// switches, so a check over the whole file would pass without them.
	_, match, _ := strings.Cut(got, "\nmatch:\n")
	match, _, _ = strings.Cut(match, "\nreport:\n")
	for _, name := range []string{"--read-only", "--lockdown-mode", "GITHUB_READ_ONLY", "GITHUB_LOCKDOWN_MODE", "/readonly", "X-MCP-Readonly", "X-MCP-Lockdown"} {
		if !strings.Contains(match, name) {
			t.Errorf("SCN-509 match does not name %s (D-9)", name)
		}
	}
}

// TestSCN508TrustedHelper: the trusted-helper case lowers a helper command
// to medium only when the command is a bare program name on trusted_helpers;
// without a scan configuration the case is not assessed, never "does not
// hold". The rule test runner cannot set trusted_helpers yet.
func TestSCN508TrustedHelper(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var plan *rules.Plan
	for _, p := range plans {
		if p.Rule.ID == "SCN-508" {
			plan = p
		}
	}
	if plan == nil {
		t.Fatal("missing SCN-508")
	}
	var trusted *rules.Condition
	for i, c := range plan.Rule.Severity.Cases {
		if c.ID == "trusted-helper" {
			if c.Severity != "medium" {
				t.Errorf("trusted-helper severity = %s, want medium", c.Severity)
			}
			trusted = &plan.Rule.Severity.Cases[i].When
		}
	}
	if trusted == nil {
		t.Fatal("SCN-508 has no trusted-helper case")
	}
	none := model.Loc{}
	str := func(s string) model.Value { return model.NewString(s, "", none) }
	config := model.NewMap([]model.Member{{Key: "trusted_helpers", Value: model.NewList([]model.Value{str("acme-creds")}, none)}}, none)
	for _, tc := range []struct {
		name    string
		command string
		env     rules.Env
		want    rules.Tri
	}{
		{"bare trusted program", "acme-creds", rules.Env{Config: config}, rules.True},
		{"trusted program with arguments", "acme-creds --profile mcp", rules.Env{Config: config}, rules.False},
		{"repository script", "./scripts/mcp-headers.sh", rules.Env{Config: config}, rules.False},
		{"no scan configuration", "acme-creds", rules.Env{}, rules.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := model.NewMap([]model.Member{{Key: "key", Value: str("headersHelper")}, {Key: "command", Value: str(tc.command)}}, none)
			n := model.Node{Kind: "mcp_server", Scope: model.ScopeProject, Client: "claude-code", GitTracked: model.NewBool(true, none), Fields: []model.Member{
				{Key: "name", Value: str("internal-api")},
				{Key: "server", Value: str("internal-api")},
				{Key: "transport", Value: str("http")},
				{Key: "helper_commands", Value: model.NewList([]model.Value{helper}, none)},
			}}
			u := rules.Unit{Nodes: []model.Node{n}}
			got := plan.Evaluate(u, tc.env)
			if len(got.Hits) != 1 || len(got.NotAssessed) != 0 {
				t.Fatalf("hits %d, not assessed %v; want one hit", len(got.Hits), got.NotAssessed)
			}
			if w := got.Hits[0].When(trusted, u, tc.env); w != tc.want {
				t.Errorf("trusted-helper = %v, want %v", w, tc.want)
			}
		})
	}
}

// TestMCPRepositoryCodeReferences pins the incident sources that
// scan-rules-catalogue §4.5 cites for SCN-505: CVE-2025-59536 [238] and
// CurXecute [239], with the URLs of the PRD's reference list.
func TestMCPRepositoryCodeReferences(t *testing.T) {
	plans, err := rules.LoadPlans(nil, rules.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range plans {
		if p.Rule.ID == "SCN-505" {
			for _, r := range p.Rule.References {
				got = append(got, r.URL)
			}
		}
	}
	want := []string{
		"https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536",
		"https://www.catonetworks.com/blog/curxecute-rce",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("SCN-505 references (-want +got): %s", diff)
	}
}
