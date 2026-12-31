// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/scan/rules"
)

func TestExplainRuleDetails(t *testing.T) {
	cs := connect(t, nil)
	listed, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var output map[string]any
	for _, tool := range listed.Tools {
		if tool.Name == "explain_rule" {
			output = tool.OutputSchema.(map[string]any)
		}
	}
	properties, _ := output["properties"].(map[string]any)
	for _, name := range []string{"severity_cases", "data_lists", "detector"} {
		if properties[name] == nil {
			t.Errorf("output schema does not declare %s", name)
		}
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("rule.json", output); err != nil {
		t.Fatal(err)
	}
	validator, err := c.Compile("rule.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue rules.Catalogue
	all, err := catalogue.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id    string
		lists []any
	}{
		{"SCN-101", []any{}},
		{"SCN-102", []any{"claude_endpoint_env", "claude_telemetry_env"}},
		{"SCN-501", []any{}},
		{"SCN-604", []any{"gha_agent_clis", "gha_untrusted_contexts"}},
		{"SCN-608", []any{"gha_agent_credential_inputs"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			r := all[slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == tc.id })]
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "explain_rule", Arguments: map[string]any{"rule_id": tc.id}})
			if err != nil || res.IsError {
				t.Fatalf("explain_rule: %v, %v", res, err)
			}
			got := res.StructuredContent.(map[string]any)
			if err := validator.Validate(got); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(append([]rules.SeverityCase{}, r.Severity.Cases...))
			if err != nil {
				t.Fatal(err)
			}
			var cases any
			if err := json.Unmarshal(data, &cases); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]any{
				"severity": r.Severity.Default, "severity_cases": cases,
				"data_lists": tc.lists, "detector": r.Match.Detector,
			} {
				if diff := cmp.Diff(want, got[key]); diff != "" {
					t.Errorf("%s (-want +got):\n%s", key, diff)
				}
			}
		})
	}
}
