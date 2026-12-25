// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/mcpid"
)

// recordedServer is the mcp_server node a recorded response belongs to.
func recordedServer() model.Node {
	return model.Node{
		Kind: "mcp_server", Unit: "local/acme-app", File: ".mcp.json", Scope: model.ScopeProject, Client: "claude-code",
		GitTracked: model.NewBool(true, model.Loc{}),
		Fields:     []model.Member{{Key: "name", Value: model.NewString("acme", "name", model.Loc{})}},
	}
}

// rootJSON renders the node as the rules see it.
func rootJSON(t *testing.T, n model.Node) string {
	t.Helper()
	b, err := json.Marshal(n.Root())
	if err != nil {
		t.Fatalf("render node: %v", err)
	}
	return string(b)
}

// The hidden characters of the first recorded tool, written as escapes so
// that no literal format character sits in the source.
const (
	zeroWidthSpace      = "\u200b"
	rightToLeftOverride = "\u202e"
)

// TestRecordedToolsList: a recorded tools/list response becomes one mcp_tool
// node per tool, in response order, equal to the node that introspection
// builds from the same tool (model.MCPToolNode with the pkg/mcpid tool hash),
// at the file, unit, scope and client of the server node, so that the
// tool-description rules see in a rule test what they see in a scan.
func TestRecordedToolsList(t *testing.T) {
	t.Parallel()
	tools := []string{
		`{"name":"search","title":"Search","description":"Find issues.` + zeroWidthSpace + `","inputSchema":{"type":"object","properties":{"q":{"type":"string","description":"Query ` + rightToLeftOverride + `"}}},"annotations":{"readOnlyHint":true}}`,
		`{"name":"echo","inputSchema":{"type":"object"}}`,
	}
	response := `{"jsonrpc":"2.0","id":2,"result":{"tools":[` + strings.Join(tools, ",") + `]}}`
	server := recordedServer()

	got, err := rules.RecordedToolsList(server, []byte(response))
	if err != nil {
		t.Fatalf("RecordedToolsList: %v", err)
	}

	str := func(s string) *string { return &s }
	want := make([]model.Node, 0, len(tools))
	for i, raw := range tools {
		hash, err := mcpid.ToolHash(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("tool hash: %v", err)
		}
		tool := model.MCPTool{Server: "acme", ToolHash: hash, InputSchema: json.RawMessage(`{"type":"object"}`)}
		if i == 0 {
			tool.Name, tool.Title, tool.Description = "search", str("Search"), str("Find issues."+zeroWidthSpace)
			tool.InputSchema = json.RawMessage(`{"type":"object","properties":{"q":{"type":"string","description":"Query ` + rightToLeftOverride + `"}}}`)
			tool.Annotations = json.RawMessage(`{"readOnlyHint":true}`)
		} else {
			tool.Name = "echo"
		}
		src := server
		src.Fields = nil
		want = append(want, model.MCPToolNode(src, tool))
	}

	if len(got) != len(want) {
		t.Fatalf("got %d nodes, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Kind != model.KindMCPTool {
			t.Errorf("node %d kind = %q, want %q", i, got[i].Kind, model.KindMCPTool)
		}
		if diff := cmp.Diff(rootJSON(t, want[i]), rootJSON(t, got[i])); diff != "" {
			t.Errorf("node %d (-want +got):\n%s", i, diff)
		}
	}

	// The hidden-character classes of the first tool reach the node: zero
	// width in the description and bidi in a schema description.
	classes, _ := got[0].Root().Get("hidden_chars")
	if diff := cmp.Diff(`["bidi","zero_width"]`, mustJSON(t, classes)); diff != "" {
		t.Errorf("hidden_chars (-want +got):\n%s", diff)
	}
}

func mustJSON(t *testing.T, v model.Value) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("render value: %v", err)
	}
	return string(b)
}

// TestRecordedToolsListRefused: a response that is not a complete tools/list
// result, a tool that is not an object with a string name, and a server node
// that is not a named mcp_server are refused, never read as "no tools"; the
// error does not echo the input.
func TestRecordedToolsListRefused(t *testing.T) {
	t.Parallel()
	const marker = "SECRUNA-MARKER-7f3a"
	many := make([]string, 1001)
	for i := range many {
		many[i] = fmt.Sprintf(`{"name":"t%d"}`, i)
	}
	unnamed := recordedServer()
	unnamed.Fields = nil
	other := recordedServer()
	other.Kind = "hook"

	tests := []struct {
		name     string
		server   model.Node
		response string
	}{
		{"not JSON", recordedServer(), `{"result":` + marker},
		{"trailing data", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}} {"x":"` + marker + `"}`},
		{"error response", recordedServer(), `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"` + marker + `"}}`},
		{"no result", recordedServer(), `{"jsonrpc":"2.0","id":1}`},
		{"no tools member", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"items":["` + marker + `"]}}`},
		{"tools not a list", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":"` + marker + `"}}`},
		{"more pages", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":"` + marker + `"}}`},
		{"tool not an object", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":["` + marker + `"]}}`},
		{"tool without name", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"` + marker + `"}]}}`},
		{"description not a string", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","description":["` + marker + `"]}]}}`},
		{"more than 1000 tools", recordedServer(), `{"jsonrpc":"2.0","id":1,"result":{"tools":[` + strings.Join(many, ",") + `]}}`},
		{"server without name", unnamed, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`},
		{"not an mcp_server node", other, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nodes, err := rules.RecordedToolsList(tc.server, []byte(tc.response))
			if err == nil {
				t.Fatalf("RecordedToolsList = %d nodes, want an error", len(nodes))
			}
			if nodes != nil {
				t.Errorf("RecordedToolsList returned %d nodes with its error, want none", len(nodes))
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("error %q echoes the input", err)
			}
		})
	}
}

// TestToolDescriptionRulesCleanCases: SCN-510 and SCN-512 each have at least
// ruletest.MinCases true-negative cases in which the rule runs and finds
// nothing. A case that expects a not_assessed record is not one of them: "not
// assessed" is no evidence of precision. TestRules runs the cases.
func TestToolDescriptionRulesCleanCases(t *testing.T) {
	t.Parallel()
	var cat rules.Catalogue
	set, err := cat.All() // both rules are of a later release than the build's
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	for _, id := range []string{"SCN-510", "SCN-512"} {
		i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
		if i < 0 {
			t.Errorf("%s is not a built-in rule", id)
			continue
		}
		clean := 0
		for _, tc := range set[i].Tests {
			notAssessed, err := ruletest.NewCase(rulesDir, set[i], tc).ExpectsNotAssessed()
			if err != nil {
				t.Errorf("%s/%s: %v", id, tc.Case, err)
				continue
			}
			if tc.Kind == ruletest.KindTrueNegative && !notAssessed {
				clean++
			}
		}
		if clean < ruletest.MinCases {
			t.Errorf("%s has %d true-negative cases that assess the rule, want at least %d", id, clean, ruletest.MinCases)
		}
	}
}
