// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gen

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"
)

// TestPolicy: the generated policy has the numbers it was asked for and the rule mix of
// guard-runtime §20.1 item 1, and equal numbers give equal bytes (NFR-0.10).
func TestPolicy(t *testing.T) {
	text := Policy(200, 20, 50)
	if !bytes.Equal(text, Policy(200, 20, 50)) {
		t.Fatal("two runs with the same numbers give different bytes")
	}

	var doc struct {
		Scopes map[string][]string `json:"scopes"`
		Hosts  map[string][]string `json:"hosts"`
		MCP    struct {
			Servers map[string]any `json:"servers"`
		} `json:"mcp"`
		Rules []struct {
			ID   string         `json:"id"`
			When map[string]any `json:"when"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(text, &doc); err != nil {
		t.Fatalf("the policy is not JSON: %v", err)
	}

	got := map[string]int{"scopes": len(doc.Scopes), "host sets": len(doc.Hosts), "servers": len(doc.MCP.Servers), "rules": len(doc.Rules)}
	ids := map[string]bool{}

	for _, r := range doc.Rules {
		ids[r.ID] = true
		family := "shell class or program"

		for key, name := range map[string]string{
			"path_in": "path", "path_any_in": "path", "path_glob": "path", "path_not_in": "path", "mcp": "mcp",
			"host_in": "host", "host_not_in": "host", "args_match": "args_match", "command_regex": "command_regex",
		} {
			if _, has := r.When[key]; has {
				family = name
			}
		}

		got[family]++
	}

	want := map[string]int{
		"scopes": 20, "host sets": HostSets, "servers": 50, "rules": 200,
		"shell class or program": 80, "path": 40, "mcp": 30, "host": 20, "args_match": 20, "command_regex": 10,
	}
	if !maps.Equal(got, want) || len(ids) != 200 {
		t.Errorf("Policy(200, 20, 50): %d rule ids, counts %v; want 200 and %v", len(ids), got, want)
	}

	if bytes.Equal(text, Policy(200, 20, 49)) || len(Policy(0, 0, 0)) == 0 {
		t.Error("the numbers do not show in the text, or no rules gives no document")
	}
}
