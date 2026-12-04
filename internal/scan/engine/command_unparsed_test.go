// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
)

// Subject filters use equality, not globs (scan-engine §4.3). Existing
// command failures must survive runRule even outside a subject's file filter.
func TestCommandUnparsedFileFilter(t *testing.T) {
	for _, tc := range []struct {
		name, kind, filter string
		want               bool
	}{
		{"command inside", parse.KindCommand, `".mcp.json"`, true},
		{"command outside", parse.KindCommand, `"other.json"`, true},
		{"mcp no filter", parse.KindMCPServer, "", true},
		{"mcp inside", parse.KindMCPServer, `".mcp.json"`, true},
		{"mcp list", parse.KindMCPServer, `["other.json",".mcp.json"]`, true},
		{"mcp outside", parse.KindMCPServer, `"other.json"`, false},
		{"mcp literal glob", parse.KindMCPServer, `"*.json"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := commandUnparsedRule(t)
			if tc.filter != "" {
				r.Match.Subject.Filter["file"] = json.RawMessage(tc.filter)
			}
			u := rules.Unit{Unparsed: []rules.UnparsedFile{{Path: ".mcp.json", Kinds: []string{tc.kind}}}}
			before, err := json.Marshal(u.Unparsed)
			if err != nil {
				t.Fatal(err)
			}
			findings, na, err := runRule(t.Context(), r, "local/acme", u)
			if err != nil || len(findings) != 0 {
				t.Fatalf("findings=%d err=%v", len(findings), err)
			}
			var want []schema.NotAssessed
			if tc.want {
				want = []schema.NotAssessed{{RuleID: "SCN-701", Unit: "local/acme", Path: ".mcp.json", Reason: "input_unparsed"}}
			}
			if diff := cmp.Diff(want, na); diff != "" {
				t.Errorf("not assessed (-want +got): %s", diff)
			}
			after, err := json.Marshal(u.Unparsed)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("shared unparsed input mutated: %s", diff)
			}
		})
	}
}

func commandUnparsedRule(t *testing.T) *rules.Rule {
	t.Helper()
	rs, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.ID == "SCN-701" {
			return r
		}
	}
	t.Fatal("SCN-701 missing")
	return nil
}

// Inject a read failure at the production modelling boundary; no host
// permissions, credentials or commands are involved.
func TestCommandUnparsedMCPProduction(t *testing.T) {
	for _, state := range []string{"unread", "malformed"} {
		t.Run(state, func(t *testing.T) {
			file := parityFile(".mcp.json", "claude-code", "json", "{", parse.KindMCPServer)
			if state == "unread" {
				file.Unread, file.Content = true, nil
			}
			pool := newPool()
			defer pool.close()
			u, err := modelUnit(t.Context(), parse.UnitInput{ID: "local/acme", Kind: "repository"}, []walked{file}, mcpid.Context{}, parse.TrustEnv{}, nil, &Result{}, pool)
			if err != nil {
				t.Fatal(err)
			}
			findings, na, err := runRule(t.Context(), commandUnparsedRule(t), "local/acme", u)
			if err != nil || len(findings) != 0 {
				t.Fatalf("findings=%d err=%v", len(findings), err)
			}
			want := []schema.NotAssessed{{RuleID: "SCN-701", Unit: "local/acme", Path: ".mcp.json", Reason: "input_unparsed"}}
			if diff := cmp.Diff(want, na); diff != "" {
				t.Errorf("not assessed (-want +got): %s", diff)
			}
		})
	}
	// A known empty command set is distinct from refused input.
	u := rules.Unit{Nodes: []model.Node{}}
	findings, na, err := runRule(t.Context(), commandUnparsedRule(t), "local/acme", u)
	if err != nil || len(findings) != 0 || len(na) != 0 {
		t.Fatalf("empty: findings=%d not assessed=%v err=%v", len(findings), na, err)
	}
}
