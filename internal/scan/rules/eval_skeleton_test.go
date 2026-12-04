// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

func TestSCN501RealSkeleton(t *testing.T) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(r *rules.Rule) bool { return r.ID == "SCN-501" })
	if i < 0 {
		t.Fatal("SCN-501 is missing")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("../../../testdata/fixtures/skeleton/" + name + "/dot-mcp.json")
		if err != nil {
			t.Fatal(err)
		}
		return []byte(strings.ReplaceAll(string(b), "{{secret:github_token:1}}", "gh"+"p_"+"0123456789abcdefghij"+"ABCDEFGHIJKLMNOP"))
	}
	build := func(data []byte) rules.Unit {
		p := parse.ModelClaudeMCP(context.Background(), parse.Input{Unit: "local/acme", Path: ".mcp.json", Data: data}, mcpid.Context{Home: "/home/alice", Workspace: "/work/acme"})
		u := rules.Unit{Nodes: p.Nodes}
		for _, f := range p.Unparsed {
			u.Unparsed = append(u.Unparsed, rules.UnparsedFile{Path: f.Path, Kinds: f.Kinds})
		}
		return u
	}
	u := build(read("mcp-claude"))
	res := rules.Evaluate(all[i], u)
	if res.Outcome != rules.OutcomeMatch || len(res.Hits) != 1 || res.Hits[0].Pointer != "/env/GITHUB_TOKEN" {
		t.Fatalf("skeleton: outcome %v, hits %d", res.Outcome, len(res.Hits))
	}
	name, _ := res.Hits[0].Node.Root().Get("name")
	if s, _ := name.Str(); s != "tracker" {
		t.Errorf("matched server %q", s)
	}
	foundReference := false
	for _, n := range u.Nodes {
		v, _ := n.Root().Get("name")
		if s, _ := v.Str(); s == "files" {
			foundReference = true
			r := rules.Evaluate(all[i], rules.Unit{Nodes: []model.Node{n}})
			if r.Outcome != rules.OutcomeNoMatch || len(r.Hits) != 0 {
				t.Errorf("reference: outcome %v, hits %d", r.Outcome, len(r.Hits))
			}
		}
	}
	if !foundReference {
		t.Fatal("reference server is missing")
	}
	broken := rules.Evaluate(all[i], build(read("mcp-claude-unparsable")))
	if broken.Outcome != rules.OutcomeNotAssessed || len(broken.NotAssessed) != 1 || broken.NotAssessed[0] != (rules.NotAssessed{Path: ".mcp.json", Reason: "input_unparsed"}) {
		t.Errorf("unparsed: outcome %v, records %v", broken.Outcome, broken.NotAssessed)
	}
}
