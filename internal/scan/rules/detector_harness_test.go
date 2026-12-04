// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestEchoDetectorHarness: the trivial test-only detector that proves the
// mechanism passes the determinism harness like every detector, on nodes of
// two kinds, so that the shuffled run changes their interleaving.
func TestEchoDetectorHarness(t *testing.T) {
	node := func(kind, file, name string) model.Node {
		return model.Node{Kind: kind, Unit: "u1", File: file, Fields: []model.Member{
			{Key: "name", Value: model.NewString(name, "name", model.Loc{})},
		}}
	}
	in := rules.DetectInput{Unit: "u1", Nodes: model.NewIndex(
		node("mcp_server", "b.json", "b"), node("hook", "h.json", "h"),
		node("mcp_server", "a.json", "a"), node("hook", "g.json", "g"),
	)}
	out := dettest.Run(t, rules.EchoDetector{}, in)
	var got []string
	for _, h := range out.Hits {
		got = append(got, h.Location.Path)
	}
	if len(got) != 2 || got[0] != "a.json" || got[1] != "b.json" || out.Hits[0].Subject != 2 {
		t.Errorf("hits = %+v; want a.json (subject 2), b.json", out.Hits)
	}
}
