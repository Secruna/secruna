// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"encoding/json"
	"sync"
	"testing"
)

func rootsNodes() []Node {
	return []Node{
		{
			Kind: "mcp_server", Unit: "user", File: "~/.claude.json", Scope: ScopeUser, Client: "claude",
			Fields: []Member{{Key: "name", Value: NewString("acme", "name", Loc{Line: 3})}},
		},
		{
			Kind: "hook", Unit: "user", File: "~/.claude/settings.json", Scope: ScopeUser, Client: "claude",
			AlsoReadBy: []string{"cursor"}, Fields: []Member{{Key: "command", Value: NewString("make lint", "command", Loc{})}},
		},
	}
}

func rootJSON(t *testing.T, v Value) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRootsMatchNodeRoot: a cached root is the node's Root, on first and
// later use, from concurrent callers.
func TestRootsMatchNodeRoot(t *testing.T) {
	nodes := rootsNodes()
	r := NewRoots(nodes)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range nodes {
				if got, want := rootJSON(t, r.Root(nodes, i)), rootJSON(t, nodes[i].Root()); got != want {
					t.Errorf("node %d: cached root %s, want %s", i, got, want)
				}
			}
		})
	}
	wg.Wait()
}

// TestRootsOtherSliceIsNotCached: a cache answers only for the slice it was
// made for; any other slice gets its own nodes' roots, never a stale one.
func TestRootsOtherSliceIsNotCached(t *testing.T) {
	nodes := rootsNodes()
	r := NewRoots(nodes)
	_ = r.Root(nodes, 0)
	other := rootsNodes()
	other[0].Fields = []Member{{Key: "name", Value: NewString("changed", "name", Loc{})}}
	if got, want := rootJSON(t, r.Root(other, 0)), rootJSON(t, other[0].Root()); got != want {
		t.Fatalf("root of another slice %s, want %s", got, want)
	}
	if got, want := rootJSON(t, r.Root(other[:1], 0)), rootJSON(t, other[0].Root()); got != want {
		t.Fatalf("root of a shorter slice %s, want %s", got, want)
	}
	var none *Roots
	if got, want := rootJSON(t, none.Root(nodes, 1)), rootJSON(t, nodes[1].Root()); got != want {
		t.Fatalf("root without a cache %s, want %s", got, want)
	}
}
