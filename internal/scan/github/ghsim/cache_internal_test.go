// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ghsim

import (
	"testing"
	"time"
)

// TestTreeCacheKeepsSeveralRepositories: requests that alternate between
// repositories build each tree once, and the cache stays bounded.
func TestTreeCacheKeepsSeveralRepositories(t *testing.T) {
	t.Parallel()

	cfg := Bench300(1, nil, NewClock(time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)))
	cfg.MaxEntries = 60

	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	built := map[*repo]*node{}

	for range 3 {
		for _, rp := range s.repos[:maxTrees] {
			nodes := s.treeOf(rp)
			if first, ok := built[rp]; ok && first != &nodes[0] {
				t.Fatalf("the tree of %s was built again", rp.Name)
			}

			built[rp] = &nodes[0]
		}
	}

	s.treeOf(s.repos[0]) // now the most recently used
	s.treeOf(s.repos[maxTrees])

	if len(s.trees) != maxTrees {
		t.Errorf("the cache holds %d trees, want %d", len(s.trees), maxTrees)
	}

	if &s.treeOf(s.repos[0])[0] != built[s.repos[0]] {
		t.Error("the most recently used tree was dropped")
	}

	if &s.treeOf(s.repos[1])[0] == built[s.repos[1]] {
		t.Error("the least recently used tree was kept beyond the bound")
	}
}
