// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"fmt"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
)

// rowConflicts returns, sorted, the client and path keys under which two
// read rows of rows differ in what the engine models from the file. Both
// units keep the first row of a key (repoPatterns, scanUser), so a second
// row that differs would lose its node kinds without a record.
func rowConflicts(rows []discover.Row) []string {
	type modelled struct {
		Nodes, Keys            []string
		Format, Parser, Select string
		NameOnly, TrackedOnly  bool
		MaxBytes               int64
	}
	first := map[string]modelled{}
	var out []string
	for _, r := range rows {
		if r.NotRead != "" {
			continue
		}
		m := modelled{r.Nodes, r.Keys, r.Format, r.Parser, r.Select, r.NameOnly, r.TrackedOnly, r.MaxBytes}
		var keys []string
		if r.Base == discover.BaseRepo {
			for _, p := range discover.RepoPatterns([]discover.Row{r}) {
				keys = append(keys, "repo "+r.Client+" "+p.Path)
			}
		} else {
			for _, goos := range []string{"darwin", "linux", "windows"} {
				if p := r.Path.For(goos); p != "" {
					keys = append(keys, fmt.Sprintf("%s %s %s/%s", goos, r.Client, r.Base, p))
				}
			}
		}
		for _, k := range keys {
			prev, dup := first[k]
			if !dup {
				first[k] = m
				continue
			}
			if !cmp.Equal(prev, m) {
				out = append(out, k)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestDiscoveryRowsUnambiguous: no two read rows of one client name the same
// path with different node kinds, keys or walk settings, so keeping the
// first row of a key drops nothing the second would model.
func TestDiscoveryRowsUnambiguous(t *testing.T) {
	if got := rowConflicts(discover.Table()); len(got) > 0 {
		t.Errorf("discovery rows that share a client and path but model differently: %v", got)
	}
}

// Negative control: a second row of the same client and path with another
// node kind, or other keys, is reported; a row of another client is not.
func TestDiscoveryRowsUnambiguousNegativeControl(t *testing.T) {
	base := discover.Row{Client: "claude-code", Base: discover.BaseRepo, Path: discover.PerOS{Linux: ".mcp.json"}, Nodes: []string{"mcp_server"}}
	kinds, keys, other := base, base, base
	kinds.Nodes = []string{"mcp_server", "settings"}
	keys.Keys = []string{"mcpServers"}
	other.Client = "cursor"

	if got := rowConflicts([]discover.Row{base, kinds, keys, other}); !cmp.Equal(got, []string{"repo claude-code .mcp.json"}) {
		t.Errorf("conflicts %v, want the claude-code .mcp.json key", got)
	}
	home := discover.Row{Client: "codex", Base: discover.BaseHome, Path: discover.PerOS{Darwin: ".codex/config.toml"}, Nodes: []string{"settings"}}
	homeKinds := home
	homeKinds.Nodes = []string{"mcp_server"}
	if got := rowConflicts([]discover.Row{home, homeKinds}); !cmp.Equal(got, []string{"darwin codex ~/.codex/config.toml"}) {
		t.Errorf("conflicts %v, want the darwin codex home key", got)
	}
}
