// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"slices"
	"sort"
)

// Index holds the nodes of a model in model order (the order in which the
// producers added them) and gives the nodes of one kind in that order.
type Index struct {
	nodes  []Node
	byKind map[string][]int
}

// NewIndex returns an index of nodes in the given order.
func NewIndex(nodes ...Node) *Index {
	ix := &Index{byKind: map[string][]int{}}
	for _, n := range nodes {
		ix.Add(n)
	}
	return ix
}

// Add appends n at the end of model order.
func (ix *Index) Add(n Node) {
	ix.byKind[n.Kind] = append(ix.byKind[n.Kind], len(ix.nodes))
	ix.nodes = append(ix.nodes, n)
}

// Nodes returns a copy of every node in model order.
func (ix *Index) Nodes() []Node { return slices.Clone(ix.nodes) }

// ByKind returns a copy of the nodes of kind in model order.
func (ix *Index) ByKind(kind string) []Node {
	idx := ix.byKind[kind]
	out := make([]Node, len(idx))
	for i, j := range idx {
		out[i] = ix.nodes[j]
	}
	return out
}

// Kinds returns the kinds present, in lexical order.
func (ix *Index) Kinds() []string {
	out := make([]string, 0, len(ix.byKind))
	for k := range ix.byKind {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
