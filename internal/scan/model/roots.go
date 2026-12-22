// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import "sync"

// Roots memoises Node.Root for the nodes of one slice, so that the rules of a
// unit build each node's root once instead of once per rule. Values are
// immutable, so callers share one root. The nodes must not change while the
// cache is in use. Roots is safe for concurrent use; a nil *Roots caches
// nothing.
type Roots struct {
	nodes []Node
	once  []sync.Once
	vals  []Value
}

// NewRoots returns an empty cache for nodes.
func NewRoots(nodes []Node) *Roots {
	return &Roots{nodes: nodes, once: make([]sync.Once, len(nodes)), vals: make([]Value, len(nodes))}
}

// Root returns nodes[i].Root(). The cache answers only when nodes is the
// slice it was made for; any other slice gets a fresh root.
func (r *Roots) Root(nodes []Node, i int) Value {
	if r == nil || len(nodes) == 0 || len(nodes) != len(r.nodes) || &nodes[0] != &r.nodes[0] {
		return nodes[i].Root()
	}
	r.once[i].Do(func() { r.vals[i] = nodes[i].Root() })
	return r.vals[i]
}
