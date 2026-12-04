// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strconv"
	"strings"
)

// Kind is the JSON type of a tree node.
type Kind uint8

// The node kinds.
const (
	KindNull Kind = iota
	KindBool
	KindNumber
	KindString
	KindArray
	KindObject
)

// Position is a 1-based line and a 1-based column counted in Unicode code
// points, after the BOM is removed (scan-engine §3.1).
type Position struct {
	Line   int
	Column int
}

// Tree is the positioned parse tree of one file. It does not depend on the
// parser backend, so that the backend can be replaced without changing it.
type Tree struct {
	Root *Node
}

// Node is one value. Offsets are bytes into the file after the BOM is
// removed; EndOffset and End point just past the value (SARIF endColumn).
type Node struct {
	Kind        Kind
	Pointer     string // JSON pointer, RFC 6901
	StartOffset int
	EndOffset   int
	Start       Position
	End         Position

	String    string // KindString: the decoded value, cut to MaxStringBytes when Truncated
	Truncated bool
	Number    string // KindNumber: the literal as written
	Bool      bool   // KindBool

	Members  []Member // KindObject, in source order, duplicates kept
	Elements []*Node  // KindArray
}

// Member is one object member with the position of its name.
type Member struct {
	Name            string
	NameStartOffset int
	NameEndOffset   int
	NameStart       Position
	NameEnd         Position
	Value           *Node
}

// Get returns the value of the last member with the name, which is the one the
// model uses (scan-engine §3.1 parser rule 1), or nil.
func (n *Node) Get(name string) *Node {
	if n == nil || n.Kind != KindObject {
		return nil
	}
	for i := len(n.Members) - 1; i >= 0; i-- {
		if n.Members[i].Name == name {
			return n.Members[i].Value
		}
	}
	return nil
}

// Lookup resolves a JSON pointer against the tree, or returns nil.
func (t *Tree) Lookup(pointer string) *Node {
	if t == nil || t.Root == nil {
		return nil
	}
	n := t.Root
	if pointer == "" {
		return n
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil
	}
	for _, tok := range strings.Split(pointer[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch n.Kind {
		case KindObject:
			n = n.Get(tok)
		case KindArray:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(n.Elements) || strconv.Itoa(i) != tok {
				return nil
			}
			n = n.Elements[i]
		case KindNull, KindBool, KindNumber, KindString:
			return nil
		default:
			return nil
		}
		if n == nil {
			return nil
		}
	}
	return n
}

// pointerToken escapes one reference token of a JSON pointer.
func pointerToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
