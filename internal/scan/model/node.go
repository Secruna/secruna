// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

// Scope is the configuration scope of a node's file.
type Scope string

// The scopes of scan-engine §3.4.
const (
	ScopeProject Scope = "project"
	ScopeLocal   Scope = "local"
	ScopeUser    Scope = "user"
	ScopeManaged Scope = "managed"
)

// Node is one record of the normalised model (scan-engine §3.4): the
// common fields of every node and the fields of its kind, in document order.
type Node struct {
	// Kind is the node kind (mcp_server, hook, step, …).
	Kind string
	// Unit is the id of the unit the node belongs to.
	Unit string
	// File is the unit-relative or logical user path of the source file.
	File string
	// Scope is project, local, user or managed.
	Scope Scope
	// Client is the client that reads the file.
	Client string
	// GitTracked is a boolean or Unknown; the zero Value is Unknown.
	GitTracked Value
	// AlsoReadBy lists the other clients that load the file.
	AlsoReadBy []string
	// PrivacyRestricted is true for files of which only kept keys are modelled.
	PrivacyRestricted bool
	// Fields are the fields of the kind, in document order.
	Fields []Member
}

// Root returns the node as one map value: the common fields under their
// names (kind, unit, file, scope, client, git_tracked, also_read_by,
// privacy_restricted) followed by the kind's fields. Common fields cannot
// be overridden, except unit.kind: scan-engine §3.4 assigns that field
// the discovery meaning repository|user. Index still uses Node.Kind.
// Every common string passes through secrets.Detect (producer rule 4), so a
// unit id or path built from a URL with credentials holds a probe.
func (n Node) Root() Value {
	var none Loc
	also := make([]Value, len(n.AlsoReadBy))
	for i, c := range n.AlsoReadBy {
		also[i] = NewString(c, "", none)
	}
	members := []Member{
		{Key: "kind", Value: NewString(n.Kind, "kind", none)},
		{Key: "unit", Value: NewString(n.Unit, "unit", none)},
		{Key: "file", Value: NewString(n.File, "file", none)},
		{Key: "scope", Value: NewString(string(n.Scope), "scope", none)},
		{Key: "client", Value: NewString(n.Client, "client", none)},
		{Key: "git_tracked", Value: n.GitTracked},
		{Key: "also_read_by", Value: NewList(also, none)},
		{Key: "privacy_restricted", Value: NewBool(n.PrivacyRestricted, none)},
	}
	for _, mb := range n.Fields {
		switch mb.Key {
		case "kind":
			if n.Kind != "unit" {
				continue
			}
		case "unit", "file", "scope", "client", "git_tracked", "also_read_by", "privacy_restricted":
			continue
		}
		members = append(members, mb)
	}
	return NewMap(members, none)
}

// Resolve resolves a JSON pointer with wildcards against the node's Root.
func (n Node) Resolve(pointer string) (Resolution, error) {
	return Resolve(n.Root(), pointer)
}
