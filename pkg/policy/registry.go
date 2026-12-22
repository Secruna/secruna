// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"maps"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// server is one entry of the MCP registry merged over a layer prefix (A.4.4).
type server struct {
	identity string           // the launch_id pin of the highest layer that pins
	pinnedBy string           // that layer, for messages
	values   map[string]entry // "default" and "tools.<key>" to the strictest value
}

// entry is a decision of the registry with the layer that wrote it.
type entry struct {
	then      Then
	layer     Layer
	qualifier string
}

// mergeRegistry merges mcp.servers per server name (A.4.4) and keeps the result for every
// layer prefix. The pin of the highest layer is used; a different pin below it is POL-E026
// and a lower layer may add a pin where none exists. The default and every tools key take
// the strictest value across layers; a less strict value below is ignored and reported as
// POL-E026. The floors of a server that a lower layer lists first are applied by resolve.
func (m *merger) mergeRegistry() {
	reg := map[string]server{}
	m.e.registry[0] = reg

	for i, l := range m.e.Layers {
		reg = maps.Clone(reg)

		if l.Doc.MCP != nil {
			for _, name := range slices.Sorted(maps.Keys(l.Doc.MCP.Servers)) {
				reg[name] = m.mergeServer(i, name, reg[name], l.Doc.MCP.Servers[name])
			}
		}

		for n := rank(l.Layer) + 1; n <= ranks; n++ {
			m.e.registry[n] = reg
		}
	}

	for n := 1; n <= ranks; n++ {
		if m.e.registry[n] == nil {
			m.e.registry[n] = m.e.registry[n-1]
		}
	}
}

// mergeServer merges the entry of one server in layer i into what the layers above set.
func (m *merger) mergeServer(i int, name string, s server, in MCPServer) server {
	l, at, label := m.e.Layers[i], "/mcp/servers/"+token(name), "mcp.servers."+clean(name)+": "
	s.values = maps.Clone(s.values)

	if s.values == nil {
		s.values = map[string]entry{}
	}

	switch {
	case in.Identity == "" || in.Identity == s.identity:
	case s.identity == "":
		s.identity, s.pinnedBy = in.Identity, m.by(i)
	default:
		m.report(i, CodeRegistry, at+"/identity", label+"identity differs from the pin set by "+s.pinnedBy)
	}

	values, pointers := map[string]Then{}, map[string]string{"default": at + "/default"}
	if in.Default != nil {
		values["default"] = *in.Default
	}

	for key, then := range in.Tools {
		values["tools."+key], pointers["tools."+key] = then, at+"/tools/"+token(key)
	}

	for _, key := range slices.Sorted(maps.Keys(values)) {
		then := values[key]
		if then.Decision != DecisionAuto && then.Decision != DecisionAsk {
			then = Then{Decision: DecisionBlocked}
		}

		if l.Layer == LayerTeam || l.Layer == LayerRepo {
			m.noSkip(i, &then, pointers[key])
		}

		switch old, had := s.values[key]; {
		case !had || strictness(then) > strictness(old.then):
			s.values[key] = entry{then: then, layer: l.Layer, qualifier: l.Qualifier}
		case strictness(then) < strictness(old.then):
			m.report(i, CodeRegistry, pointers[key],
				label+clean(key)+" is less strict than the decision of "+strings.TrimSuffix(old.qualifier, "/"))
		}
	}

	return s
}

// resolve is Default for an MCP call over the layers of rank below n. It resolves the call
// against the registry of every layer prefix from the top layer down and takes the strictest
// result; among equals the implicit final rule of a blocked entry, then the higher layer. The
// identity_mismatch note is the one of the result taken. A lower layer can therefore add servers, pins
// and stricter decisions, and nothing it writes loosens what the layers above it decide: a
// server that a layer below the top lists first is floored by the mcp.unlisted value
// effective above that layer (A.4.4, A.6). A team or repository top layer is floored by the
// product default, because it never relaxes (SEC-34).
func (e *Effective) resolve(call *schema.ActionMCP, n int, unlisted func(p int) Decision) DefaultDecision {
	var best DefaultDecision

	for p := min(rank(e.relaxer)+1, n); p <= n; p++ {
		d := e.resolveAt(call, p, unlisted(p))

		switch s, b := strictness(d.Then), strictness(best.Then); {
		case best.Rule == "", s > b, s == b && d.Final && !best.Final:
			best = d
		}
	}

	return best
}

// isGlob reports whether a tools key contains a character of the glob syntax (general rule 3);
// such a key is never the exact entry of a tool.
func isGlob(key string) bool { return strings.ContainsAny(key, `*?[]{}\`) }

// resolveAt runs the resolution steps of A.4.4 against the registry of one layer prefix:
// (1) the server by exact name, otherwise mcp.unlisted; (2) a pin that differs from the
// identity of the call, or a call without identity, is unlisted with identity_mismatch;
// (3) the tools key equal to the tool name and free of glob characters, otherwise the
// strictest of the matching globs, otherwise the server default, otherwise mcp.unlisted. An
// entry that resolves to blocked is the implicit final rule <layer>/registry.<server>.<key>
// of the layer that wrote it.
func (e *Effective) resolveAt(call *schema.ActionMCP, p int, unlisted Decision) DefaultDecision {
	fallback := plainDefault(unlistedKey, unlisted)
	if call == nil {
		return fallback
	}

	s, listed := e.registry[p][call.Server]
	if !listed {
		return fallback
	}

	if s.identity != "" && s.identity != call.ServerIdentity {
		fallback.Notes = []string{"identity_mismatch"}

		return fallback
	}

	key := "tools." + call.Tool
	_, exact := s.values[key]
	exact = exact && !isGlob(call.Tool)
	found := exact

	for _, k := range slices.Sorted(maps.Keys(s.values)) {
		if exact {
			break
		}

		glob, tool := strings.CutPrefix(k, "tools.")
		if tool && anyGlob([]string{glob}, call.Tool, true) && (!found || strictness(s.values[k].then) > strictness(s.values[key].then)) {
			key, found = k, true
		}
	}

	if !found {
		key = "default"
		if _, found = s.values[key]; !found {
			return fallback
		}
	}

	v, name := s.values[key], call.Server+"."+strings.TrimPrefix(key, "tools.")
	d := DefaultDecision{Then: v.then, Key: "mcp." + name, Rule: "default/mcp." + name}

	if v.then.Decision == DecisionBlocked {
		d.Rule, d.Final, d.Layer = v.qualifier+"registry."+name, true, v.layer
	}

	return d
}
