// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// unlistedKey is the key of the decision for MCP servers that the registry does not list. It
// folds with the per-kind defaults (A.2.1).
const unlistedKey = "mcp.unlisted"

// table holds the folded defaults of one layer prefix, by key: shell.read, net_fetch,
// mcp.unlisted and so on.
type table struct{ interactive, unattended map[string]Decision }

// DefaultDecision is the result of Default(action, L) (A.4.3, A.4.4).
type DefaultDecision struct {
	Then  Then
	Key   string   // the default that decided: shell.read, mcp.unlisted, mcp.<server>.<key>
	Rule  string   // default/<key>, or <layer>/registry.<server>.<key> for a blocked entry
	Final bool     // Rule is the implicit final rule of a blocked registry entry
	Layer Layer    // the layer of that implicit rule
	Notes []string // compile notes: identity_mismatch
}

// strictness is the strictness order of A.3.1 (PR-28). A decision that is none of the three
// words counts as blocked.
func strictness(t Then) int {
	switch {
	case t.Decision == DecisionAuto:
		return 0
	case t.Decision != DecisionAsk:
		return 4
	case t.Ask.Approvers == "":
		return 1
	case t.Ask.TwoPerson:
		return 3
	}

	return 2
}

// productDefaults are the values of A.4.3 that apply when no layer sets a key.
func productDefaults() map[string]Decision {
	return map[string]Decision{
		"shell.read": DecisionAuto, "shell.local": DecisionAuto, "shell.publish": DecisionAsk,
		"shell.outbound": DecisionBlocked, "shell.unknown": DecisionAsk,
		"file_read.in_workspace": DecisionAuto, "file_read.elsewhere": DecisionAsk,
		"file_write.in_workspace": DecisionAuto, "file_write.elsewhere": DecisionAsk,
		"net_fetch": DecisionAsk, "subagent": DecisionAuto, "other": DecisionAsk,
		unlistedKey: DecisionAsk,
	}
}

// defaultValues lists by key what a defaults block and a value for unlisted servers set. A
// value that is none of the three words is blocked.
func defaultValues(d *Defaults, unlisted Decision) map[string]Decision {
	out := map[string]Decision{unlistedKey: unlisted}

	if d != nil {
		out["net_fetch"], out["subagent"], out["other"] = d.NetFetch, d.Subagent, d.Other

		if s := d.Shell; s != nil {
			out["shell.read"], out["shell.local"], out["shell.publish"] = s.Read, s.Local, s.Publish
			out["shell.outbound"], out["shell.unknown"] = s.Outbound, s.Unknown
		}

		if f := d.FileRead; f != nil {
			out["file_read.in_workspace"], out["file_read.elsewhere"] = f.InWorkspace, f.Elsewhere
		}

		if f := d.FileWrite; f != nil {
			out["file_write.in_workspace"], out["file_write.elsewhere"] = f.InWorkspace, f.Elsewhere
		}
	}

	for key, v := range out {
		switch v {
		case "":
			delete(out, key)
		case DecisionAuto, DecisionAsk, DecisionBlocked:
		default:
			out[key] = DecisionBlocked
		}
	}

	return out
}

// foldDefaults computes the folds of A.4.3 for every layer prefix, because Default(action, L)
// needs the fold over the layers at or above L. Only the fold over all layers reports.
func (m *merger) foldDefaults() {
	for n := range m.e.defaults {
		interactive := m.fold(productDefaults(), n, "", "the product defaults")
		m.e.defaults[n] = table{interactive: interactive, unattended: m.fold(interactive, n, "unattended.", "the interactive defaults")}
	}
}

// fold runs one fold over the layers of rank below n: the top layer's value replaces the
// start value unless the top layer is team or repo (SEC-34), and the value of any other document replaces the current value only when it
// is at least as strict; otherwise it is ignored and reported as POL-E025. prefix is empty
// for the interactive keys and "unattended." for the keys under unattended, which start from
// the effective interactive values.
func (m *merger) fold(start map[string]Decision, n int, prefix, startBy string) map[string]Decision {
	cur, by, topSet := maps.Clone(start), map[string]string{}, map[string]bool{}

	for i, l := range m.e.Layers {
		if rank(l.Layer) >= n {
			break
		}

		var values map[string]Decision

		switch d := l.Doc; {
		case prefix == "" && d.MCP != nil:
			values = defaultValues(d.Defaults, d.MCP.Unlisted)
		case prefix == "":
			values = defaultValues(d.Defaults, "")
		case d.Unattended != nil && d.Unattended.MCP != nil:
			values = defaultValues(d.Unattended.Defaults, d.Unattended.MCP.Unlisted)
		case d.Unattended != nil:
			values = defaultValues(d.Unattended.Defaults, "")
		}

		for _, key := range slices.Sorted(maps.Keys(values)) {
			v, top := values[key], l.Layer == m.e.relaxer

			switch {
			case top && !topSet[key], strictness(Then{Decision: v}) >= strictness(Then{Decision: cur[key]}):
				cur[key], by[key] = v, m.by(i)
			case n == ranks:
				name := prefix + "defaults." + key
				if key == unlistedKey {
					name = prefix + key
				}

				m.report(i, CodeLooser, pointer(name),
					fmt.Sprintf("%s: %s is less strict than %s set by %s", name, v, cur[key], cmp.Or(by[key], startBy)))
			}

			topSet[key] = topSet[key] || top
		}
	}

	return cur
}

// Default returns Default(action, L) of A.4.3: the default decision for a, folded over the
// layers at or above l; for an MCP call it is the registry resolution of A.4.4. A session
// that is not interactive takes the unattended fold. builtin gives the workspace scope for
// in_workspace; without it every path is elsewhere. The transform of an unattended ask into
// blocked belongs to the evaluation. Default never returns an empty decision: without an
// action, or for a key without a value, it is blocked. An unknown layer means all layers.
func (e *Effective) Default(a *action.Action, l Layer, builtin *action.Scopes) DefaultDecision {
	if rank(l) < 0 {
		l = LayerUser
	}

	return e.defaultAt(a, rank(l)+1, builtin)
}

// DefaultAbove is Default over the layers strictly above l: the floor of step 5 of A.5.3.
func (e *Effective) DefaultAbove(a *action.Action, l Layer, builtin *action.Scopes) DefaultDecision {
	if rank(l) < 0 {
		return e.defaultAt(a, ranks, builtin)
	}

	return e.defaultAt(a, rank(l), builtin)
}

// defaultAt is Default over the layers of rank below n.
func (e *Effective) defaultAt(a *action.Action, n int, builtin *action.Scopes) DefaultDecision {
	if a == nil {
		return DefaultDecision{Then: Then{Decision: DecisionBlocked}, Key: "other", Rule: "default/other"}
	}

	values := func(p int) map[string]Decision {
		if a.Session.Mode != "interactive" {
			return e.defaults[p].unattended
		}

		return e.defaults[p].interactive
	}

	if a.Kind == "mcp_call" {
		return e.resolve(a.MCP, n, func(p int) Decision { return values(p)[unlistedKey] })
	}

	key := defaultKey(a, builtin)

	return plainDefault(key, values(n)[key])
}

// plainDefault is the decision of a default key; a missing value is blocked.
func plainDefault(key string, d Decision) DefaultDecision {
	if d == "" {
		d = DecisionBlocked
	}

	return DefaultDecision{Then: Then{Decision: d}, Key: key, Rule: "default/" + key}
}

// defaultKey names the per-kind default of an action that is not an MCP call (A.4.3).
// in_workspace applies when the action has at least one path and all its paths are in the
// workspace. A shell class or a kind that the defaults do not name is unknown or other.
func defaultKey(a *action.Action, builtin *action.Scopes) string {
	switch a.Kind {
	case "shell":
		if a.Shell != nil && slices.Contains([]string{"read", "local", "publish", "outbound"}, a.Shell.Class) {
			return "shell." + a.Shell.Class
		}

		return "shell.unknown"
	case "file_read", "file_write":
		outside := func(p schema.PathRef) bool { return !builtin.InScope(p.Path, action.ScopeWorkspace) }
		if len(a.Paths) > 0 && !a.PathsUnresolved && !slices.ContainsFunc(a.Paths, outside) {
			return a.Kind + ".in_workspace"
		}

		return a.Kind + ".elsewhere"
	case "net_fetch", "subagent":
		return a.Kind
	}

	return "other"
}
