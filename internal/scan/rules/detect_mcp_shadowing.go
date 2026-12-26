// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// MCPShadowing compares whole MCP launch definitions across client scopes (§4.9).
type MCPShadowing struct{}

// Name implements Detector.
func (MCPShadowing) Name() string { return "mcp_shadowing" }

// Version implements Detector.
func (MCPShadowing) Version() int { return 3 }

// Kinds implements Detector.
func (MCPShadowing) Kinds() []string { return []string{"mcp_server"} }

// CheckParams implements Detector.
func (MCPShadowing) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: mcp_shadowing accepts no params")
	}
	return nil
}

type shadowDefinition struct {
	node                  model.Node
	root                  model.Value // node.Root(), built once
	index                 int
	name, launch, project string
	location              Location
	unmatched             bool // local entry that may name the workspace under another spelling
}

// maxShadowRelated is the cap of related locations of §4.8; the evidence
// lists the winner and the same definitions.
const maxShadowRelated = 10

// cleanProject normalises a project path for comparison: forward slashes,
// no trailing slash, no dot segments.
func cleanProject(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}

// projectMatch reports whether the project key of a local entry names the
// workspace (same), or may name it under another spelling (maybe): no
// workspace is known, or the last elements agree ignoring case (case on a
// case-insensitive file system, a symlinked or resolved parent).
func projectMatch(project, workspace string) (same, maybe bool) {
	if workspace == "" {
		return false, true
	}
	p, w := cleanProject(project), cleanProject(workspace)
	return p == w, strings.EqualFold(path.Base(p), path.Base(w))
}

func sourceOrder(a, b shadowDefinition) int {
	return cmp.Or(strings.Compare(a.location.Path, b.location.Path), cmp.Compare(a.location.Line, b.location.Line), strings.Compare(a.location.Pointer, b.location.Pointer), cmp.Compare(a.index, b.index))
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func shadowString(n model.Node, key string) string { return rootString(n.Root(), key) }

func rootString(root model.Value, key string) string {
	v, _ := root.Get(key)
	s, _ := v.Str()
	return s
}

func shadowRank(s model.Scope) int {
	return map[model.Scope]int{model.ScopeUser: 1, model.ScopeProject: 2, model.ScopeLocal: 3}[s]
}

// Detect implements Detector. User units compare each projects key separately
// in both user and all scopes. Repository units include only their local entries.
func (MCPShadowing) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	scopeValue, _ := in.Facts.Get("scope")
	scope, _ := scopeValue.Str()
	if scope != "all" && scope != "repo" && scope != "user" {
		out.Unassessed = []Unassessed{{Reason: "scope_not_scanned", Detail: "scope unknown"}}
		return out, nil
	}
	// The user unit is user, or user:<label> with a unit label (§2.1).
	userUnit := scope == "user" || in.Unit == "user" || strings.HasPrefix(in.Unit, "user:")
	if !userUnit && in.UserNodes == nil {
		out.Unassessed = []Unassessed{{Reason: "scope_not_scanned", Detail: "user"}}
		return out, nil
	}
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	if in.UserNodes != nil {
		nodes = append(nodes, in.UserNodes.Nodes()...)
	}
	groups := map[string][]shadowDefinition{}
	for i, n := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		if n.Kind != "mcp_server" || n.Scope == model.ScopeManaged {
			continue
		}
		root := n.Root()
		key, project, unmatched := rootString(root, "key"), "", false
		if parts := strings.Split(key, "/"); len(parts) > 3 && parts[1] == "projects" {
			project = unescape(parts[2])
			if !userUnit {
				same, maybe := projectMatch(project, in.Workspace)
				if !same && !maybe {
					continue
				}
				unmatched = !same
			}
			// The project key can contain a private absolute path. Keep it
			// internally for grouping, but locate the output by file and line.
			if n.PrivacyRestricted || n.File == "~/.claude.json" {
				key = ""
			}
		}
		name, launch := rootString(root, "name"), rootString(root, "launch_id")
		if name == "" || n.Client == "" || shadowRank(n.Scope) == 0 || len(launch) != 30 || !strings.HasPrefix(launch, "sl1:") || strings.Trim(strings.ToLower(launch[4:]), "0123456789abcdefghjkmnpqrstvwxyz") != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: n.File, Reason: "input_unparsed", Detail: "launch_id unknown"})
			launch = ""
		}
		v, _ := root.Get("name")
		d := shadowDefinition{n, root, i, name, launch, project, Location{Path: n.File, Line: v.Loc().Line, Pointer: key}, unmatched}
		group := n.Client + "\x00" + name
		groups[group] = append(groups[group], d)
	}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		defs := groups[key]
		projects := []string{""}
		// In the user unit, the group of a project is the user entries and
		// the entries of that project, in definition order: users and
		// byProject hold their indices into defs.
		var users []int
		byProject := map[string][]int{}
		if userUnit {
			projects = nil
			for i, d := range defs {
				if d.node.Scope == model.ScopeLocal {
					projects = append(projects, d.project)
				}
				if d.node.Scope == model.ScopeUser {
					users = append(users, i)
				} else {
					byProject[d.project] = append(byProject[d.project], i)
				}
			}
			slices.Sort(projects)
			projects = slices.Compact(projects)
		}
		for _, project := range projects {
			var group []shadowDefinition
			if !userUnit {
				group = slices.Clone(defs)
			} else {
				for _, i := range slices.Sorted(slices.Values(append(slices.Clone(users), byProject[project]...))) {
					group = append(group, defs[i])
				}
			}
			if !userUnit && !slices.ContainsFunc(group, func(d shadowDefinition) bool { return d.node.Unit == in.Unit && d.node.Scope != model.ScopeUser }) {
				continue
			}
			// A local entry that may be the workspace's could win: the group
			// is not judged rather than judged without it.
			if i := slices.IndexFunc(group, func(d shadowDefinition) bool { return d.unmatched }); i >= 0 {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: group[i].node.File, Reason: "scope_not_scanned", Detail: "local project unmatched"})
				continue
			}
			if h, ok := shadowHit(group); ok {
				out.Hits = append(out.Hits, h)
			}
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason), strings.Compare(a.Detail, b.Detail))
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

func shadowHit(defs []shadowDefinition) (DetectHit, bool) {
	if len(defs) < 2 || slices.ContainsFunc(defs, func(d shadowDefinition) bool { return d.launch == "" }) {
		return DetectHit{}, false
	}
	slices.SortStableFunc(defs, func(a, b shadowDefinition) int {
		return cmp.Or(cmp.Compare(shadowRank(b.node.Scope), shadowRank(a.node.Scope)), sourceOrder(a, b))
	})
	winner := defs[0]
	if !slices.ContainsFunc(defs[1:], func(d shadowDefinition) bool { return d.node.Scope != winner.node.Scope && d.launch != winner.launch }) {
		return DetectHit{}, false
	}
	// Judged before the cut below: it sets the severity.
	projectOverUser := winner.node.Scope == model.ScopeProject && slices.ContainsFunc(defs, func(d shadowDefinition) bool { return d.node.Scope == model.ScopeUser })
	// Keep at most maxShadowRelated others, those that differ from the
	// winner first and of these the ones of another scope, and list them in
	// source order (§4.8).
	others := slices.Clone(defs[1:])
	slices.SortStableFunc(others, func(a, b shadowDefinition) int {
		return cmp.Or(
			cmp.Compare(boolRank(a.launch == winner.launch), boolRank(b.launch == winner.launch)),
			cmp.Compare(boolRank(a.node.Scope == winner.node.Scope), boolRank(b.node.Scope == winner.node.Scope)),
		)
	})
	others = others[:min(len(others), maxShadowRelated)]
	slices.SortFunc(others, sourceOrder)
	defs = append([]shadowDefinition{winner}, others...)
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	h := DetectHit{Subject: winner.index, Location: winner.location, Evidence: map[string]model.Value{
		"client": str(winner.node.Client), "name": str(winner.name), "winning_scope": str(string(winner.node.Scope)),
		"project_over_user": model.NewBool(projectOverUser, model.Loc{}),
	}}
	var evidence []model.Value
	for i, d := range defs {
		if i > 0 {
			h.Related = append(h.Related, d.location)
		}
		launcher, _ := d.root.Get("command_base")
		if (launcher.Kind() == model.KindNull || launcher.IsUnknown()) && !d.node.PrivacyRestricted && d.node.File != "~/.claude.json" {
			launcher, _ = d.root.Get("url_host")
		}
		evidence = append(evidence, model.NewMap([]model.Member{
			{Key: "scope", Value: str(string(d.node.Scope))},
			{Key: "config_path", Value: str(d.node.File)},
			{Key: "launch_id", Value: str(d.launch[:16])},
			{Key: "command_or_host", Value: launcher},
		}, model.Loc{}))
	}
	h.Evidence["definitions"] = model.NewList(evidence, model.Loc{})
	return h, true
}
