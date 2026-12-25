// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// Lock is the pin file secruna.lock/v1 of one unit as the lock_drift
// detector reads it (scan-engine §8.7); internal/scan/baseline reads and
// writes the file. SurfaceChecked is true when introspection ran, so that
// the pinned tool hashes are compared.
type Lock struct {
	Servers        []LockServer
	SurfaceChecked bool
}

// LockServer is one pinned or current MCP server. The members are declared
// in key order, so that the encoded file has sorted keys.
type LockServer struct {
	ArtifactDigest string       `json:"artifact_digest,omitempty"`
	Client         string       `json:"client"`
	ConfigPath     string       `json:"config_path"`
	LaunchID       string       `json:"launch_id"`
	Name           string       `json:"name"`
	Note           string       `json:"note,omitempty"`
	Package        string       `json:"package,omitempty"`
	Pinned         *bool        `json:"pinned"` // nil: not applicable or unknown
	Scope          string       `json:"scope"`
	Surface        *LockSurface `json:"surface,omitempty"`
	Transport      string       `json:"transport"`
}

// LockSurface is the introspected surface of a server: its surface_hash
// ("" when not known), the day it was observed and the tool_hash of each
// tool by name.
type LockSurface struct {
	ObservedAt      string            `json:"observed_at"`
	ProtocolVersion string            `json:"protocol_version"`
	ServerName      string            `json:"server_name,omitempty"`
	ServerVersion   string            `json:"server_version,omitempty"`
	SurfaceHash     string            `json:"surface_hash"`
	Tools           map[string]string `json:"tools"`
}

// The drift kinds of --verify-lock. Every kind but DriftRemovedServer fails.
const (
	DriftNewServer       = "new_server"
	DriftIdentityChanged = "identity_changed"
	DriftPinRemoved      = "pin_removed"
	DriftSurfaceChanged  = "surface_changed"
	DriftRemovedServer   = "removed_server"
)

// LockDrift is one difference between the lock and the current servers.
// Tools are the sorted names of the tools whose tool_hash changed, was added
// or was removed (surface_changed only).
type LockDrift struct {
	Kind   string
	Client string
	Scope  string
	Name   string
	Tools  []string
}

// Fails reports whether the drift fails --verify-lock; removed_server only
// warns.
func (d LockDrift) Fails() bool { return d.Kind != DriftRemovedServer }

// Pinnable reports whether a server of scope is pinned: project and local
// scope only (user scope is not pinned in this version).
func Pinnable(scope string) bool { return scope == "project" || scope == "local" }

func lockKey(s LockServer) string { return s.Client + "\x00" + s.Scope + "\x00" + s.Name }

// CompareLock compares the pinned servers with the current ones, keyed by
// (client, scope, name), by exact launch_id and hash values only, and
// returns the drifts sorted by client, scope, name and kind. A current
// server whose launch_id is unknown ("") never matches its pin.
func CompareLock(lock Lock, current []LockServer) []LockDrift {
	pinned := map[string]LockServer{}
	for _, s := range lock.Servers {
		if Pinnable(s.Scope) {
			pinned[lockKey(s)] = s
		}
	}
	var out []LockDrift
	seen := map[string]bool{}
	for _, c := range current {
		if !Pinnable(c.Scope) {
			continue
		}
		k := lockKey(c)
		seen[k] = true
		d := LockDrift{Client: c.Client, Scope: c.Scope, Name: c.Name}
		p, ok := pinned[k]
		if !ok {
			d.Kind = DriftNewServer
			out = append(out, d)
			continue
		}
		if c.LaunchID == "" || c.LaunchID != p.LaunchID {
			d.Kind = DriftIdentityChanged
			out = append(out, d)
		}
		if p.Pinned != nil && *p.Pinned && (c.Pinned == nil || !*c.Pinned) {
			d.Kind = DriftPinRemoved
			out = append(out, d)
		}
		if lock.SurfaceChecked && p.Surface != nil {
			if tools, changed := surfaceDiff(p.Surface, c.Surface); changed {
				d.Kind, d.Tools = DriftSurfaceChanged, tools
				out = append(out, d)
			}
		}
	}
	for k, p := range pinned {
		if !seen[k] {
			out = append(out, LockDrift{Kind: DriftRemovedServer, Client: p.Client, Scope: p.Scope, Name: p.Name})
		}
	}
	slices.SortFunc(out, func(a, b LockDrift) int {
		return cmp.Or(strings.Compare(a.Client, b.Client), strings.Compare(a.Scope, b.Scope),
			strings.Compare(a.Name, b.Name), strings.Compare(a.Kind, b.Kind))
	})
	return out
}

// surfaceDiff returns the sorted names of the tools whose hash differs
// between the pinned and the current surface, or that only one of them has,
// and whether the surface changed: a tool difference, or two known surface
// hashes that differ. A current surface that is missing has no tools.
func surfaceDiff(pinned, current *LockSurface) ([]string, bool) {
	var cur LockSurface
	if current != nil {
		cur = *current
	}
	names := map[string]bool{}
	for n, h := range pinned.Tools {
		if c, ok := cur.Tools[n]; !ok || c != h {
			names[n] = true
		}
	}
	for n, h := range cur.Tools {
		if p, ok := pinned.Tools[n]; !ok || p != h {
			names[n] = true
		}
	}
	tools := slices.Sorted(maps.Keys(names))
	hashChanged := pinned.SurfaceHash != "" && cur.SurfaceHash != "" && pinned.SurfaceHash != cur.SurfaceHash
	return tools, len(tools) > 0 || hashChanged
}

// toolConflict is the current tool hash of a tool name that a server lists
// twice with different hashes. It matches no pinned hash (st1:...), since a
// client may use either definition.
const toolConflict = "conflict"

// ociDigest returns the digest in the coordinate of a container image that is
// pinned by it, "" for every other package (scan-engine §8.7: an artifact
// digest is recorded only when it is known offline).
func ociDigest(coordinate string, pinned *bool) string {
	if pinned == nil || !*pinned || !strings.HasPrefix(coordinate, "oci:") {
		return ""
	}
	_, digest, _ := strings.Cut(coordinate, "@")
	return digest
}

// CurrentLockServers returns the project and local mcp_server nodes of
// nodes as lock entries in node order, each with the tool hashes of its
// mcp_tool nodes when there are any; a tool name given twice with different
// hashes has the hash toolConflict. An unknown launch_id is "" and an
// unknown pinned is nil. The artifact digest is known for a container image
// pinned by digest only. The surface hash is not known from the nodes.
func CurrentLockServers(nodes []model.Node) []LockServer {
	str := func(v model.Value, k string) string { x, _ := v.Get(k); s, _ := x.Str(); return s }
	tools := map[string]map[string]string{}
	for _, n := range nodes {
		if n.Kind != model.KindMCPTool {
			continue
		}
		k := n.Client + "\x00" + string(n.Scope) + "\x00" + str(n.Root(), "server")
		if tools[k] == nil {
			tools[k] = map[string]string{}
		}
		name, h := str(n.Root(), "name"), str(n.Root(), "tool_hash")
		if prev, ok := tools[k][name]; ok && prev != h {
			h = toolConflict
		}
		tools[k][name] = h
	}
	var out []LockServer
	for _, n := range nodes {
		if n.Kind != "mcp_server" || !Pinnable(string(n.Scope)) {
			continue
		}
		root := n.Root()
		pkg, _ := root.Get("package")
		s := LockServer{
			Name: str(root, "name"), Client: n.Client, Scope: string(n.Scope), ConfigPath: n.File,
			Transport: str(root, "transport"), LaunchID: str(root, "launch_id"), Package: str(pkg, "coordinate"),
		}
		if v, _ := root.Get("pinned"); v.Kind() == model.KindBool {
			b, _ := v.Bool()
			s.Pinned = &b
		}
		s.ArtifactDigest = ociDigest(s.Package, s.Pinned)
		if t, ok := tools[lockKey(s)]; ok {
			s.Surface = &LockSurface{Tools: t}
		}
		out = append(out, s)
	}
	return out
}

// LockDriftDetector is the lock_drift detector of SCN-513 (scan-engine
// §8.7): one hit per failing drift, on the current server's node. A
// removed_server drift has no node and only warns.
type LockDriftDetector struct{}

var errNoLock = errors.New("rules: lock_drift needs the input lock")

// Name implements Detector.
func (LockDriftDetector) Name() string { return "lock_drift" }

// Version implements Detector.
func (LockDriftDetector) Version() int { return 1 }

// Kinds implements Detector.
func (LockDriftDetector) Kinds() []string { return []string{"mcp_server", model.KindMCPTool} }

// CheckParams implements Detector: no params.
func (LockDriftDetector) CheckParams(params map[string]any, _ DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: lock_drift accepts no params")
	}
	return nil
}

// lockNodes returns the nodes of the unit followed by those of UserNodes
// (the subject positions of hits), and which of them are the unit's: all of
// Nodes, and the local-scope servers of UserNodes whose Claude projects key
// names the workspace. A local server that may name it under another
// spelling is not assessed; so are local pins when the user scope was not
// scanned, since the unit's local servers are then unknown.
func lockNodes(in DetectInput) ([]model.Node, []bool, []Unassessed) {
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	own := make([]bool, len(nodes), len(nodes)+indexLen(in.UserNodes))
	for i := range own {
		own[i] = true
	}
	var na []Unassessed
	if in.UserNodes == nil {
		if slices.ContainsFunc(in.Lock.Servers, func(s LockServer) bool { return s.Scope == string(model.ScopeLocal) }) {
			na = append(na, Unassessed{Path: "secruna.lock", Reason: "scope_not_scanned", Detail: "user"})
		}
		return nodes, own, na
	}
	for _, n := range in.UserNodes.Nodes() {
		nodes = append(nodes, n)
		mine := false
		if n.Kind == "mcp_server" && n.Scope == model.ScopeLocal {
			same, maybe := false, true
			if parts := strings.Split(shadowString(n, "key"), "/"); len(parts) > 3 && parts[1] == "projects" {
				same, maybe = projectMatch(unescape(parts[2]), in.Workspace)
			}
			mine = same
			if !same && maybe {
				na = append(na, Unassessed{Path: n.File, Reason: "scope_not_scanned", Detail: "local project unmatched"})
			}
		}
		own = append(own, mine)
	}
	return nodes, own, slices.Compact(na)
}

// Detect implements Detector. Without a lock it fails, so the rule is not
// assessed rather than clean.
func (LockDriftDetector) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	if in.Lock == nil {
		return out, errNoLock
	}
	nodes, own, na := lockNodes(in)
	out.Unassessed = na
	var mine []model.Node
	subject := map[string]int{}
	for i, n := range nodes {
		if !own[i] {
			continue
		}
		mine = append(mine, n)
		name, _ := n.Root().Get("name")
		s, _ := name.Str()
		k := n.Client + "\x00" + string(n.Scope) + "\x00" + s
		if _, ok := subject[k]; !ok && n.Kind == "mcp_server" {
			subject[k] = i
		}
	}
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	for _, d := range CompareLock(*in.Lock, CurrentLockServers(mine)) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		i, ok := subject[d.Client+"\x00"+d.Scope+"\x00"+d.Name]
		if !d.Fails() || !ok {
			continue
		}
		tools := make([]model.Value, len(d.Tools))
		for j, t := range d.Tools {
			tools[j] = str(t)
		}
		out.Hits = append(out.Hits, DetectHit{Subject: i, Location: Location{Path: nodes[i].File}, Evidence: map[string]model.Value{
			"server": str(d.Name), "client": str(d.Client), "drift": str(d.Kind), "tools": model.NewList(tools, model.Loc{}),
		}})
	}
	return out, nil
}
