// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// kindMCPServer is the node kind of an MCP server entry (scan-engine §3.4).
const kindMCPServer = "mcp_server"

// MCPPackage is package of #/$defs/mcp_server_record.
type MCPPackage struct {
	Manager    string  `json:"manager"`
	Name       string  `json:"name"`
	Version    *string `json:"version"`
	Pinned     bool    `json:"pinned"`
	Coordinate string  `json:"coordinate,omitempty"`
}

// MCPApproval is approval of #/$defs/mcp_server_record: the default mode
// and the names of the tools the entry configures.
type MCPApproval struct {
	Mode  string   `json:"mode,omitempty"`
	Tools []string `json:"tools"`
}

// MCPServerRecord is one inventory record of an MCP server
// (#/$defs/mcp_server_record of the result schema, scan-engine §8.1).
// It has no member for arguments, environment values or header values.
type MCPServerRecord struct {
	Name        string       `json:"name"`
	Client      string       `json:"client"`
	Scope       string       `json:"scope"`
	Unit        string       `json:"unit"`
	ConfigPath  string       `json:"config_path"`
	Key         string       `json:"key,omitempty"`
	Transport   string       `json:"transport"`
	Command     string       `json:"command,omitempty"`
	URLHost     string       `json:"url_host,omitempty"`
	URLScheme   string       `json:"url_scheme,omitempty"`
	Package     *MCPPackage  `json:"package,omitempty"`
	LaunchID    string       `json:"launch_id"`
	Pinned      *bool        `json:"pinned"`
	EntrySHA256 string       `json:"entry_sha256"`
	EnvKeys     []string     `json:"env_keys,omitempty"`
	HeaderKeys  []string     `json:"header_keys,omitempty"`
	Approval    *MCPApproval `json:"approval,omitempty"`
	Enabled     *bool        `json:"enabled"`
	RepoLocal   bool         `json:"repo_local"`
	FeedMatches []string     `json:"feed_matches"`
	AlsoReadBy  []string     `json:"also_read_by"`
}

// MCPSkipped names an mcp_server node that got no inventory record.
type MCPSkipped struct {
	Unit string
	Path string
}

// MCPInventory builds the inventory records of the mcp_server nodes that
// parse.ModelMCPServers produced, ordered by (unit, client, scope, name,
// config path) and then by key and identity (scan-engine §5.7). It fails
// closed: a node without a launch identity, an entry_sha256 or a repo_local
// value, or with an Unknown package, approval, enabled or pinned, gets no
// record and is returned in skipped, for the caller to report.
// Every string is the model's string form, so a secret probe can only show
// as <secret:pattern>. Nodes of other kinds are ignored.
func MCPInventory(nodes []model.Node) (records []MCPServerRecord, skipped []MCPSkipped) {
	records = []MCPServerRecord{}
	for _, n := range nodes {
		if n.Kind != kindMCPServer {
			continue
		}
		if r, ok := mcpRecord(n); ok {
			records = append(records, r)
		} else {
			skipped = append(skipped, MCPSkipped{Unit: n.Unit, Path: n.File})
		}
	}
	slices.SortFunc(records, func(a, b MCPServerRecord) int {
		return cmp.Or(
			strings.Compare(a.Unit, b.Unit), strings.Compare(a.Client, b.Client), strings.Compare(a.Scope, b.Scope),
			strings.Compare(a.Name, b.Name), strings.Compare(a.ConfigPath, b.ConfigPath), strings.Compare(a.Key, b.Key),
			strings.Compare(a.LaunchID, b.LaunchID), strings.Compare(a.EntrySHA256, b.EntrySHA256),
		)
	})
	slices.SortFunc(skipped, func(a, b MCPSkipped) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Path, b.Path))
	})
	return records, skipped
}

// mcpRecord builds the record of n; ok is false when a required member has
// no value.
func mcpRecord(n model.Node) (MCPServerRecord, bool) {
	root := n.Root()
	get := func(keys ...string) model.Value {
		v := root
		for _, k := range keys {
			v, _ = v.Get(k)
		}
		return v
	}
	str := func(keys ...string) string {
		s, _ := get(keys...).Str()
		return s
	}
	flag := func(key string) *bool {
		if b, ok := get(key).Bool(); ok {
			return &b
		}
		return nil
	}
	_, named := get("name").Str()
	repoLocal := flag("repo_local")
	r := MCPServerRecord{
		Name: str("name"), Client: n.Client, Scope: string(n.Scope), Unit: n.Unit, ConfigPath: n.File,
		Transport: str("launch_canonical", "t"), Command: str("launch_canonical", "cmd"),
		Package: mcpPackage(get("package")), LaunchID: str("launch_id"), Pinned: flag("pinned"),
		EntrySHA256: str("entry_sha256"), Approval: mcpApproval(get("approval")), Enabled: flag("enabled"),
		FeedMatches: stringItems(get("feed_matches")), AlsoReadBy: slices.Compact(slices.Sorted(slices.Values(n.AlsoReadBy))),
	}
	if r.AlsoReadBy == nil {
		r.AlsoReadBy = []string{}
	}
	// An Unknown value is never rendered as absent, false or null (S4).
	unknown := hasUnknown(get("package")) || hasUnknown(get("approval")) || hasUnknown(get("enabled")) || hasUnknown(get("pinned"))
	if !named || unknown || r.Transport == "" || repoLocal == nil ||
		!strings.HasPrefix(r.LaunchID, "sl1:") || !strings.HasPrefix(r.EntrySHA256, "sha256:") {
		return MCPServerRecord{}, false
	}
	r.RepoLocal = *repoLocal
	// Of a privacy-restricted file only server names, launcher names and
	// package coordinates are shown (scan-engine §2.9 item 5).
	if !n.PrivacyRestricted {
		r.Key, r.URLHost, r.URLScheme = str("key"), str("url_host"), str("url_scheme")
		r.EnvKeys, r.HeaderKeys = stringItems(get("env_keys")), stringItems(get("header_keys"))
	}
	return r, true
}

// hasUnknown reports whether v or any of its items or members is Unknown.
func hasUnknown(v model.Value) bool {
	if v.IsUnknown() {
		return true
	}
	for _, it := range v.Items() {
		if hasUnknown(it) {
			return true
		}
	}
	for _, m := range v.Members() {
		if hasUnknown(m.Value) {
			return true
		}
	}
	return false
}

// stringItems returns the strings of a list, never nil.
func stringItems(v model.Value) []string {
	out := []string{}
	for _, it := range v.Items() {
		if s, ok := it.Str(); ok {
			out = append(out, s)
		}
	}
	return out
}

// mcpPackage converts the package map; nil when there is no package or its
// manager or name has no value. A null pinned (pkg/mcpid derives no pin,
// as for a local file) is false: never shown as pinned. mcpRecord has
// already refused a package with an Unknown member.
func mcpPackage(v model.Value) *MCPPackage {
	str := func(key string) (string, bool) {
		m, _ := v.Get(key)
		return m.Str()
	}
	manager, okManager := str("manager")
	name, okName := str("name")
	if !okManager || !okName {
		return nil
	}
	p := &MCPPackage{Manager: manager, Name: name}
	if s, ok := str("version"); ok {
		p.Version = &s
	}
	pinned, _ := v.Get("pinned")
	p.Pinned, _ = pinned.Bool()
	p.Coordinate, _ = str("coordinate")
	return p
}

// mcpApproval converts approval{mode, tools[{name, mode}]} to the mode and
// the tool names; nil when the node has no approval value.
func mcpApproval(v model.Value) *MCPApproval {
	if v.Kind() != model.KindMap {
		return nil
	}
	a := &MCPApproval{Tools: []string{}}
	mode, _ := v.Get("mode")
	a.Mode, _ = mode.Str()
	tools, _ := v.Get("tools")
	for _, t := range tools.Items() {
		name, _ := t.Get("name")
		if s, ok := name.Str(); ok {
			a.Tools = append(a.Tools, s)
		}
	}
	return a
}
