// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"slices"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// sourcePlugin is the source_kind of the nodes modelled from an installed
// Claude Code plugin or a script bundled with a skill (scan-engine §2.2.1,
// §3.4, FR-2.6): hook nodes of a plugin's hooks/hooks.json and of the inline
// hooks of its manifest, the agent_doc node of the manifest, and command nodes
// of a bundled shell script.
const sourcePlugin = "plugin"

// docKindPluginManifest is the doc_kind of a plugin manifest's agent_doc node.
const docKindPluginManifest = "plugin_manifest"

// isPluginHooksFile reports whether f is a plugin's hooks/hooks.json: the
// only Claude Code hooks.json of the discovery table.
func isPluginHooksFile(f FileInput) bool {
	return f.Client == ClientClaudeCode && path.Base(f.Path) == "hooks.json" && path.Base(path.Dir(f.Path)) == "hooks"
}

// isPluginManifest reports whether f is a plugin's .claude-plugin/plugin.json.
func isPluginManifest(f FileInput) bool {
	return f.Client == ClientClaudeCode && path.Base(f.Path) == "plugin.json" && path.Base(path.Dir(f.Path)) == ".claude-plugin"
}

// isSkillScript reports whether f is a shell script bundled with a skill:
// the only Claude Code shell scripts of the discovery table.
func isSkillScript(f FileInput) bool {
	return f.Client == ClientClaudeCode && isShellScript(path.Base(f.Path))
}

// isPluginMCPFile reports whether f is a plugin's .mcp.json: the only Claude
// Code .mcp.json of the discovery table with scope user.
func isPluginMCPFile(f FileInput) bool {
	return f.Client == ClientClaudeCode && f.Scope == model.ScopeUser && path.Base(f.Path) == ".mcp.json"
}

// pluginComponents are the manifest keys that name or define components, the
// patterns of their default locations below the plugin root, which discovery
// reads whatever the manifest says, and the node kinds of such a component.
var pluginComponents = []struct { //nolint:gochecknoglobals // immutable data list
	key      string
	defaults []string
	kinds    []string
}{
	{"hooks", []string{"hooks/hooks.json"}, []string{KindHook, KindCommand}},
	{"mcpServers", []string{".mcp.json"}, []string{KindMCPServer, KindCommand}},
	{"commands", []string{"commands", "commands/*.md"}, []string{KindAgentDoc, KindInstructionFile, KindHook, KindCommand}},
	{"agents", []string{"agents", "agents/*.md"}, []string{KindAgentDoc, KindInstructionFile, KindHook, KindCommand}},
	{"skills", []string{"skills", "skills/*", "skills/*/SKILL.md"}, []string{KindAgentDoc, KindInstructionFile, KindHook, KindCommand}},
}

// unreadComponents returns the node kinds of the manifest components that
// are not modelled: files outside the default locations, inline definitions
// and values of an unexpected type. Rules on these kinds then report not
// assessed for the manifest instead of no match. An inline hooks object is
// modelled (pluginManifest); of an inline mcpServers object only the
// commands are (inlineMCP), so its servers are not.
func unreadComponents(manifest *Node) []string {
	var kinds []string
	for _, c := range pluginComponents {
		v := manifest.Get(c.key)
		switch {
		case v == nil || readByDefault(v, c.defaults):
		case v.Kind == KindObject && c.key == "hooks":
		case v.Kind == KindObject && c.key == "mcpServers":
			kinds = appendNew(kinds, KindMCPServer)
		default:
			kinds = appendNew(kinds, c.kinds...)
		}
	}
	return kinds
}

// readByDefault reports whether v names only files that discovery reads
// (patterns of paths below the plugin root), or nothing at all.
func readByDefault(v *Node, defaults []string) bool {
	switch v.Kind {
	case KindNull:
		return true
	case KindObject:
		return len(v.Members) == 0
	case KindArray:
		return !slices.ContainsFunc(v.Elements, func(e *Node) bool {
			return e.Kind != KindString || !readByDefault(e, defaults)
		})
	case KindString:
		return !v.Truncated && slices.ContainsFunc(defaults, func(d string) bool {
			ok, err := path.Match(d, path.Clean(v.String))
			return err == nil && ok
		})
	case KindBool, KindNumber:
	}
	return false
}

// pluginManifest builds the agent_doc node of a plugin manifest: doc_kind
// plugin_manifest, the manifest object as front_matter, source_kind plugin,
// and one hook node per handler of its inline hooks. A manifest that does not
// parse or is not an object yields no node, its diagnostics and an Unparsed
// record naming every kind it can define. Inline hooks of another shape, and
// the components that the scan does not model (unreadComponents), are an
// Unparsed record too.
func pluginManifest(ctx context.Context, u UnitInput, f FileInput) Produced {
	tree, diags := JSONC(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	if tree == nil || tree.Root.Kind != KindObject {
		if tree != nil {
			l := Location{Unit: u.ID, Path: f.Path, Line: tree.Root.Start.Line, Column: tree.Root.Start.Column}
			diags = append(diags, NewDiagnostic(CodeParseError, l, "root is not an object"))
		}
		return Produced{Diagnostics: diags, Unparsed: []Unparsed{{
			Unit: u.ID, Path: f.Path, Kinds: []string{KindAgentDoc, KindHook, KindMCPServer, KindCommand},
		}}}
	}
	doc := object(tree.Root)
	n := commonNode(u, f, KindAgentDoc)
	n.Fields = []model.Member{
		{Key: "doc_kind", Value: str(docKindPluginManifest)},
		{Key: "front_matter", Value: redactKeys(doc)},
		{Key: "source_kind", Value: str(sourcePlugin)},
	}
	out := Produced{Nodes: []model.Node{n}, Diagnostics: diags}
	kinds := unreadComponents(tree.Root)
	if h := tree.Root.Get("hooks"); h != nil && h.Kind == KindObject {
		hosts := urlHosts{}
		hosts.json(tree.Root, "")
		hooks, bad := hookNodes(u, f, sourcePlugin, doc, hosts, false)
		if bad != nil {
			out.Diagnostics = append(out.Diagnostics, *bad)
			kinds = appendNew(kinds, KindHook, KindCommand)
		}
		out.Nodes = append(out.Nodes, hooks...)
	}
	if len(kinds) > 0 {
		out.Unparsed = []Unparsed{{Unit: u.ID, Path: f.Path, Kinds: kinds}}
	}
	return out
}

// skillScript emits one command node per command line of a script bundled
// with a skill, source_kind plugin, so that SCN-701 reads it. In a
// repository the same lines are also script_line nodes, as for any other
// shell script there (SCN-702). The script is read, never run.
func (p *commandProducer) skillScript(f FileInput) {
	doc, diags := Shell(p.ctx, p.input(f))
	p.out.Diagnostics = append(p.out.Diagnostics, diags...)
	if doc == nil {
		p.unparsed(f.Path)
		return
	}
	common, none := commonNode(p.u, f, KindCommand), model.NewNull(model.Loc{})
	p.emitShell(common, doc, sourcePlugin, "", none)
	if isRepoScope(f.Scope) {
		p.emitShell(common, doc, cmdScript, "", none)
	}
}

// pluginMCP records a plugin .mcp.json that lists its servers at the top
// level, without mcpServers: the MCP producer models no server of that form,
// so the file is a diagnostic and unparsed, never a file without servers.
// Diagnostics of the parse itself come from the MCP producer.
func (p *commandProducer) pluginMCP(f FileInput) {
	tree, _ := JSONC(p.ctx, p.input(f))
	if tree == nil || tree.Root.Kind != KindObject || tree.Root.Get("mcpServers") != nil {
		return
	}
	i := slices.IndexFunc(tree.Root.Members, func(m Member) bool { return m.Value.Kind == KindObject })
	if i < 0 {
		return
	}
	at := tree.Root.Members[i].Value.Start
	l := Location{Unit: p.u.ID, Path: f.Path, Line: at.Line, Column: at.Column}
	p.out.Diagnostics = append(p.out.Diagnostics, NewDiagnostic(CodeParseError, l, "no mcpServers object; servers at the top level are not read"))
	p.out.Unparsed = append(p.out.Unparsed, Unparsed{Unit: p.u.ID, Path: f.Path, Kinds: []string{KindMCPServer, KindCommand}})
}

// inlineMCP emits the launch and header-helper commands of the inline
// mcpServers object of a plugin manifest, as fromMCP does for a server node.
// The servers themselves are not modelled: their launch identity needs the
// machine paths, which this producer does not have. An entry that is not an
// object with a command or a url is unparsed. The diagnostics of the parse
// come from pluginManifest, except a timeout of this second one.
func (p *commandProducer) inlineMCP(f FileInput) {
	tree, diags := JSONC(p.ctx, p.input(f))
	if tree == nil {
		p.timeouts(diags)
		p.unparsed(f.Path)
		return
	}
	servers := tree.Root.Get("mcpServers")
	if servers == nil || servers.Kind != KindObject {
		return
	}
	entries, bad := serverEntries(servers)
	unread := len(bad) > 0
	for _, m := range entries.Members {
		if m.Value.Get("command") == nil && m.Value.Get("url") == nil {
			unread = true
			continue
		}
		n := commonNode(p.u, f, KindMCPServer)
		n.Fields = serverFields(m, dialectOf(f.Client), mcpid.Context{}, false)
		p.fromMCP(n)
	}
	if unread {
		p.unparsed(f.Path)
	}
}
