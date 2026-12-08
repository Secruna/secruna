// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"

	"github.com/secruna/secruna/internal/scan/model"
)

// sourcePlugin is the source_kind of the nodes modelled from an installed
// Claude Code plugin or a script bundled with a skill (scan-engine §2.2.1,
// §3.4, FR-2.6): hook nodes of a plugin's hooks/hooks.json, the agent_doc
// node of its manifest, and command nodes of a bundled shell script.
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

// pluginManifest builds the agent_doc node of a plugin manifest: doc_kind
// plugin_manifest, the manifest object as front_matter, source_kind plugin.
// A manifest that does not parse or is not an object yields no node, its
// diagnostics and an Unparsed record naming agent_doc.
func pluginManifest(ctx context.Context, u UnitInput, f FileInput) Produced {
	tree, diags := JSONC(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data})
	if tree == nil || tree.Root.Kind != KindObject {
		if tree != nil {
			l := Location{Unit: u.ID, Path: f.Path, Line: tree.Root.Start.Line, Column: tree.Root.Start.Column}
			diags = append(diags, NewDiagnostic(CodeParseError, l, "root is not an object"))
		}
		return Produced{Diagnostics: diags, Unparsed: []Unparsed{{Unit: u.ID, Path: f.Path, Kinds: []string{KindAgentDoc}}}}
	}
	n := commonNode(u, f, KindAgentDoc)
	n.Fields = []model.Member{
		{Key: "doc_kind", Value: str(docKindPluginManifest)},
		{Key: "front_matter", Value: redactKeys(object(tree.Root))},
		{Key: "source_kind", Value: str(sourcePlugin)},
	}
	return Produced{Nodes: []model.Node{n}, Diagnostics: diags}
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
