// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// pluginDepth bounds the directories between $CLAUDE/plugins and a plugin
// root: cache/<marketplace>/<plugin>/<version> and
// marketplaces/<marketplace>/plugins/<plugin> are four levels.
const pluginDepth = 4

// skillScriptDepth bounds the directories below a skill directory that a
// bundled script may sit in (scripts/, scripts/<dir>/).
const skillScriptDepth = 2

// pluginRows are the Scan v0.2 rows of scan-engine §2.2.1 for installed
// Claude Code plugins and for the shell scripts bundled with skills
// (FR-2.6). The plugin layout is not verified against vendor documentation
// (doc.go): every plugin root up to pluginDepth levels below $CLAUDE/plugins
// is read, with or without a manifest. The files are read, never run.
func pluginRows() []Row {
	const (
		cc       = "claude-code"
		json     = "json"
		jsonc    = "jsonc"
		markdown = "markdown"
		fm       = "frontmatter"
	)
	nodesDoc := []string{"file", "agent_doc", "instruction_file", "hook", "command"}
	plugin := func(p, format, parser string, nodes []string) Row {
		return Row{
			Client: cc, Scope: FindingUser, Base: BaseClaude, Path: same("plugins/**/" + p),
			MaxDepth: pluginDepth, Format: format, Parser: parser, Nodes: nodes,
		}
	}
	script := func(scope FindingScope, base Base, dir, ext string) Row {
		return Row{
			Client: cc, Scope: scope, Base: base, Path: same(dir + "skills/*/**/*." + ext),
			MaxDepth: skillScriptDepth, Format: "line", Parser: "shell", Nodes: []string{"file", "command"},
			MaxBytes: MaxScriptBytes,
		}
	}
	// One row per level instead of a second "**": the two would share
	// MaxDepth. The level is a wildcard, so only directories are entered.
	pluginScript := func(p string) Row {
		r := plugin("skills/*/"+p, "line", "shell", []string{"file", "command"})
		r.MaxBytes = MaxScriptBytes
		return r
	}
	return []Row{
		plugin(".claude-plugin/plugin.json", json, jsonc, []string{"file", "agent_doc", "hook", "command"}),
		plugin("hooks/hooks.json", json, jsonc, []string{"file", "hook", "command"}),
		plugin(".mcp.json", json, jsonc, []string{"file", "mcp_server", "command"}),
		plugin("skills/*/SKILL.md", markdown, fm, nodesDoc),
		plugin("agents/*.md", markdown, fm, nodesDoc),
		plugin("commands/*.md", markdown, fm, nodesDoc),
		pluginScript("*.sh"),
		pluginScript("*.bash"),
		pluginScript("*/*.sh"),
		pluginScript("*/*.bash"),
		script(FindingUser, BaseClaude, "", "sh"),
		script(FindingUser, BaseClaude, "", "bash"),
		script(FindingProject, BaseRepo, ".claude/", "sh"),
		script(FindingProject, BaseRepo, ".claude/", "bash"),
		{
			// Listed so the limits page names the plugin content no row reads.
			Client: cc, Scope: FindingUser, Base: BaseClaude,
			Path:    same("$CLAUDE/plugins/ bin/, monitors/, .lsp.json, skill scripts below skills/SKILL/DIR/, known_marketplaces.json, components at custom manifest paths, inline MCP servers of the manifest"),
			NotRead: "Scan v0.2 (FR-2.6): not modelled; rules on such manifest components and on a flat .mcp.json (no mcpServers) report not assessed. SCN-701 reads the commands of inline MCP servers; SCN-109 reads the marketplaces of project settings only",
		},
	}
}
