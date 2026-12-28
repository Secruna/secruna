// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// claudeRows are the rows of scan-engine §2.2.1 in table order, then the
// Scan v0.2 plugin and skill-script rows (plugins.go).
func claudeRows() []Row {
	// The node kinds of scan-engine §3.4 that the files produce.
	var (
		nodesSettings   = []string{"file", "settings", "hook", "permission_rule", "command"}
		nodesMCP        = []string{"file", "mcp_server", "command"}
		nodesAgentDoc   = []string{"file", "agent_doc", "instruction_file", "hook", "command"}
		nodesInstruct   = []string{"file", "instruction_file"}
		nodesClaudeJSON = []string{"file", "mcp_server", "trust_entry", "command"}
	)
	const (
		cc       = "claude-code"
		json     = "json"
		markdown = "markdown"
		jsonc    = "jsonc"
		fm       = "frontmatter"
	)
	managed := func(name string) PerOS {
		return PerOS{
			Darwin:  "/Library/Application Support/ClaudeCode/" + name,
			Linux:   "/etc/claude-code/" + name,
			Windows: "C:/Program Files/ClaudeCode/" + name,
		}
	}
	user := func(p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: cc, Scope: FindingUser, Base: BaseClaude, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	repo := func(scope FindingScope, p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: cc, Scope: scope, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	sys := func(name string, nodes []string) Row {
		return Row{Client: cc, Scope: FindingManaged, Base: BaseSystem, Path: managed(name), Format: json, Parser: jsonc, Nodes: nodes}
	}
	// The Copilot runtime reads the same file (§2.2.4).
	mcpJSON := repo(FindingProject, ".mcp.json", json, jsonc, 0, nodesMCP)
	mcpJSON.AlsoReadBy = []string{"copilot"}
	rows := []Row{
		user("settings.json", json, jsonc, 0, nodesSettings),
		user("agents/*.md", markdown, fm, 0, nodesAgentDoc),
		user("skills/*/SKILL.md", markdown, fm, 0, nodesAgentDoc),
		user("commands/**/*.md", markdown, fm, 4, nodesAgentDoc),
		// CLAUDE.md is Markdown; §3.1 gives the frontmatter parser to every
		// *.md instruction file (body only when there is no front matter).
		user("CLAUDE.md", markdown, fm, 0, nodesInstruct),
		// User (MCP, trust) and local: the per-project part is local scope.
		// macOS and Linux apply assumption A-3; the Windows column of the
		// table is %USERPROFILE%\.claude.json, which CLAUDE_CONFIG_DIR does
		// not relocate.
		{
			Client: cc, Scope: FindingUser, Base: BaseClaudeJSON, Path: PerOS{Darwin: ".claude.json", Linux: ".claude.json"},
			Format: json, Parser: "claudejson", Nodes: nodesClaudeJSON,
		},
		{
			Client: cc, Scope: FindingUser, Base: BaseHome, Path: PerOS{Windows: ".claude.json"},
			Format: json, Parser: "claudejson", Nodes: nodesClaudeJSON,
		},
		// Managed cache; the file name is UNVERIFIED (claude-code notes §1.1).
		// Inventory only (managed_policy_present): no settings node, so no
		// settings rule reads it.
		user("remote-settings.json", json, jsonc, 0, []string{"file"}),
		repo(FindingProject, ".claude/settings.json", json, jsonc, 0, nodesSettings),
		repo(FindingLocal, ".claude/settings.local.json", json, jsonc, 0, nodesSettings),
		mcpJSON,
		repo(FindingProject, ".claude/agents/*.md", markdown, fm, 0, nodesAgentDoc),
		repo(FindingProject, ".claude/skills/*/SKILL.md", markdown, fm, 0, nodesAgentDoc),
		repo(FindingProject, ".claude/commands/**/*.md", markdown, fm, 4, nodesAgentDoc),
		repo(FindingProject, "CLAUDE.md", markdown, fm, 0, nodesInstruct),
		repo(FindingProject, "CLAUDE.local.md", markdown, fm, 0, nodesInstruct),
		repo(FindingProject, "**/CLAUDE.md", markdown, fm, 3, nodesInstruct),
		sys("managed-settings.json", nodesSettings),
		sys("managed-settings.d/*.json", nodesSettings),
		sys("managed-mcp.json", nodesMCP),
		{
			Client: cc, Scope: FindingManaged, Base: BaseSystem,
			Path:    PerOS{Windows: "C:/ProgramData/ClaudeCode/managed-settings.json"},
			NotRead: "legacy path ignored by the client (difference D-5)",
		},
		{
			Client: cc, Scope: FindingManaged, Base: BaseSystem,
			Path:    PerOS{Darwin: "MDM preferences com.anthropic.claudecode", Windows: `registry HKLM\SOFTWARE\Policies\ClaudeCode`},
			NotRead: "no file format", NotAssessed: ReasonUnsupportedInMode, Detail: "MDM and registry policy sources",
		},
	}
	return append(rows, pluginRows()...)
}
