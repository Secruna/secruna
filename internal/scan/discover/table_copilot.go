// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import "strings"

// copilotRows are the rows of scan-engine §2.2.4 in table order: the
// Copilot runtime (client copilot) and the VS Code Local harness (client
// vscode), differences D-1 and D-6.
func copilotRows() []Row {
	const (
		cp, vs   = "copilot", "vscode"
		json     = "json"
		jsonc    = "jsonc"
		markdown = "markdown"
		fm       = "frontmatter"
	)
	var (
		nodesSettings = []string{"file", "settings", "hook", "permission_rule", "command"}
		nodesMCP      = []string{"file", "mcp_server", "command"}
		nodesInstruct = []string{"file", "instruction_file"}
		nodesAgentDoc = []string{"file", "agent_doc", "instruction_file", "hook", "command"}
		nodesWorkflow = []string{"file", "workflow", "job", "step", "command"}
	)
	user := func(p, format, parser string, nodes []string) Row {
		return Row{Client: cp, Scope: FindingUser, Base: BaseCopilot, Path: same(p), Format: format, Parser: parser, Nodes: nodes}
	}
	never := func(p string) Row {
		return Row{Client: cp, Scope: FindingUser, Base: BaseCopilot, Path: same(p), NotRead: "state, tokens, history"}
	}
	repo := func(client, p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: client, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	sys := func(p PerOS) Row {
		return Row{Client: cp, Scope: FindingManaged, Base: BaseSystem, Path: p, Format: json, Parser: jsonc, Nodes: nodesSettings}
	}
	// VS Code user directory rows, for Code and the UNVERIFIED Code - Insiders.
	vscodeUser := func(dir string) []Row {
		var out []Row
		for _, p := range []string{"User/settings.json", "User/mcp.json", "User/profiles/*/settings.json", "User/profiles/*/mcp.json"} {
			nodes := nodesSettings
			if strings.HasSuffix(p, "/mcp.json") {
				nodes = nodesMCP
			}
			out = append(out, Row{Client: vs, Scope: FindingUser, Base: BaseAppConfig, Path: same(dir + "/" + p), Format: jsonc, Parser: jsonc, Nodes: nodes})
		}
		return out
	}
	rows := []Row{
		user("settings.json", json, jsonc, nodesSettings),
		user("mcp-config.json", json, jsonc, nodesMCP),
		user("permissions-config.json", json, jsonc, nodesSettings),
		user("hooks/*.json", json, jsonc, nodesSettings),
		user("copilot-instructions.md", markdown, fm, nodesInstruct),
		never("config.json"),
		never("mcp-oauth-config/"),
		never("mcp-secrets/"),
		never("logs/"),
		never("session-state/"),
		never("session-store.db"),
		repo(cp, ".github/copilot/settings.json", json, jsonc, 0, nodesSettings),
		repo(cp, ".github/copilot/settings.local.json", json, jsonc, 0, nodesSettings),
		repo(cp, ".github/hooks/*.json", json, jsonc, 0, nodesSettings),
		// .mcp.json is matched first by the Claude Code row (read once).
		repo(cp, ".mcp.json", json, jsonc, 0, nodesMCP),
		repo(cp, ".github/mcp.json", json, jsonc, 0, nodesMCP),
		repo(cp, ".github/copilot-instructions.md", markdown, fm, 0, nodesInstruct),
		// No row-specific cap (§2.2.4): cover every depth the repository
		// walker can enter under its global limit (§2.5).
		repo(cp, ".github/instructions/**/*.instructions.md", markdown, fm, MaxWalkDepth, nodesInstruct),
		repo(cp, ".github/agents/*.agent.md", markdown, fm, 0, nodesAgentDoc),
		repo(cp, ".github/workflows/copilot-setup-steps.yml", "yaml", "yaml", 0, nodesWorkflow),
		sys(PerOS{
			Darwin:  "/Library/Application Support/GitHubCopilot/managed-settings.json",
			Linux:   "/etc/github-copilot/managed-settings.json",
			Windows: "C:/Program Files/GitHubCopilot/managed-settings.json",
		}),
		sys(PerOS{
			Darwin:  "/etc/github-copilot/policy.d/*.json",
			Linux:   "/etc/github-copilot/policy.d/*.json",
			Windows: "C:/ProgramData/GitHub/Copilot/policy.d/*.json",
		}),
	}
	rows = append(rows, vscodeUser("Code")...)
	rows = append(rows, vscodeUser("Code - Insiders")...)
	return append(rows,
		repo(vs, ".vscode/settings.json", jsonc, jsonc, 0, nodesSettings),
		repo(vs, ".vscode/mcp.json", jsonc, jsonc, 0, nodesMCP),
		Row{Client: vs, Scope: FindingManaged, Base: BaseSystem, Path: PerOS{Linux: "/etc/vscode/policy.json"}, Format: json, Parser: jsonc, Nodes: []string{"file"}},
		Row{
			Client: vs, Scope: FindingManaged, Base: BaseSystem, Path: PerOS{Windows: "registry VS Code policies"},
			NotRead: "no file format", NotAssessed: ReasonUnsupportedInMode, Detail: "VS Code registry policies",
		},
	)
}
