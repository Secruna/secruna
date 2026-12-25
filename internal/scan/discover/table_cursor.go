// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import "slices"

// cursorRows are the rows of scan-engine §2.2.2 in table order, with
// difference D-3 of §2.3 applied: permissions.json, sandbox.json, team hooks
// under ~/.cursor/managed/, and cli-config.json relocating alone. The
// .claude/settings*.json row of §2.2.2 is not a row here: those files are
// read once by the Claude Code rows (see withCursorAlsoReadBy).
func cursorRows() []Row {
	var (
		nodesHooks    = []string{"file", "hook", "command"}
		nodesMCP      = []string{"file", "mcp_server", "command"}
		nodesSettings = []string{"file", "settings", "permission_rule"}
		nodesSetup    = []string{"file", "command"}
		nodesRule     = []string{"file", "agent_doc", "instruction_file"}
	)
	const (
		cur      = "cursor"
		json     = "json"
		jsonc    = "jsonc"
		markdown = "markdown"
		fm       = "frontmatter"
	)
	home := func(scope FindingScope, p string, nodes []string) Row {
		return Row{Client: cur, Scope: scope, Base: BaseHome, Path: same(".cursor/" + p), Format: json, Parser: jsonc, Nodes: nodes}
	}
	repo := func(p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: cur, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	return []Row{
		home(FindingUser, "hooks.json", nodesHooks),
		home(FindingUser, "mcp.json", nodesMCP),
		home(FindingUser, "permissions.json", nodesSettings),
		home(FindingUser, "sandbox.json", []string{"file", "settings"}),
		{
			Client: cur, Scope: FindingUser, Base: BaseCursorCLI, Path: same("cli-config.json"), Format: json, Parser: jsonc,
			Nodes: nodesSettings,
			// The other keys hold account identity (§2.2.2). The model reads
			// a row with Keys through the allow-list reader (§2.9), whatever
			// its Parser, so their values are never stored.
			Keys: []string{"version", "permissions", "approvalMode", "sandbox"},
		},
		home(FindingManaged, "managed/team_*/hooks/*.json", nodesHooks),
		repo(".cursor/hooks.json", json, jsonc, 0, nodesHooks),
		repo(".cursor/mcp.json", json, jsonc, 0, nodesMCP),
		repo(".cursor/cli.json", json, jsonc, 0, nodesSettings),
		repo(".cursor/permissions.json", json, jsonc, 0, nodesSettings),
		repo(".cursor/sandbox.json", json, jsonc, 0, []string{"file", "settings"}),
		repo(".cursor/worktrees.json", json, jsonc, 0, nodesSetup),
		repo(".cursor/environment.json", json, jsonc, 0, nodesSetup),
		repo(".cursor/rules/**/*.mdc", markdown, fm, 4, nodesRule),
		repo(".cursorrules", markdown, fm, 0, []string{"file", "instruction_file"}),
		// Inventory only.
		repo(".cursorignore", "line", "lines", 0, []string{"file"}),
		{
			Client: cur, Scope: FindingManaged, Base: BaseSystem,
			Path: PerOS{
				Darwin:  "/Library/Application Support/Cursor/hooks.json",
				Linux:   "/etc/cursor/hooks.json",
				Windows: "C:/ProgramData/Cursor/hooks.json",
			},
			Format: json, Parser: jsonc, Nodes: nodesHooks,
		},
		{
			Client: cur, Scope: FindingManaged, Base: BaseSystem,
			Path:    PerOS{Linux: "JSON MDM policy file (path UNVERIFIED)", Windows: "Group Policy"},
			NotRead: "path not established", NotAssessed: ReasonUnsupportedInMode,
			Detail: "Cursor MDM and Group Policy sources",
		},
		{
			Client: cur, Scope: FindingUser, Base: BaseHome,
			Path:    same("IDE run mode and auto-run allow-lists (application state)"),
			NotRead: "no documented file (PRD Q5)", NotAssessed: ReasonUnsupportedInMode,
			Detail: "Cursor IDE run mode and auto-run allow-lists",
		},
	}
}

// cursorAlsoReads are the Claude Code repository files whose hooks Cursor
// also executes (scan-engine §2.2.2, difference D-2).
func cursorAlsoReads() []string {
	return []string{".claude/settings.json", ".claude/settings.local.json"}
}

// withCursorAlsoReadBy marks the Claude Code rows of cursorAlsoReads as also
// read by Cursor, so that such a file is read once and its findings carry
// also_read_by ["cursor"]. The mark does not depend on a .cursor/ directory:
// Cursor loads these hooks from any repository.
func withCursorAlsoReadBy(rows []Row) []Row {
	for i, r := range rows {
		if r.Client == "claude-code" && r.Base == BaseRepo && slices.Contains(cursorAlsoReads(), r.Path.Linux) {
			rows[i].AlsoReadBy = append(slices.Clone(r.AlsoReadBy), "cursor")
		}
	}
	return rows
}
