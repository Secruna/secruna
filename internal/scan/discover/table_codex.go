// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// codexRows are the rows of scan-engine §2.2.3 in table order, with
// difference D-4 of §2.3 applied: /etc/codex/config.toml, rules/*.rules
// (inventory only) and the Windows $CODEX/managed_config.toml are read.
// $CODEX/auth.json and $CODEX/packages/ are rows that are never read.
func codexRows() []Row {
	var (
		nodesConfig = []string{"file", "settings", "mcp_server", "trust_entry", "command"}
		nodesHooks  = []string{"file", "hook", "command"}
		nodesFile   = []string{"file"}
		nodesDoc    = []string{"file", "instruction_file"}
	)
	const (
		cx       = "codex"
		toml     = "toml"
		json     = "json"
		jsonc    = "jsonc"
		starlark = "starlark"
		markdown = "markdown"
		fm       = "frontmatter"
		// Rules files are inventoried (present, count), not parsed.
		noParser = ""
	)
	user := func(scope FindingScope, p PerOS, format, parser string, nodes []string) Row {
		return Row{Client: cx, Scope: scope, Base: BaseCodex, Path: p, Format: format, Parser: parser, Nodes: nodes}
	}
	repo := func(p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: cx, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	sys := func(unix, windows, format, parser string, nodes []string) Row {
		p := PerOS{Windows: windows}
		if unix != "" {
			p.Darwin, p.Linux = "/etc/codex/"+unix, "/etc/codex/"+unix
		}
		if windows != "" {
			p.Windows = "C:/ProgramData/OpenAI/Codex/" + windows
		}
		return Row{Client: cx, Scope: FindingManaged, Base: BaseSystem, Path: p, Format: format, Parser: parser, Nodes: nodes}
	}
	return []Row{
		user(FindingUser, PerOS{Darwin: "config.toml", Linux: "config.toml"}, toml, toml, nodesConfig),
		// Section 2.2.3 fixes this Windows file under %USERPROFILE%,
		// even when CODEX_HOME relocates the other $CODEX rows (§2.4).
		{
			Client: cx, Scope: FindingUser, Base: BaseHome,
			Path: PerOS{Windows: ".codex/config.toml"}, Format: toml, Parser: toml, Nodes: nodesConfig,
		},
		// Profile files; the profile name is the file name before .config.toml.
		user(FindingUser, same("*.config.toml"), toml, toml, nodesConfig),
		user(FindingUser, same("hooks.json"), json, jsonc, nodesHooks),
		user(FindingUser, same("rules/*.rules"), starlark, noParser, nodesFile),
		user(FindingManaged, PerOS{Windows: "managed_config.toml"}, toml, toml, nodesConfig),
		{Client: cx, Scope: FindingUser, Base: BaseCodex, Path: same("auth.json"), NotRead: "never read (credentials)"},
		{Client: cx, Scope: FindingUser, Base: BaseCodex, Path: same("packages/"), NotRead: "never read (binaries)"},
		repo(".codex/config.toml", toml, toml, 0, nodesConfig),
		repo(".codex/hooks.json", json, jsonc, 0, nodesHooks),
		repo(".codex/rules/*.rules", starlark, noParser, 0, nodesFile),
		repo("AGENTS.md", markdown, fm, 0, nodesDoc),
		repo("AGENTS.override.md", markdown, fm, 0, nodesDoc),
		repo("**/AGENTS.md", markdown, fm, 3, nodesDoc),
		sys("config.toml", "", toml, toml, nodesConfig),
		sys("requirements.toml", "requirements.toml", toml, toml, []string{"file", "settings"}),
		sys("managed_config.toml", "", toml, toml, nodesConfig),
		sys("hooks.json", "hooks.json", json, jsonc, nodesHooks),
		{
			Client: cx, Scope: FindingManaged, Base: BaseSystem,
			Path:    PerOS{Darwin: "MDM preferences com.openai.codex; cloud requirements"},
			NotRead: "no file format", NotAssessed: ReasonUnsupportedInMode,
			Detail: "Codex MDM preferences and cloud requirements",
		},
	}
}
