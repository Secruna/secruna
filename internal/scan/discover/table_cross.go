// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// MaxScriptBytes is the size limit of a script or recipe file (512 KiB,
// scan-engine §2.2.6).
const MaxScriptBytes = 512 << 10

// crossRows are the rows of scan-engine §2.2.6 in table order.
func crossRows() []Row {
	const (
		ct    = "cross-tool"
		line  = "line"
		lines = "lines"
		shell = "shell"
		yaml  = "yaml"
		json  = "json"
		jsonc = "jsonc"
	)
	var (
		nodesFile    = []string{"file"}
		nodesCommand = []string{"file", "command"}
	)
	repo := func(client, p, format, parser string, depth int, nodes []string) Row {
		return Row{Client: client, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth, Format: format, Parser: parser, Nodes: nodes}
	}
	script := func(p, format, parser string) Row {
		r := repo(ct, "**/"+p, format, parser, 4, nodesCommand)
		r.MaxBytes = MaxScriptBytes
		return r
	}
	env := func(p string) Row {
		// env_entry: a file that is refused is not assessed, never clean.
		r := repo(ct, "**/"+p, line, lines, 4, []string{"file", "env_entry"})
		r.TrackedOnly = true
		return r
	}
	nameOnly := func(p string) Row {
		r := repo(ct, "**/"+p, "name", "", 6, nodesFile)
		r.NameOnly, r.TrackedOnly = true, true
		return r
	}
	user := func(b Base, p PerOS, parser string) Row {
		return Row{Client: ct, Scope: FindingUser, Base: b, Path: p, Format: line, Parser: parser, Nodes: nodesCommand}
	}
	return []Row{
		repo("gemini", "GEMINI.md", "markdown", "frontmatter", 0, []string{"file", "instruction_file"}),
		// MCP entries (FR-2.14); the source is in clients_extra.go.
		repo("gemini", pathGeminiSettings, json, jsonc, 0, nodesExtraMCP()),
		// package.json: the scripts member only (parser concern).
		script("package.json", json, jsonc),
		script("Makefile", line, shell),
		script("GNUmakefile", line, shell),
		script("justfile", line, shell),
		script("Taskfile.yml", yaml, yaml),
		script("Taskfile.yaml", yaml, yaml),
		script("*.sh", line, shell),
		script("*.bash", line, shell),
		script("*.zsh", line, shell),
		script("*.ps1", line, lines),
		script("Dockerfile*", line, shell),
		script(".devcontainer/devcontainer.json", json, jsonc),
		script("docker-compose*.yml", yaml, yaml),
		script("docker-compose*.yaml", yaml, yaml),
		script("compose.yml", yaml, yaml),
		script("compose.yaml", yaml, yaml),
		env(".env"),
		env(".env.*"),
		nameOnly(".claude.json"),
		nameOnly(".claude/.credentials.json"),
		nameOnly(".codex/auth.json"),
		nameOnly(".cursor/cli-config.json"),
		nameOnly("claude_desktop_config.json"),
		user(BaseZsh, same(".zshrc"), shell),
		user(BaseZsh, same(".zprofile"), shell),
		user(BaseHome, same(".bashrc"), shell),
		user(BaseHome, same(".bash_profile"), shell),
		user(BaseHome, same(".profile"), shell),
		user(BaseFish, same("config.fish"), lines),
		user(BaseHome, PerOS{
			Darwin:  ".config/powershell/Microsoft.PowerShell_profile.ps1",
			Linux:   ".config/powershell/Microsoft.PowerShell_profile.ps1",
			Windows: "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
		}, lines),
		user(BaseHome, PerOS{
			Darwin:  ".config/powershell/profile.ps1",
			Linux:   ".config/powershell/profile.ps1",
			Windows: "Documents/PowerShell/Profile.ps1",
		}, lines),
		// UNVERIFIED path (about-profiles).
		user(BaseHome, PerOS{Windows: "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1"}, lines),
		// Linux: none documented.
		{
			Client: "claude-desktop", Scope: FindingUser, Base: BaseAppConfig,
			Path:   claudeDesktopPath(),
			Format: json, Parser: jsonc, Nodes: nodesExtraMCP(),
		},
	}
}
