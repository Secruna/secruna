// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package discover is responsible for the following (tech-stack,
// repository layout).
//
// Which files to read per operating system, scope and repository.
//
// Resolve finds the unit of a PATH (the nearest ancestor holding .git, at
// most 32 levels up, never across a device) and its unit id from the origin
// remote in the git config; git is never executed. Patterns is the
// candidate-pattern table as data (one row so far, <repo>/.mcp.json), and
// ListCandidates reports the candidates of a unit with their size, mode and
// symbolic-link facts, without reading them.
//
// Installed Claude Code plugins (Scan v0.2, plugins.go). The client's
// plugin directory layout is not verified against vendor documentation, so
// the rows read whatever is present and require nothing: a plugin root is any
// directory at most four levels below $CLAUDE/plugins (this covers
// cache/<marketplace>/<plugin>/<version>/ and
// marketplaces/<marketplace>/plugins/<plugin>/), and below a root the rows
// read .claude-plugin/plugin.json, hooks/hooks.json, .mcp.json,
// skills/*/SKILL.md, agents/*.md and commands/*.md, each optional. Shell
// scripts (*.sh, *.bash) bundled with a skill are read up to two levels below
// $CLAUDE/skills/<skill>/ and <repo>/.claude/skills/<skill>/, and up to one
// level below skills/<skill>/ of a plugin. A missing plugins or skills
// directory is an empty result, not an error. Which plugins are installed or
// enabled is not read, so a plugin present below both marketplaces/ and cache/
// is reported at each path. Nothing that is read is executed.
//
// More clients (clients_extra.go). Each path is opened by exact path only and
// was taken from the vendor page on its line (SourceOf returns the same URL):
//
//   - <repo>/.gemini/settings.json, $HOME/.gemini/settings.json: https://github.com/google-gemini/gemini-cli/blob/main/docs/get-started/configuration.md
//   - /Library/Application Support/GeminiCli/settings.json (macOS), /etc/gemini-cli/settings.json (Linux), C:/ProgramData/gemini-cli/settings.json (Windows): https://github.com/google-gemini/gemini-cli/blob/main/docs/get-started/configuration.md
//   - <appconfig>/Claude/claude_desktop_config.json (macOS, Windows): https://modelcontextprotocol.io/quickstart/user
//   - $HOME/.codeium/windsurf/mcp_config.json: https://docs.windsurf.com/windsurf/cascade/mcp
//   - $HOME/.aws/amazonq/mcp.json, <repo>/.amazonq/mcp.json: https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/command-line-mcp-configuration.html
//   - $HOME/.aws/amazonq/cli-agents/*.json, <repo>/.amazonq/cli-agents/*.json (listed, not read): https://github.com/aws/amazon-q-developer-cli/blob/main/docs/agent-file-locations.md
//   - $HOME/.openclaw/openclaw.json (listed, not read): https://docs.openclaw.ai/gateway/configuration
//
// Design notes (private): scan-engine §2 (§2.1 units and scopes, §2.2.1, §2.5 step 9).
package discover
