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
// $CLAUDE/skills/<skill>/ and <repo>/.claude/skills/<skill>/. A missing
// plugins or skills directory is an empty result, not an error. Nothing that
// is read is executed.
//
// Design notes (private): scan-engine §2 (§2.1 units and scopes, §2.2.1, §2.5 step 9).
package discover
