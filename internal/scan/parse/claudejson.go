// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import "context"

// ClaudeJSON reads ~/.claude.json with the privacy reader of
// scan-engine §2.9. Only the top-level mcpServers,
// projects.<path>.mcpServers and projects.<path>.hasTrustDialogAccepted are
// kept; every other value is consumed token by token and never stored. In an
// MCP entry type, command, args, url and cwd are kept; of env and headers the
// key names are kept and each value is replaced by its outcome.
func ClaudeJSON(ctx context.Context, in Input) (*Restricted, []Diagnostic) {
	return readAllowList(ctx, in, claudeJSONRules())
}

// claudeJSONRules is the allow-list of §2.9 items 1 to 3.
func claudeJSONRules() *allowRule {
	keep := &allowRule{keep: true}
	servers := &allowRule{each: &allowRule{members: map[string]*allowRule{
		"type": keep, "command": keep, "args": keep, "url": keep, "cwd": keep,
		"env": {check: true}, "headers": {check: true},
	}}}
	project := &allowRule{members: map[string]*allowRule{"mcpServers": servers, "hasTrustDialogAccepted": keep}}
	return &allowRule{members: map[string]*allowRule{"mcpServers": servers, "projects": {each: project}}}
}
