// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// generate writes the fixture to the new directory out. After a failure it
// removes the directory again; a destination it did not create stays as it is.
func generate(ctx context.Context, out string, seed int64) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return fmt.Errorf("create parent: %w", err)
	}
	if err := os.Mkdir(out, 0o750); err != nil {
		return fmt.Errorf("create fixture: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(out))
		}
	}()
	root, err := os.OpenRoot(out)
	if err != nil {
		return fmt.Errorf("open fixture: %w", err)
	}
	defer func() { _ = root.Close() }()
	for _, p := range homeLocations() {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := content(p, seed)
		if err != nil {
			return err
		}
		name := filepath.FromSlash(p)
		if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
		if err := root.WriteFile(name, data, 0o600); err != nil {
			return fmt.Errorf("write fixture: %w", err)
		}
	}
	return nil
}

// claudeJSONBytes is the size of the generated ~/.claude.json (§11.3).
const claudeJSONBytes = 2 << 20

// clientServers is the number of MCP servers in every other client file that
// lists servers; clientHooks the number of hooks in every hook file but the plugin's, which
// has one.
const (
	clientServers = 10
	clientHooks   = 6
)

// pluginRoot is the one installed plugin: cache/<marketplace>/<plugin>/<version>.
const pluginRoot = ".claude/plugins/cache/acme/lint/1.0.0/"

// content returns the payload of one file: servers, permissions and hooks in
// the format of the client that owns the path.
func content(p string, seed int64) ([]byte, error) {
	name := path.Base(p)
	doc := map[string]any{"benchmarkSeed": seed}
	switch {
	case p == ".claude.json":
		return projects(seed)
	case path.Ext(p) == ".toml":
		return codexConfig(seed), nil
	case name == "SKILL.md" || path.Base(path.Dir(p)) == "agents":
		return []byte("---\nname: acme\ndescription: Benchmark fixture\n---\n" + strings.Repeat("Run the tests of the changed package.\n", 50)), nil
	case path.Ext(p) != ".json":
		return []byte("# Benchmark fixture\n"), nil
	case path.Base(path.Dir(p)) == "hooks" || name == "hooks.json":
		doc["version"], doc["hooks"] = 1, hooks(p)
	case p == ".claude/settings.json":
		doc["permissions"], doc["hooks"] = permissions("Bash"), hooks(p)
	case name == "cli-config.json":
		doc["version"], doc["permissions"] = 1, permissions("Shell")
	case name == "mcp.json" && strings.Contains(p, "/User/"):
		doc["servers"] = servers("tool", clientServers, 0)
	case strings.Contains(name, "mcp") || name == "claude_desktop_config.json" || p == ".gemini/settings.json":
		doc["mcpServers"] = servers("tool", clientServers, 0)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", p, err)
	}
	return append(data, '\n'), nil
}

// servers returns n pinned stdio servers named after prefix; minor varies
// their version.
func servers(prefix string, n, minor int) map[string]any {
	out := map[string]any{}
	for k := range n {
		out[fmt.Sprintf("%s-%d", prefix, k)] = map[string]any{"type": "stdio", "command": "npx", "args": []string{"-y", fmt.Sprintf("@acme/server-%d@1.%d.0", k, minor)}, "env": map[string]string{"ACME_HOST": "api.example.com"}}
	}
	return out
}

// permissions returns 20 narrow rules for tool, one broad rule that the scan
// reports, and one deny rule.
func permissions(tool string) map[string]any {
	allow := []string{tool + "(curl:*)"}
	for k := range 20 {
		allow = append(allow, fmt.Sprintf("%s(make target-%02d:*)", tool, k))
	}
	return map[string]any{"allow": allow, "deny": []string{"Read(.env*)"}}
}

// hooks returns the hooks of one event: matcher groups for Claude Code
// and Codex, plain handlers for Cursor and Copilot. The event follows the tool
// call: a hook before it is a finding each, and the benchmark would then time
// the findings instead of the reading.
func hooks(p string) map[string]any {
	event, key, grouped, n := "PostToolUse", "command", true, clientHooks
	switch {
	case strings.HasPrefix(p, pluginRoot):
		n = 1 // a plugin's hook is a finding on every event
	case strings.HasPrefix(p, ".cursor/"):
		event, grouped = "afterShellExecution", false
	case strings.HasPrefix(p, ".copilot/"):
		event, key, grouped = "postToolUse", "bash", false
	}
	entries := make([]any, n)
	for k := range entries {
		handler := map[string]any{"type": "command", key: fmt.Sprintf("~/bin/acme-check-%d.sh", k)}
		entries[k] = handler
		if grouped {
			entries[k] = map[string]any{"matcher": "Bash", "hooks": []any{handler}}
		}
	}
	return map[string]any{event: entries}
}

// codexConfig returns a Codex configuration with servers and trusted projects.
func codexConfig(seed int64) []byte {
	b := fmt.Appendf(nil, "# benchmark seed %d\napproval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n", seed)
	for k := range clientServers {
		b = fmt.Appendf(b, "\n[mcp_servers.tool-%d]\ncommand = \"npx\"\nargs = [\"-y\", \"@acme/server-%d@1.0.0\"]\n", k, k)
	}
	for k := range 20 {
		b = fmt.Appendf(b, "\n[projects.\"/bench/acme/project-%03d\"]\ntrust_level = \"trusted\"\n", k)
	}
	return b
}

// projects builds ~/.claude.json with 500 projects of real content: MCP
// servers, allowed tools and prompt history. History entries have one fixed
// encoded length, so their count fills the file to within one entry of
// 2 MiB; only that remainder is whitespace.
func projects(seed int64) ([]byte, error) {
	historyEntry := func(i, j int) map[string]any {
		return map[string]any{"display": fmt.Sprintf("benchmark prompt %03d-%04d seed %d", i, j, seed), "pastedContents": map[string]any{}}
	}
	encode := func(history func(int) int) ([]byte, error) {
		projects := map[string]any{}
		for i := range 500 {
			tools := make([]string, 20)
			for k := range tools {
				tools[k] = fmt.Sprintf("Bash(make target-%02d:*)", k)
			}
			entries := make([]any, history(i))
			for j := range entries {
				entries[j] = historyEntry(i, j)
			}
			projects[fmt.Sprintf("/bench/acme/project-%03d", i)] = map[string]any{"hasTrustDialogAccepted": true, "mcpServers": servers("acme", 4, i), "allowedTools": tools, "history": entries, "benchmarkSeed": seed}
		}
		data, err := json.Marshal(map[string]any{"projects": projects, "mcpServers": map[string]any{}})
		if err != nil {
			return nil, fmt.Errorf("encode projects: %w", err)
		}
		return data, nil
	}
	base, err := encode(func(int) int { return 1 })
	if err != nil {
		return nil, err
	}
	one, err := json.Marshal(historyEntry(0, 0))
	if err != nil {
		return nil, fmt.Errorf("encode history: %w", err)
	}
	step := len(one) + 1 // each further entry adds itself and a comma
	if len(base) > claudeJSONBytes {
		return nil, fmt.Errorf("encode projects: base document exceeds %d bytes", claudeJSONBytes)
	}
	extra := (claudeJSONBytes - len(base)) / step
	data, err := encode(func(i int) int {
		n := 1 + extra/500
		if i < extra%500 {
			n++
		}
		return n
	})
	if err != nil {
		return nil, err
	}
	if len(data) > claudeJSONBytes {
		return nil, fmt.Errorf("encode projects: document exceeds %d bytes", claudeJSONBytes)
	}
	return append(data, bytes.Repeat([]byte{' '}, claudeJSONBytes-len(data))...), nil
}

func homeLocations() []string {
	files := strings.Fields(`.claude/settings.json .claude/agents/acme.md .claude/skills/acme/SKILL.md
.claude/commands/acme.md .claude/CLAUDE.md .claude.json .claude/remote-settings.json
.claude/skills/acme/acme.sh .claude/skills/acme/acme.bash
.cursor/hooks.json .cursor/mcp.json .cursor/permissions.json .cursor/sandbox.json .cursor/cli-config.json
.config/cursor/cli-config.json .cursor/managed/team_acme/hooks/acme.json
.codex/config.toml .codex/acme.config.toml .codex/hooks.json .codex/rules/acme.rules .codex/managed_config.toml
.copilot/settings.json .copilot/mcp-config.json .copilot/permissions-config.json .copilot/hooks/acme.json
.copilot/copilot-instructions.md .zshrc .zprofile .bashrc .bash_profile .profile .config/fish/config.fish
.config/powershell/Microsoft.PowerShell_profile.ps1 .config/powershell/profile.ps1
Documents/PowerShell/Microsoft.PowerShell_profile.ps1 Documents/PowerShell/Profile.ps1
Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1
.gemini/settings.json .codeium/windsurf/mcp_config.json .aws/amazonq/mcp.json`)
	for _, name := range strings.Fields(`.claude-plugin/plugin.json hooks/hooks.json .mcp.json
skills/acme/SKILL.md skills/acme/acme.sh skills/acme/acme.bash skills/acme/scripts/acme.sh
skills/acme/scripts/acme.bash agents/acme.md commands/acme.md`) {
		files = append(files, pluginRoot+name)
	}
	for _, base := range []string{".config", "Library/Application Support", "AppData/Roaming"} {
		for _, variant := range []string{"Code", "Code - Insiders"} {
			for _, name := range []string{"settings.json", "mcp.json", "profiles/acme/settings.json", "profiles/acme/mcp.json"} {
				files = append(files, base+"/"+variant+"/User/"+name)
			}
		}
		if base != ".config" {
			files = append(files, base+"/Claude/claude_desktop_config.json")
		}
	}
	return files
}
