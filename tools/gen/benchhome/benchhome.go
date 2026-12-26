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
		data := []byte("# Benchmark fixture\n")
		switch filepath.Ext(p) {
		case ".json":
			data = fmt.Appendf(nil, "{\"benchmarkSeed\":%d}\n", seed)
		case ".toml":
			data = []byte("approval_policy = \"on-request\"\n")
		}
		if p == ".claude.json" {
			data, err = projects(seed)
			if err != nil {
				return err
			}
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
			servers := map[string]any{}
			for k := range 4 {
				servers[fmt.Sprintf("acme-%d", k)] = map[string]any{"type": "stdio", "command": "npx", "args": []string{"-y", fmt.Sprintf("@acme/server-%d@1.%d.0", k, i)}, "env": map[string]string{"ACME_HOST": "api.example.com"}}
			}
			tools := make([]string, 20)
			for k := range tools {
				tools[k] = fmt.Sprintf("Bash(make target-%02d:*)", k)
			}
			entries := make([]any, history(i))
			for j := range entries {
				entries[j] = historyEntry(i, j)
			}
			projects[fmt.Sprintf("/bench/acme/project-%03d", i)] = map[string]any{"hasTrustDialogAccepted": true, "mcpServers": servers, "allowedTools": tools, "history": entries, "benchmarkSeed": seed}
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
.claude/plugins/.claude-plugin/plugin.json .claude/plugins/hooks/hooks.json .claude/plugins/.mcp.json
.claude/plugins/skills/acme/SKILL.md .claude/plugins/skills/acme/acme.sh .claude/plugins/skills/acme/acme.bash
.claude/plugins/skills/acme/scripts/acme.sh .claude/plugins/skills/acme/scripts/acme.bash
.claude/plugins/agents/acme.md .claude/plugins/commands/acme.md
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
