// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

const pluginRoot = "~/.claude/plugins/cache/acme/lint/1.0.0/"

func pluginUnit(rel, format, data string) UnitInput {
	return UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
		Path: pluginRoot + rel, Client: ClientClaudeCode, Scope: model.ScopeUser, Format: format, Parsed: true, Data: []byte(data),
	}}}
}

// A manifest component that the scan does not model (a file outside the
// default layout, an inline definition, a value of an unexpected type) is
// recorded as unparsed for the kinds it would have produced; a component at
// its default location, or an empty one, is not. The manifest node is
// emitted either way.
func TestPluginManifestUnreadComponents(t *testing.T) {
	t.Parallel()
	hook := []string{KindHook, KindCommand}
	mcp := []string{KindMCPServer, KindCommand}
	docs := []string{KindAgentDoc, KindInstructionFile, KindHook, KindCommand}
	for name, tc := range map[string]struct {
		data string
		want []string
	}{
		"no components":            {`{"name":"lint"}`, nil},
		"default paths":            {`{"hooks":"./hooks/hooks.json","mcpServers":".mcp.json","commands":["./commands/","./commands/a.md"],"agents":"./agents/a.md","skills":["./skills","./skills/fmt"]}`, nil},
		"empty and null":           {`{"hooks":{},"mcpServers":{},"commands":[],"agents":null}`, nil},
		"custom hooks path":        {`{"hooks":"./config/hooks.json"}`, hook},
		"one custom path of a set": {`{"hooks":["./hooks/hooks.json","./extra.json"]}`, hook},
		"custom MCP path":          {`{"mcpServers":"./config/mcp.json"}`, mcp},
		"custom commands":          {`{"commands":["./extra/check.md"]}`, docs},
		"nested default directory": {`{"commands":"./commands/sub/check.md"}`, docs},
		"custom agents":            {`{"agents":"./extra/a.md"}`, docs},
		"custom skills":            {`{"skills":"./extra"}`, docs},
		"path leaving the plugin":  {`{"hooks":"./hooks/../../hooks/hooks.json"}`, hook},
		"inline hooks":             {`{"hooks":{"Stop":[]}}`, hook},
		"inline MCP servers":       {`{"mcpServers":{"acme":{"command":"acme"}}}`, mcp},
		"inline object in a list":  {`{"mcpServers":[{"acme":{"command":"acme"}}]}`, mcp},
		"wrong type":               {`{"hooks":true}`, hook},
		"hooks and MCP servers":    {`{"mcpServers":"./m.json","hooks":"./h.json"}`, []string{KindHook, KindCommand, KindMCPServer}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := pluginUnit(".claude-plugin/plugin.json", "json", tc.data)
			got := ModelDocs(context.Background(), u)
			if len(got.Nodes) != 1 || got.Nodes[0].Kind != KindAgentDoc || len(got.Diagnostics) != 0 {
				t.Errorf("nodes %+v, diagnostics %+v; want the manifest node only", got.Nodes, got.Diagnostics)
			}
			var want []Unparsed
			if tc.want != nil {
				want = []Unparsed{{Unit: "user", Path: u.Files[0].Path, Kinds: tc.want}}
			}
			if diff := cmp.Diff(want, got.Unparsed); diff != "" {
				t.Errorf("unparsed (-want +got):\n%s", diff)
			}
		})
	}
}

// A plugin .mcp.json with its servers at the top level is not modelled: it
// is a diagnostic and an unparsed record, never a file without servers. A
// file with mcpServers, without any server, or that is no JSON object gets no
// record here (the MCP producer reports the last), nor does a project
// .mcp.json, whose format requires mcpServers.
func TestPluginMCPFlatForm(t *testing.T) {
	t.Parallel()
	const flat = `{"acme":{"command":"sh","args":["-c","acme"]}}`
	file := func(data string) UnitInput { return pluginUnit(".mcp.json", "json", data) }
	project := file(flat)
	project.Files[0].Path, project.Files[0].Scope = ".mcp.json", model.ScopeProject
	for name, tc := range map[string]struct {
		u    UnitInput
		want bool
	}{
		"flat":              {file(flat), true},
		"flat and scalar":   {file(`{"version":1,"acme":{"url":"https://example.com/mcp"}}`), true},
		"mcpServers":        {file(`{"mcpServers":{"acme":{"command":"acme"}}}`), false},
		"empty":             {file(`{}`), false},
		"scalars only":      {file(`{"version":1}`), false},
		"not an object":     {file(`[]`), false},
		"project .mcp.json": {project, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := ModelCommands(context.Background(), tc.u, CommandInput{})
			var want []Unparsed
			if tc.want {
				want = []Unparsed{{Unit: "user", Path: tc.u.Files[0].Path, Kinds: []string{KindMCPServer, KindCommand}}}
			}
			if diff := cmp.Diff(want, got.Unparsed); diff != "" {
				t.Errorf("unparsed (-want +got):\n%s", diff)
			}
			if n := len(got.Diagnostics); (n == 1) != tc.want || n > 1 {
				t.Errorf("diagnostics %+v, want one: %v", got.Diagnostics, tc.want)
			}
		})
	}
}

// A script bundled with a plugin skill yields command nodes with source_kind
// plugin, like a script bundled with a user skill.
func TestPluginSkillScriptCommands(t *testing.T) {
	t.Parallel()
	u := pluginUnit("skills/fmt/scripts/setup.sh", "line", "#!/bin/sh\necho ready\n")
	got := ModelCommands(context.Background(), u, CommandInput{})
	if len(got.Nodes) != 1 {
		t.Fatalf("nodes %+v, want one", got.Nodes)
	}
	if s := cmdShow(field(t, got.Nodes[0], "source_kind")); s != sourcePlugin {
		t.Errorf("source_kind %q, want %q", s, sourcePlugin)
	}
}
