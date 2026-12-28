// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// TestClientManagedPolicy: a managed file, or the cache of the managed
// settings, marks every record of its client in the unit. No other record has
// the member: policy sources that are not files are not read, so the absence
// of a file does not show that there is no policy.
func TestClientManagedPolicy(t *testing.T) {
	t.Parallel()

	got := map[string]bool{}
	for _, c := range clients([]ConfigFile{
		{Unit: "user", Client: "claude-code", Scope: "user", Path: "~/.claude/settings.json"},
		{Unit: "user", Client: "claude-code", Scope: "managed", Path: "/etc/claude-code/managed-settings.json"},
		{Unit: "user:laptop", Client: "claude-code", Scope: "user", Path: "~/.claude/remote-settings.json"},
		{Unit: "user", Client: "cursor", Scope: "user", Path: "~/.cursor/mcp.json"},
		{Unit: acmeUnit, Client: "claude-code", Scope: "project", Path: ".claude/settings.json"},
		{Unit: acmeUnit, Client: "cursor", Scope: "project", Path: "docs/remote-settings.json"},
	}, nil) {
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}

		if strings.Contains(string(data), `"managed_policy_present":false`) {
			t.Errorf("the absence of a policy is claimed: %s", data)
		}

		got[c.Unit+" "+c.Client+" "+c.Scope] = strings.Contains(string(data), `"managed_policy_present":true`)
	}

	want := map[string]bool{
		"user claude-code user": true, "user claude-code managed": true, "user:laptop claude-code user": true,
		"user cursor user": false, acmeUnit + " claude-code project": false, acmeUnit + " cursor project": false,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("managed_policy_present (-want +got):\n%s", diff)
	}
}

// scriptNodes are the command nodes of the repository script name.
func scriptNodes(t *testing.T, name, script string) []model.Node {
	t.Helper()

	return parse.ModelCommands(t.Context(), parse.UnitInput{
		ID: acmeUnit, Kind: "repository", OS: "linux", Mode: "local",
		Files: []parse.FileInput{{
			Path: name, Scope: model.ScopeProject, Format: "line", Parsed: true, Size: int64(len(script)), Data: []byte(script),
		}},
	}, parse.CommandInput{}).Nodes
}

// TestPublishTooling: one record per program and sub-command, sorted, with
// every script that holds it. Arguments and the directory of a program are
// never kept, and other commands give nothing.
func TestPublishTooling(t *testing.T) {
	t.Parallel()

	nodes := append(scriptNodes(t, "scripts/b.sh", "npm ci && /tmp/x/bin/npm publish --tag acme-next\nterraform apply -var a=b\n"),
		scriptNodes(t, "scripts/a.sh", "npm publish\nnpm publish --dry-run=false\nls\n")...)

	want := []PublishTool{
		{Unit: acmeUnit, Program: "npm", Subcommand: "publish", Sources: []string{"scripts/a.sh", "scripts/b.sh"}},
		{Unit: acmeUnit, Program: "terraform", Subcommand: "apply", Sources: []string{"scripts/b.sh"}},
	}
	if diff := cmp.Diff(want, publishTooling(nodes)); diff != "" {
		t.Errorf("publish_tooling (-want +got):\n%s", diff)
	}

	if got := publishTooling(scriptNodes(t, "scripts/c.sh", "ls\n")); got != nil {
		t.Errorf("a script without a publish command gives %v", got)
	}

	// Only the lines of scripts count, not those of profiles or hooks.
	for i := range nodes {
		for j := range nodes[i].Fields {
			if nodes[i].Fields[j].Key == "source_kind" {
				nodes[i].Fields[j].Value = model.NewString("profile_line", "", model.Loc{})
			}
		}
	}

	if got := publishTooling(nodes); got != nil {
		t.Errorf("commands outside repository scripts give %v", got)
	}
}
