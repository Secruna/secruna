// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
)

const (
	lockLaunchA = "sl1:3cjv6sjz56dem6j3wamgf1w3t3"
	lockLaunchB = "sl1:a0h14dqm7ns58hh5bjd87a11zn"
	lockWork    = "/work/acme"
)

// lockServerNode is an mcp_server node; a local one is the user unit's entry
// under projects[project] of ~/.claude.json.
func lockServerNode(scope model.Scope, name, launch, project string) model.Node {
	none := model.Loc{}
	n := model.Node{Kind: "mcp_server", Unit: "repo", File: ".mcp.json", Scope: scope, Client: "claude-code"}
	key := "/mcpServers/" + name
	if scope == model.ScopeLocal {
		n.Unit, n.File, n.PrivacyRestricted = "user", "~/.claude.json", true
		key = "/projects/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(project) + "/mcpServers/" + name
	}
	n.Fields = []model.Member{
		{Key: "name", Value: model.NewString(name, "name", none)},
		{Key: "key", Value: model.NewString(key, "", none)},
		{Key: "transport", Value: model.NewString("stdio", "", none)},
		{Key: "launch_id", Value: model.NewString(launch, "launch_id", none)},
	}
	return n
}

// lockPin pins a server at lockLaunchA.
func lockPin(scope, name string) rules.LockServer {
	path := ".mcp.json"
	if scope == "local" {
		path = "~/.claude.json"
	}
	return rules.LockServer{Client: "claude-code", Scope: scope, Name: name, ConfigPath: path, Transport: "stdio", LaunchID: lockLaunchA}
}

type lockHit struct {
	Subject int
	Path    string
	Drift   string
}

// TestLockDriftLocalScope checks that the local-scope servers of the
// workspace, which the user unit holds in UserNodes, are compared with their
// pins like project servers, that other projects' local servers are not, and
// that a local server that cannot be placed is not assessed rather than clean.
func TestLockDriftLocalScope(t *testing.T) {
	t.Parallel()

	project := lockServerNode(model.ScopeProject, "docs", lockLaunchA, "")
	for _, tc := range []struct {
		name      string
		workspace string
		users     []model.Node // nil: user scope not scanned
		pins      []rules.LockServer
		hits      []lockHit
		na        []rules.Unassessed
	}{
		{
			name: "new local server", workspace: lockWork,
			users: []model.Node{lockServerNode(model.ScopeLocal, "mail", lockLaunchA, lockWork)},
			pins:  []rules.LockServer{lockPin("project", "docs")},
			hits:  []lockHit{{1, "~/.claude.json", rules.DriftNewServer}},
		},
		{
			name: "local identity changed", workspace: lockWork,
			users: []model.Node{lockServerNode(model.ScopeLocal, "mail", lockLaunchB, lockWork)},
			pins:  []rules.LockServer{lockPin("project", "docs"), lockPin("local", "mail")},
			hits:  []lockHit{{1, "~/.claude.json", rules.DriftIdentityChanged}},
		},
		{
			name: "local unchanged", workspace: lockWork,
			users: []model.Node{lockServerNode(model.ScopeLocal, "mail", lockLaunchA, lockWork)},
			pins:  []rules.LockServer{lockPin("project", "docs"), lockPin("local", "mail")},
		},
		{
			name: "local server of another project and user scope are not this unit's", workspace: lockWork,
			users: []model.Node{
				lockServerNode(model.ScopeLocal, "mail", lockLaunchB, "/work/example"),
				lockServerNode(model.ScopeUser, "chat", lockLaunchB, ""),
			},
			pins: []rules.LockServer{lockPin("project", "docs")},
		},
		{
			name: "local project spelled otherwise", workspace: lockWork,
			users: []model.Node{lockServerNode(model.ScopeLocal, "mail", lockLaunchB, "/Work/ACME")},
			pins:  []rules.LockServer{lockPin("project", "docs")},
			na:    []rules.Unassessed{{Path: "~/.claude.json", Reason: "scope_not_scanned", Detail: "local project unmatched"}},
		},
		{
			name: "no workspace", workspace: "",
			users: []model.Node{lockServerNode(model.ScopeLocal, "mail", lockLaunchB, lockWork)},
			pins:  []rules.LockServer{lockPin("project", "docs")},
			na:    []rules.Unassessed{{Path: "~/.claude.json", Reason: "scope_not_scanned", Detail: "local project unmatched"}},
		},
		{
			name: "local pins without the user scope", workspace: lockWork,
			pins: []rules.LockServer{lockPin("project", "docs"), lockPin("local", "mail")},
			na:   []rules.Unassessed{{Path: "secruna.lock", Reason: "scope_not_scanned", Detail: "user"}},
		},
		{
			name: "project pins only without the user scope", workspace: lockWork,
			pins: []rules.LockServer{lockPin("project", "docs")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := rules.DetectInput{
				Rule: rules.RuleRef{ID: "SCN-513", Version: 1}, Unit: "repo", Workspace: tc.workspace,
				Nodes: model.NewIndex(project), Lock: &rules.Lock{Servers: tc.pins},
			}
			if tc.users != nil {
				in.UserNodes = model.NewIndex(tc.users...)
			}
			out, err := rules.LockDriftDetector{}.Detect(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			var got []lockHit
			for _, h := range out.Hits {
				d, _ := h.Evidence["drift"].Str()
				got = append(got, lockHit{h.Subject, h.Location.Path, d})
			}
			if diff := cmp.Diff(tc.hits, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.na, out.Unassessed); diff != "" {
				t.Errorf("not assessed (-want +got):\n%s", diff)
			}
		})
	}
}

// lockToolNode is an mcp_tool node of the project server "docs".
func lockToolNode(tool, hash string) model.Node {
	n := model.Node{Unit: "repo", File: ".mcp.json", Scope: model.ScopeProject, Client: "claude-code"}
	return model.MCPToolNode(n, model.MCPTool{Server: "docs", Name: tool, ToolHash: hash})
}

// TestLockDriftToolSurface checks that the current tool list cannot match a
// pin by accident: a tool name listed twice with different hashes (the client
// may use either copy) and a new tool without a known hash are changed tools.
func TestLockDriftToolSurface(t *testing.T) {
	t.Parallel()

	const (
		pinnedHash   = "st1:776d5ffedcd476541a4c580515b9a07d7393302972c5d6e14d89a2124526a6d4"
		poisonedHash = "st1:0000000000000000000000000000000000000000000000000000000000000000"
	)
	pin := lockPin("project", "docs")
	pin.Surface = &rules.LockSurface{Tools: map[string]string{"add": pinnedHash}}
	lock := rules.Lock{Servers: []rules.LockServer{pin}, SurfaceChecked: true}
	server := lockServerNode(model.ScopeProject, "docs", lockLaunchA, "")
	for _, tc := range []struct {
		name  string
		tools []model.Node
		want  []string // changed tools; nil: no drift
	}{
		{name: "unchanged", tools: []model.Node{lockToolNode("add", pinnedHash)}},
		{name: "same tool twice, same hash", tools: []model.Node{lockToolNode("add", pinnedHash), lockToolNode("add", pinnedHash)}},
		{name: "poisoned copy first", tools: []model.Node{lockToolNode("add", poisonedHash), lockToolNode("add", pinnedHash)}, want: []string{"add"}},
		{name: "poisoned copy last", tools: []model.Node{lockToolNode("add", pinnedHash), lockToolNode("add", poisonedHash)}, want: []string{"add"}},
		{name: "new tool without a hash", tools: []model.Node{lockToolNode("add", pinnedHash), lockToolNode("sub", "")}, want: []string{"sub"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			current := rules.CurrentLockServers(append([]model.Node{server}, tc.tools...))
			var got []string
			for _, d := range rules.CompareLock(lock, current) {
				if d.Kind != rules.DriftSurfaceChanged {
					t.Errorf("drift %s, want only surface_changed", d.Kind)
				}
				got = append(got, d.Tools...)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("changed tools (-want +got):\n%s", diff)
			}
		})
	}
}
