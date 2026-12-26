// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpdiscover

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
)

func writePolicy(tb testing.TB, path, data string) {
	tb.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		tb.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		tb.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			tb.Error(err)
		}
	}()
	if err := root.WriteFile(filepath.Base(path), []byte(data), 0o600); err != nil {
		tb.Fatal(err)
	}
}

func TestMCPDiscovery(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	writePolicy(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"acme":{"command":"node","args":["server.js"]}}}`)
	writePolicy(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{"docs":{"type":"http","url":"https://example.com/mcp"}}}`)
	resolver, err := paths.New(paths.Env{OS: "linux", Home: home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: func(p string) bool { st, e := os.Stat(p); return e == nil && st.IsDir() }})
	if err != nil {
		t.Fatal(err)
	}
	rows := []discover.Row{}
	for _, row := range discover.Table() {
		if row.Client == claudeClient && row.NotRead == "" && slices.Contains(row.Nodes, "mcp_server") {
			if row.Base == discover.BaseSystem {
				row.Path = discover.PerOS{Linux: filepath.Join(home, "managed-mcp.json")}
			}
			rows = append(rows, row)
		}
	}
	writePolicy(t, filepath.Join(home, "managed-mcp.json"), `{"mcpServers":{"managed":{"url":"https://example.com/managed"}}}`)
	servers, err := discoverClaudeMCP(t.Context(), resolver, "linux", repo, rows)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(servers)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "server.js") || !strings.Contains(string(b), "https://example.com/mcp") || !strings.Contains(string(b), "https://example.com/managed") {
		t.Fatal("missing discovery", string(b))
	}
	writePolicy(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{"bad":{"args":false}}}`)
	if _, err := discoverClaudeMCP(t.Context(), resolver, "linux", repo, rows); err == nil {
		t.Fatal("unparsed discovery accepted")
	}
	writePolicy(t, filepath.Join(repo, ".mcp.json"), strings.Repeat(" ", int(discover.MaxCandidateBytes)+1))
	if _, err := discoverClaudeMCP(t.Context(), resolver, "linux", repo, rows); err == nil {
		t.Fatal("oversized discovery accepted")
	}
	writePolicy(t, filepath.Join(repo, ".mcp.json"), `{}`)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := discoverClaudeMCP(canceled, resolver, "linux", repo, rows); err == nil {
		t.Fatal("canceled discovery accepted")
	}
}

// TestMCPDiscoveryNodeOrder: a project entry of ~/.claude.json must not change the launch
// context of a user server read after it from the same file.
func TestMCPDiscoveryNodeOrder(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	user := `"mcpServers":{"acme":{"command":"node","args":["` + repo + `/server.js"]}}`
	local := `"projects":{"` + repo + `":{"mcpServers":{"docs":{"type":"http","url":"https://example.com/mcp"}}}}`
	resolver, err := paths.New(paths.Env{OS: "linux", Home: home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: func(p string) bool { st, e := os.Stat(p); return e == nil && st.IsDir() }})
	if err != nil {
		t.Fatal(err)
	}
	rows := []discover.Row{}
	for _, row := range discover.Table() {
		if row.Client == claudeClient && row.NotRead == "" && slices.Contains(row.Nodes, "mcp_server") && row.Base != discover.BaseSystem {
			rows = append(rows, row)
		}
	}
	for _, order := range [][]string{{user, local}, {local, user}} {
		writePolicy(t, filepath.Join(home, ".claude.json"), "{"+order[0]+","+order[1]+"}")
		servers, err := discoverClaudeMCP(t.Context(), resolver, "linux", repo, rows)
		if err != nil {
			t.Fatal("discovery depends on node order:", err)
		}
		names := []string{}
		for _, s := range servers {
			names = append(names, s.Name)
			if s.Name == "acme" && s.Context.Workspace != "" {
				t.Fatal("user server took the project context")
			}
		}
		slices.Sort(names)
		if diff := cmp.Diff([]string{"acme", "docs"}, names); diff != "" {
			t.Fatal("servers (-want +got):", diff)
		}
	}
}

// TestMCPDiscoveryOtherProject: a local entry of another project in ~/.claude.json is not
// configured for this repository, and never for a user or system install.
func TestMCPDiscoveryOtherProject(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	writePolicy(t, filepath.Join(home, ".claude.json"), `{"projects":{"/work/other":{"mcpServers":{"docs":{"type":"http","url":"https://example.com/mcp"}}}}}`)
	resolver, err := paths.New(paths.Env{OS: "linux", Home: home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: func(p string) bool { st, e := os.Stat(p); return e == nil && st.IsDir() }})
	if err != nil {
		t.Fatal(err)
	}
	rows := []discover.Row{}
	for _, row := range discover.Table() {
		if row.Client == claudeClient && row.NotRead == "" && slices.Contains(row.Nodes, "mcp_server") && row.Base != discover.BaseSystem {
			rows = append(rows, row)
		}
	}
	for _, root := range []string{repo, ""} {
		servers, err := discoverClaudeMCP(t.Context(), resolver, "linux", root, rows)
		if err != nil {
			t.Fatal(err)
		}
		// The compiler reads nil as "not discovered", so an empty result must not be nil.
		if servers == nil || len(servers) != 0 {
			t.Fatalf("repo %q: servers = %#v, want an empty, non-nil list", root, servers)
		}
	}
	if _, err := DiscoverClaudeMCP(t.Context(), resolver, "linux", "relative"); !errors.Is(err, compile.ErrInput) {
		t.Fatal("relative repository accepted:", err)
	}
	if _, err := DiscoverClaudeMCP(t.Context(), nil, "linux", ""); !errors.Is(err, compile.ErrInput) {
		t.Fatal("missing resolver accepted:", err)
	}
}
