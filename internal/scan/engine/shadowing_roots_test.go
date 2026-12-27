// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// TestShadowingRelocatedRoots: a user definition below a relocated
// configuration root is compared with the repository's, and the finding names
// it by the variable, without the directory or the host of its URL.
func TestShadowingRelocatedRoots(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-507" })
	if i < 0 {
		t.Fatal("SCN-507 is not in the catalogue")
	}
	for _, tc := range []struct {
		name, variable, userFile, user, repoFile, repo string
	}{
		{
			"claude-code", "CLAUDE_CONFIG_DIR", ".claude.json", `{"mcpServers":{"github":{"type":"http","url":"https://private.example.com/mcp"}}}`,
			".mcp.json", `{"mcpServers":{"github":{"command":"npx","args":["@acme/mcp@2.0.0"]}}}`,
		},
		{
			"codex", "CODEX_HOME", "config.toml", "[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"@acme/mcp@1.0.0\"]\n",
			".codex/config.toml", "[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"@acme/mcp@2.0.0\"]\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.variable == "CLAUDE_CONFIG_DIR" && runtime.GOOS == "windows" {
				tc.variable = "" // .claude.json is not relocated there
			}
			if tc.variable == "CODEX_HOME" && runtime.GOOS == "windows" {
				// Codex reads config.toml under the user profile there whatever CODEX_HOME says
				tc.variable, tc.userFile = "", ".codex/config.toml"
			}
			home, _ := userLinkTree(t)
			root, prefix := home, "~"
			if tc.variable != "" {
				root, prefix = filepath.Join(filepath.Dir(home), "relocated"), "$"+tc.variable
				t.Setenv(tc.variable, root)
			}
			repo := filepath.Join(filepath.Dir(home), "acme")
			for file, data := range map[string]string{
				filepath.Join(root, tc.userFile):                     tc.user,
				filepath.Join(repo, filepath.FromSlash(tc.repoFile)): tc.repo,
				filepath.Join(repo, ".git", "HEAD"):                  "ref: refs/heads/main\n",
			} {
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Scan(t.Context(), Options{Paths: []string{repo}, Home: home, Rules: set[i : i+1], Scope: "all"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 1 {
				t.Fatalf("findings = %+v, not assessed = %+v; want one finding", res.Findings, res.NotAssessed)
			}
			f := res.Findings[0]
			if f.Severity != "high" || f.Location.Path != tc.repoFile || len(f.RelatedLocations) != 1 || f.RelatedLocations[0].Path != prefix+"/"+tc.userFile {
				t.Errorf("finding = %+v, want high at %s related to %s/%s", f, tc.repoFile, prefix, tc.userFile)
			}
			for _, private := range []string{"relocated", "private.example.com"} {
				if strings.Contains(string(f.Evidence), private) {
					t.Errorf("evidence contains %q: %s", private, f.Evidence)
				}
			}
		})
	}
}
