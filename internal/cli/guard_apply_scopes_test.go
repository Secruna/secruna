// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// TestBuiltinSecretsCoverActionSecrets: the secrets globs that guard apply writes to the native deny list are a copy
// of pkg/action's list (guard-classification §4.4, row secrets). For each operating system, a path for every entry
// of that list is in pkg/action's secrets scope and is matched by a glob of the copy, so the copy cannot drift.
func TestBuiltinSecretsCoverActionSecrets(t *testing.T) {
	home := []string{
		".ssh/id_x", ".aws/credentials", ".azure/a", ".config/gcloud/a", ".kube/config", ".kube/a.yaml",
		".gnupg/a", ".netrc", ".npmrc", ".yarnrc.yml", ".pypirc", ".docker/config.json", ".git-credentials",
		".config/gh/hosts.yml", ".config/git/credentials", ".terraform.d/credentials.tfrc.json", ".vault-token",
		".claude.json", ".claude/.credentials.json", ".codex/auth.json", ".cursor/cli-config.json",
		".copilot/mcp-oauth-config/a", ".copilot/mcp-secrets/a",
	}
	anywhere := []string{
		".env", ".env.local", ".envrc", "a.pem", "a.key", "a.p12", "a.pfx", "id_rsa", "id_rsa.pub",
		"id_ed25519", "id_ed25519.pub", "id_ecdsa", "id_ecdsa.pub", ".secrets/a",
	}
	for _, tc := range []struct {
		goos, home, root string
		home2, abs       []string
	}{
		{goos: "linux", home: "/home/u", root: "/w/", home2: []string{".local/share/keyrings/login.keyring"}},
		{
			goos: "darwin", home: "/Users/u", root: "/w/", home2: []string{"Library/Keychains/login.keychain-db"},
			abs: []string{"/Library/Keychains/System.keychain"},
		},
		{goos: "windows", home: `C:\Users\u`, root: "c:/w/", home2: []string{
			"AppData/Roaming/Microsoft/Credentials/a",
			"AppData/Local/Microsoft/Credentials/a", "AppData/Roaming/gcloud/a",
		}},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			ctx := action.PathContext{OS: tc.goos, Home: tc.home}
			scopes, err := action.NewScopes(ctx, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			var globs []*action.Glob
			for _, g := range builtinScopesFor(tc.goos, "/s", "/bin/secruna")["secrets"] {
				compiled, err := action.CompileGlob(g, ctx)
				if err != nil {
					t.Fatalf("glob %s: %v", g, err)
				}
				globs = append(globs, compiled)
			}
			probes := tc.abs
			for _, p := range append(home, tc.home2...) {
				probes = append(probes, "~/"+p)
			}
			for _, p := range anywhere {
				probes = append(probes, tc.root+p)
			}
			for _, probe := range probes {
				p, info := action.NormalisePath(probe, ctx)
				if info.Unresolved || !scopes.InScope(p, action.ScopeSecrets) {
					t.Fatalf("%s is not in pkg/action's secrets scope; the probe list is stale", probe)
				}
				matched := false
				for _, g := range globs {
					matched = matched || g.Match(p)
				}
				if !matched {
					t.Errorf("%s is a secret for pkg/action but not in guard apply's native deny list", probe)
				}
			}
		})
	}
}

// TestBuiltinGuardScopeCoversProtectedSet: the guard globs of the native deny list cover the files that switch
// Guard off or replace it, for each operating system: Guard's home, the binary and its package directories, and the
// user, repository and managed configuration of every client. Ordinary files stay writable.
func TestBuiltinGuardScopeCoversProtectedSet(t *testing.T) {
	all := []string{
		"~/.claude/settings.json", "~/.cursor/hooks.json", "~/.cursor/cli-config.json", "~/.codex/config.toml",
		"~/.codex/hooks.json", "~/.codex/rules/secruna.rules",
		"{r}/w/.secruna/policy.yaml", "{r}/w/.claude/settings.json", "{r}/w/.claude/settings.local.json",
		"{r}/w/.cursor/hooks.json", "{r}/w/.cursor/cli.json", "{r}/w/.codex/config.toml", "{r}/w/.codex/hooks.json",
		"{r}/opt/homebrew/Cellar/secruna/1.0.0/bin/secruna", "{r}/w/node_modules/@secruna/cli/bin/secruna",
		"{r}/s/policy.yaml", "{r}/b/secruna", // no real directory: /bin is a link on many Linux hosts
	}
	for _, tc := range []struct {
		goos, home, root string
		managed          []string
	}{
		{goos: "linux", home: "/home/u", managed: []string{
			"/etc/secruna/policy.yaml", "/etc/claude-code/managed-settings.json",
			"/etc/claude-code/managed-settings.d/50-secruna.json", "/etc/cursor/hooks.json", "/etc/codex/requirements.toml",
			"~/.config/systemd/user/secruna-sync.timer",
		}},
		{goos: "darwin", home: "/Users/u", managed: []string{
			"/etc/secruna/policy.yaml", "/Library/Application Support/ClaudeCode/managed-settings.json",
			"/Library/Application Support/ClaudeCode/managed-settings.d/50-secruna.json",
			"/Library/Application Support/Cursor/hooks.json", "/etc/codex/requirements.toml",
			"~/Library/LaunchAgents/com.secruna.sync.plist",
		}},
		{goos: "windows", home: `C:\Users\u`, root: "C:", managed: []string{
			"C:/ProgramData/Secruna/policy.yaml", "C:/Program Files/ClaudeCode/managed-settings.d/50-secruna.json",
			"C:/ProgramData/Cursor/hooks.json", "C:/ProgramData/OpenAI/Codex/requirements.toml",
		}},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			ctx := action.PathContext{OS: tc.goos, Home: tc.home}
			var globs []*action.Glob
			for _, g := range builtinScopesFor(tc.goos, tc.root+"/s", tc.root+"/b/secruna")["guard"] {
				compiled, err := action.CompileGlob(g, ctx)
				if err != nil {
					t.Fatalf("glob %s: %v", g, err)
				}
				globs = append(globs, compiled)
			}
			covered := func(probe string) bool {
				p, info := action.NormalisePath(strings.ReplaceAll(probe, "{r}", tc.root), ctx)
				if info.Unresolved {
					t.Fatalf("%s cannot be normalised", probe)
				}
				return slices.ContainsFunc(globs, func(g *action.Glob) bool { return g.Match(p) })
			}
			for _, probe := range slices.Concat(all, tc.managed) {
				if !covered(probe) {
					t.Errorf("%s is not in guard apply's native deny list", probe)
				}
			}
			for _, probe := range []string{"{r}/w/main.go", "~/.codex/rules/team.rules", "~/.config/app.json"} {
				if covered(probe) {
					t.Errorf("%s is in guard apply's native deny list", probe)
				}
			}
		})
	}
}

// TestBuiltinScopesCompileToClaudeDenies: the scope sets guard apply really passes, not a test fixture, compile to
// the native deny list: Read and Edit for every secrets glob, Read for Guard's state, Edit for Guard's own files.
func TestBuiltinScopesCompileToClaudeDenies(t *testing.T) {
	const text = "version: 1\nname: acme\nmode: enforce\n"
	doc, err := policy.Parse([]byte(text), policy.Options{File: "acme", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"acme": policy.Digest([]byte(text))},
	})
	if err != nil {
		t.Fatal(err)
	}
	// native is the Claude Code form of a glob: // is the file system root, and C:/x is /c/x.
	native := func(glob string) string {
		switch {
		case strings.HasPrefix(glob, "~/"):
			return glob
		case strings.HasPrefix(glob, "C:/"):
			return "//c/" + glob[len("C:/"):]
		case strings.HasPrefix(glob, "/"):
			return "/" + glob
		}
		return "//" + glob
	}
	for _, tc := range []struct{ goos, user, home, exe string }{
		{"linux", "/home/alice", "/home/alice/.secruna", "/usr/local/bin/secruna"},
		{"darwin", "/Users/alice", "/Users/alice/.secruna", "/opt/homebrew/bin/secruna"},
		{"windows", "C:/Users/alice", "C:/Users/alice/.secruna", "C:/Tools/secruna.exe"},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			scopes := builtinScopesFor(tc.goos, tc.home, tc.exe)
			p, err := compile.ClaudeCode(c, compile.ClaudeOptions{OS: tc.goos, Scope: "user", UserHome: tc.user, BinaryPath: tc.exe, StateHome: tc.home, BuiltinScopes: scopes})
			if err != nil {
				t.Fatal(err)
			}
			var want, got []string
			// A file of two scopes, such as Cursor's cli-config.json (secrets and guard), is one entry.
			deny := func(tool, glob string) {
				if d := tool + "(" + native(glob) + ")"; !slices.Contains(want, d) {
					want = append(want, d)
				}
			}
			for _, g := range scopes["secrets"] {
				deny("Read", g)
				deny("Edit", g)
			}
			for _, g := range scopes["guard-state"] {
				deny("Read", g)
			}
			for _, g := range scopes["guard"] {
				deny("Edit", g)
			}
			for _, e := range p.Elements {
				if strings.Join(e.Path, ".") != "permissions.deny" {
					continue
				}
				var deny []string
				if err := json.Unmarshal(e.Value, &deny); err != nil {
					t.Fatal(err)
				}
				for _, d := range deny {
					if !strings.HasPrefix(d, "Bash(") {
						got = append(got, d)
					}
				}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("native path denies (-want +got):\n%s", diff)
			}
		})
	}
}

// TestApplyPlansProtectMovedFiles: the native deny lists hold the file that a linked secruna resolves to (a package
// manager's directory) and the client files that apply writes below a moved configuration directory.
func TestApplyPlansProtectMovedFiles(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(v, dir)
	}
	for v, sub := range map[string]string{"CLAUDE_CONFIG_DIR": "claude-config", "CODEX_HOME": "codex-config", "XDG_CONFIG_HOME": "xdg", "CURSOR_CONFIG_DIR": ""} {
		if sub != "" {
			sub = filepath.Join(dir, sub)
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv(v, sub)
	}
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("version: 1\nname: acme-test\nmode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	compiled, err := compilePolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := paths.FromProcess()
	if err != nil {
		t.Fatal(err)
	}
	plans, err := compileApplyPlans(guardApplyFlags{clients: []string{"claude-code", "cursor", "codex"}, scope: "user"}, compiled, resolver,
		applyTarget{goos: runtime.GOOS, stateHome: filepath.Join(dir, "state"), exe: filepath.Join(dir, "bin", "secruna"), resolved: filepath.Join(dir, "opt", "secruna-1.0")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"claude-code", "cursor"} {
		var text strings.Builder
		for _, p := range plans {
			for _, f := range p.Files {
				for _, e := range f.Elements {
					if p.Client == client {
						text.Write(e.Value)
					}
				}
			}
		}
		for _, want := range []string{
			"/opt/secruna-1.0", "/bin/secruna", "/claude-config/settings.json", "/claude-config/settings.local.json",
			"/codex-config/config.toml", "/codex-config/hooks.json", "/codex-config/rules/secruna.rules", "/xdg/cursor/cli-config.json",
		} {
			if !strings.Contains(text.String(), want+`)"`) {
				t.Errorf("%s: native deny list lacks %s", client, want)
			}
		}
	}
}

// TestBuiltinGuardScopeFailsClosed: without an absolute home there is no guard scope, which the compilers refuse.
func TestBuiltinGuardScopeFailsClosed(t *testing.T) {
	if got := builtinScopesFor("linux", "relative", "/bin/secruna")["guard"]; len(got) != 0 {
		t.Fatalf("guard scope for a relative home: %v", got)
	}
}

// TestBuiltinGuardScopeLiteralPaths: a path with glob characters reaches the compilers unescaped, because they read a
// backslash as a path separator.
func TestBuiltinGuardScopeLiteralPaths(t *testing.T) {
	if got := builtinScopesFor("linux", "/srv/a[1]", "/bin/secruna")["guard"]; !slices.Contains(got, "/srv/a[1]/**") {
		t.Fatalf("no entry for the home directory: %v", got)
	}
}
