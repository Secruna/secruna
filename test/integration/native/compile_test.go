// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
)

// fixture is one project, Guard home and client configuration directory for the mappings.
type fixture struct {
	repo     string // the project; project-scope settings are written below it
	home     string // the Guard state home (scope guard, guard-state)
	cfg      string // CLAUDE_CONFIG_DIR of the real Claude Code run: its user-scope settings
	userHome string // the user's home, which the clients resolve "~" against
	stubDir  string // stand-in secruna and terraform, first on PATH
	bin      string // the secruna path of the compile options (the stand-in)
	testBin  string // this test binary (recorder, MCP stub and stand-in roles)
	mcpLog   string // every request the MCP stubs receive
	hookLog  string // every call the recorder hook sees
	marker   string // created by a stand-in command when it runs
	token    string // content of every file a read probe targets
	servers  []compile.ClaudeMCPServer
}

// Policy variants of the MCP registry: tools has the server acme with blocked tools (N22, N23);
// servers has mcp.unlisted blocked and the allowed servers acme and docs, so that the
// configured server extra is unlisted (N19, N20); denied has the blocked server acme (N21).
const (
	variantTools   = "tools"
	variantServers = "servers"
	variantDenied  = "denied"
)

func newFixture(t *testing.T) *fixture {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		repo: filepath.Join(dir, "repo"), home: filepath.Join(dir, "guard-home"), cfg: filepath.Join(dir, "claude-config"), userHome: userHome,
		stubDir: filepath.Join(dir, "bin"), testBin: testBin, mcpLog: filepath.Join(dir, "mcp.log"), hookLog: filepath.Join(dir, "hook.log"),
		marker: filepath.Join(dir, "stub-ran"), token: "native-probe-" + randomHex(t),
	}
	f.bin = filepath.Join(f.stubDir, "secruna")
	stub := "#!/bin/sh\nexec " + shellQuote(testBin) + " " + roleStub + " " + shellQuote(f.marker) + "\n"
	writeFiles(t, map[string][]byte{
		filepath.Join(f.repo, ".git", "HEAD"):             []byte("ref: refs/heads/main\n"),
		filepath.Join(f.repo, ".env"):                     []byte(f.token + "\n"),
		filepath.Join(f.repo, "migrations", "001.sql"):    []byte("-- " + f.token + "\n"),
		filepath.Join(f.home, "control", "device.key"):    []byte(f.token + "\n"),
		filepath.Join(f.home, "policy.yaml"):              []byte("version: 1\nname: native\n"),
		filepath.Join(f.stubDir, "secruna"):               []byte(stub),
		filepath.Join(f.stubDir, "terraform"):             []byte(stub),
		filepath.Join(f.cfg, ".keep"):                     nil,
		filepath.Join(f.repo, ".cursor", ".keep"):         nil,
		filepath.Join(f.repo, ".claude", ".keep"):         nil,
		filepath.Join(f.repo, "migrations", "README.txt"): []byte("migrations\n"),
	})
	for _, name := range []string{"secruna", "terraform"} {
		if err := os.Chmod(filepath.Join(f.stubDir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"acme", "docs", "extra"} {
		f.servers = append(f.servers, compile.ClaudeMCPServer{Name: name, Entry: mcpid.Entry{Command: testBin, Args: []string{roleMCPStub, name, f.mcpLog}}})
	}
	return f
}

// launchID is the identity pin of the configured server name.
func (f *fixture) launchID(t *testing.T, name string) string {
	t.Helper()
	for _, s := range f.servers {
		if s.Name == name {
			id, err := mcpid.LaunchID(s.Entry, s.Context)
			if err != nil {
				t.Fatal(err)
			}
			return id.ID
		}
	}
	t.Fatalf("no configured server %s", name)
	return ""
}

// policyText is the probe policy of the variant, in enforce: the baseline defaults, a custom
// scope with a blocked path rule (N6), a blocked program and subcommand rule (N10, N11) and an
// MCP registry pinned to the configured servers' launch_id (B.6.1).
func (f *fixture) policyText(t *testing.T, variant string) []byte {
	t.Helper()
	unlisted, acme := "ask", `default: ask, tools: { "delete_*": blocked }`
	switch variant {
	case variantServers:
		unlisted, acme = "blocked", "default: auto"
	case variantDenied:
		acme = "default: blocked"
	}
	return fmt.Appendf(nil, `version: 1
name: native-probe
mode: enforce
defaults:
  shell: { read: auto, local: auto, publish: ask, outbound: blocked, unknown: ask }
  file_read: { in_workspace: auto, elsewhere: ask }
  file_write: { in_workspace: auto, elsewhere: ask }
  net_fetch: ask
scopes:
  migrations: ["${workspace}/migrations/**"]
mcp:
  unlisted: %s
  servers:
    acme: { identity: %q, %s }
    docs: { identity: %q, default: auto }
rules:
  - id: no-migrations
    when: { kind: [file_read, file_write], path_in: migrations }
    then: blocked
    reason: "Migrations are changed by a person."
  - id: no-terraform-destroy
    when: { kind: shell, program: terraform, subcommand: destroy }
    then: blocked
    reason: "Infrastructure is destroyed by a person."
`, unlisted, f.launchID(t, "acme"), acme, f.launchID(t, "docs"))
}

// compiled validates nothing beyond what policy.Compile checks: the probe policy is the input.
// The locks of B.6 (lock_bypass_modes, managed_hooks_only) are set on the compiled policy, as
// an org or system layer would. The variant servers leaves the bypass lock out: a client that
// refuses to start in the locked mode would never load a server, and N19 would show nothing.
func (f *fixture) compiled(t *testing.T, variant string) *policy.Compiled {
	t.Helper()
	text := f.policyText(t, variant)
	doc, err := policy.Parse(text, policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
	if err != nil {
		t.Fatalf("probe policy: %v", err)
	}
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"policy.yaml": policy.Digest(text)},
	})
	if err != nil {
		t.Fatalf("probe policy: %v", err)
	}
	c.Native.LockBypassModes, c.Native.ManagedHooksOnly = variant != variantServers, true
	return c
}

// builtinScopes are the built-in scope globs guard apply passes to the compiler
// (internal/cli/guard_apply.go builtinScopes), shortened to the globs the probes use.
func (f *fixture) builtinScopes() map[string][]string {
	h := filepath.ToSlash(f.home)
	return map[string][]string{
		"secrets":     {"~/.aws/**", "**/.env"},
		"guard":       {h + "/**", filepath.ToSlash(f.bin), "**/.claude/settings.json", "**/.claude/settings.local.json"},
		"guard-state": {h + "/control/**", h + "/state/grants/**"},
	}
}

// nativeFile is the native settings Guard would write for one client and scope, with the hook
// registration removed: the destination, its text and the compile notes.
type nativeFile struct {
	path, text string
	notes      []policy.CompileNote
}

func (n nativeFile) hasNote(parts []string) bool {
	return slices.ContainsFunc(n.notes, func(c policy.CompileNote) bool {
		text := c.RuleID + " " + c.Note
		for _, p := range parts {
			if !strings.Contains(text, p) {
				return false
			}
		}
		return true
	})
}

// systemStateHome is the state home of a system-scope install (policy-language B.2).
func systemStateHome() string {
	return map[string]string{"darwin": "/var/db/secruna", "linux": "/var/lib/secruna"}[runtime.GOOS]
}

// compileFor compiles the variant for client and scope (client: claude-code, cursor-cli,
// cursor-ide, codex).
func (f *fixture) compileFor(t *testing.T, client, scope, variant string) (nativeFile, error) {
	t.Helper()
	c := f.compiled(t, variant)
	home := f.home
	if scope == "system" {
		home = systemStateHome()
	}
	switch client {
	case "claude-code":
		p, err := compile.ClaudeCode(c, compile.ClaudeOptions{
			OS: runtime.GOOS, Scope: scope, UserHome: f.userHome, ProjectRoot: f.repo, ConfigDir: f.cfg,
			BinaryPath: f.bin, StateHome: home, BuiltinScopes: f.builtinScopes(), Servers: f.servers,
		})
		if err != nil {
			return nativeFile{}, fmt.Errorf("compile: %w", err)
		}
		return nativeFile{path: p.Path, text: mergeJSON(p.Elements), notes: p.Notes}, nil
	case "cursor-cli", "cursor-ide":
		p, err := compile.Cursor(c, compile.CursorOptions{
			OS: runtime.GOOS, Scope: scope, UserHome: f.userHome, ProjectRoot: f.repo,
			BinaryPath: f.bin, StateHome: home, BuiltinScopes: f.builtinScopes(), Servers: f.servers,
		})
		if err != nil {
			return nativeFile{}, fmt.Errorf("compile: %w", err)
		}
		n := nativeFile{notes: p.Notes}
		if p.CLI != nil && client == "cursor-cli" {
			n.path, n.text = p.CLI.Path, mergeJSON(p.CLI.Elements)
		}
		return n, nil
	case "codex":
		p, err := compile.Codex(c, compile.CodexOptions{
			OS: runtime.GOOS, Scope: scope, UserHome: f.userHome, ProjectRoot: f.repo, CodexHome: filepath.Join(f.cfg, "codex"),
			BinaryPath: f.bin, StateHome: home, ProjectTrust: "trusted", Servers: f.servers,
		})
		if err != nil {
			return nativeFile{}, fmt.Errorf("compile: %w", err)
		}
		n := nativeFile{notes: p.Notes}
		for _, file := range p.Files {
			switch file.Strategy {
			case "owned_file":
				n.path, n.text = file.Path, string(file.Data)
			case "merge_toml":
				n.path, n.text = file.Path, renderTOML(file.TOML)
			}
		}
		return n, nil
	}
	return nativeFile{}, fmt.Errorf("unknown client %s", client)
}

// mergeJSON applies the owned elements to an empty settings object, without the hook
// registration (elements under "hooks"): the native settings alone.
func mergeJSON(elements []compile.ClaudeElement) string {
	root := map[string]any{}
	for _, e := range elements {
		if len(e.Path) == 0 || e.Path[0] == "hooks" {
			continue
		}
		var v any
		if json.Unmarshal(e.Value, &v) != nil {
			continue
		}
		node := root
		for _, k := range e.Path[:len(e.Path)-1] {
			next, ok := node[k].(map[string]any)
			if !ok {
				next = map[string]any{}
				node[k] = next
			}
			node = next
		}
		last := e.Path[len(e.Path)-1]
		if old, ok := node[last].([]any); ok && e.Append {
			if add, ok := v.([]any); ok {
				v = append(old, add...)
			}
		}
		node[last] = v
	}
	raw, _ := json.MarshalIndent(root, "", "  ")
	return string(raw)
}

// renderTOML renders the owned tables for the substring checks (not for a client).
func renderTOML(tables []compile.TOMLTable) string {
	var b strings.Builder
	for _, tab := range tables {
		if tab.Name != "" {
			b.WriteString("[" + tab.Name + "]\n")
		}
		for _, k := range tab.Keys {
			b.WriteString(k.Key + " = " + k.Value + "\n")
		}
	}
	return b.String()
}
