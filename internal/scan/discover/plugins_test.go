// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
)

// mapUserFS is a Linux user file system over an fstest.MapFS whose keys
// are absolute paths without the leading "/".
type mapUserFS struct{ m fstest.MapFS }

func (u mapUserFS) key(name string) string { return strings.TrimPrefix(name, "/") }

func (u mapUserFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) {
	return fs.ReadDir(u.m, u.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (u mapUserFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Stat(u.m, u.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (u mapUserFS) Open(name string) (io.ReadCloser, error) {
	return u.m.Open(u.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

func (u mapUserFS) isDir(name string) bool {
	fi, err := fs.Stat(u.m, u.key(name))
	return err == nil && fi.IsDir()
}

// walkPluginHome walks the Claude Code user rows of Table over files, a
// home directory /home/alice given by paths relative to it.
func walkPluginHome(t *testing.T, files ...string) UserResult {
	t.Helper()
	m := fstest.MapFS{"home/alice/.config": {Mode: fs.ModeDir}}
	for _, f := range files {
		m["home/alice/"+f] = &fstest.MapFile{Data: []byte("{}\n")}
	}
	u := mapUserFS{m}
	r, err := paths.New(paths.Env{
		OS: "linux", Home: "/home/alice",
		LookupEnv: func(string) (string, bool) { return "", false }, Exists: u.isDir,
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	var rows []Row
	for _, row := range rowsOf("claude-code") {
		if row.Base == BaseClaude {
			rows = append(rows, row)
		}
	}
	res, err := WalkUserFS(context.Background(), u, r, "linux", rows)
	if err != nil {
		t.Fatalf("WalkUserFS: %v", err)
	}
	return res
}

func sortedFound(files []File) []found {
	out := summarise(files)
	slices.SortFunc(out, func(a, b found) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// The plugin files of an installed plugin (manifest, hooks/hooks.json,
// .mcp.json, skills and their shell scripts, agents, commands) and the shell
// scripts bundled with a user skill are discovered with scope user, a plugin without a manifest
// too; files outside the layout, other script languages and plugin files
// deeper than the bound are not.
func TestPluginRowsDiscoverPluginFiles(t *testing.T) {
	t.Parallel()
	plugin := ".claude/plugins/cache/acme/lint/1.0.0/"
	res := walkPluginHome(t,
		plugin+".claude-plugin/plugin.json",
		plugin+"hooks/hooks.json",
		plugin+".mcp.json",
		plugin+"skills/fmt/SKILL.md",
		plugin+"skills/fmt/run.sh",
		plugin+"skills/fmt/scripts/setup.bash",
		plugin+"skills/fmt/scripts/tool.py",
		plugin+"skills/fmt/scripts/lib/deep.sh",
		plugin+"agents/reviewer.md",
		plugin+"commands/check.md",
		plugin+"README.md",
		".claude/plugins/marketplaces/acme/plugins/solo/hooks/hooks.json",
		".claude/plugins/a/b/c/d/e/hooks/hooks.json",
		".claude/skills/acme/SKILL.md",
		".claude/skills/acme/setup.sh",
		".claude/skills/acme/scripts/install.bash",
		".claude/skills/acme/scripts/tool.py",
		".claude/skills/acme/README.md",
	)
	u := func(p, format string) found { return found{"~/" + p, FindingUser, format} }
	eq(t, "files", sortedFound(res.Files), []found{
		u(plugin+".claude-plugin/plugin.json", "json"),
		u(plugin+".mcp.json", "json"),
		u(plugin+"agents/reviewer.md", "markdown"),
		u(plugin+"commands/check.md", "markdown"),
		u(plugin+"hooks/hooks.json", "json"),
		u(plugin+"skills/fmt/SKILL.md", "markdown"),
		u(plugin+"skills/fmt/run.sh", "line"),
		u(plugin+"skills/fmt/scripts/setup.bash", "line"),
		u(".claude/plugins/marketplaces/acme/plugins/solo/hooks/hooks.json", "json"),
		u(".claude/skills/acme/SKILL.md", "markdown"),
		u(".claude/skills/acme/scripts/install.bash", "line"),
		u(".claude/skills/acme/setup.sh", "line"),
	})
	for _, f := range res.Files {
		if f.Pattern.Client != "claude-code" {
			t.Errorf("%s: client %q, want claude-code", f.Path, f.Pattern.Client)
		}
	}
}

// A home without a plugins or skills directory, or with an empty one, is
// read without error and complete; no not_assessed record is made for the
// plugin directory any longer, because it is read.
func TestPluginRowsMissingLayoutTolerated(t *testing.T) {
	t.Parallel()
	for name, files := range map[string][]string{
		"no plugins directory": {".claude/settings.json"},
		"empty plugin":         {".claude/settings.json", ".claude/plugins/cache/acme/lint/1.0.0/LICENSE"},
	} {
		res := walkPluginHome(t, files...)
		eq(t, name+": files", sortedFound(res.Files), []found{{"~/.claude/settings.json", FindingUser, "json"}})
		if !res.Complete || len(res.Diagnostics) != 0 {
			t.Errorf("%s: complete %v, diagnostics %+v; want complete and none", name, res.Complete, res.Diagnostics)
		}
		for _, na := range res.NotAssessedRecords {
			if strings.Contains(na.Detail, "plugin") {
				t.Errorf("%s: not assessed %+v for the plugin directory, which is read", name, na)
			}
		}
	}
	for _, row := range rowsOf("claude-code") {
		if strings.HasPrefix(row.Path.Linux, "plugins/") && row.NotRead != "" {
			t.Errorf("row $CLAUDE/%s is listed as not read (%s)", row.Path.Linux, row.NotRead)
		}
	}
}

// The plugin content that no row reads (bin/, monitors/, .lsp.json, deeper
// skill scripts, components at custom manifest paths, inline MCP servers, a
// flat .mcp.json, the user's known marketplaces) is listed as not read, so the limits page names it.
func TestPluginRowsUnreadPartsListed(t *testing.T) {
	t.Parallel()
	var gaps []Row
	for _, row := range rowsOf("claude-code") {
		if row.NotRead != "" && strings.HasPrefix(row.Path.Linux, "$CLAUDE/plugins/") {
			gaps = append(gaps, row)
		}
	}
	if len(gaps) != 1 {
		t.Fatalf("not-read plugin rows = %+v, want one", gaps)
	}
	for _, part := range []string{"bin/", "monitors/", ".lsp.json", "skill scripts below", "custom manifest paths", "inline MCP servers", "flat .mcp.json", "known_marketplaces.json", "not assessed"} {
		if !strings.Contains(gaps[0].Path.Linux+" "+gaps[0].NotRead, part) {
			t.Errorf("not-read plugin row %q (%s) does not name %q", gaps[0].Path.Linux, gaps[0].NotRead, part)
		}
	}
	if gaps[0].Path.Darwin != gaps[0].Path.Linux || gaps[0].Path.Windows != gaps[0].Path.Linux {
		t.Errorf("not-read plugin row differs per OS: %+v", gaps[0].Path)
	}
}

// In a repository, a shell script bundled with a project skill is a Claude
// Code file (the skill-script row precedes the cross-tool script rows); any
// other shell script stays cross-tool.
func TestPluginRowsRepositorySkillScript(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, p := range []string{".claude/skills/acme/scripts/setup.sh", "scripts/build.sh"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("echo ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table())})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	res, err := w.Walk(context.Background(), Unit{ID: "local/repo", Root: root})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	got := map[string]string{}
	for _, f := range res.Files {
		got[f.Path] = f.Pattern.Client + " " + string(f.Pattern.Scope)
	}
	eq(t, "clients", got, map[string]string{
		".claude/skills/acme/scripts/setup.sh": "claude-code project",
		"scripts/build.sh":                     "cross-tool project",
	})
}
