// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// The fixture trees (testdata/fixtures/discovery/cursor, …/codex).
const (
	cursorFixtures = "../../../testdata/fixtures/discovery/cursor"
	codexFixtures  = "../../../testdata/fixtures/discovery/codex"
)

func allOS() []string { return []string{"darwin", "linux", "windows"} }

// rowsOf returns the rows of Table that belong to client, in table order.
func rowsOf(client string) []Row {
	var out []Row
	for _, r := range Table() {
		if r.Client == client {
			out = append(out, r)
		}
	}
	return out
}

// walkUserFixture walks the user scope of the goos image under dir with the
// given environment variables and rows through a counting file system.
func walkUserFixture(t *testing.T, dir, goos string, vars map[string]string, rows []Row) (UserResult, *countingFS) {
	t.Helper()
	fsys := fixtureFS{root: filepath.Join(dir, goos), goos: goos}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(context.Background(), c, fixtureResolver(t, fsys, vars), goos, rows)
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	return res, c
}

// walkRepoFixture walks dir as a repository unit with the whole table.
func walkRepoFixture(t *testing.T, dir, goos string) WalkResult {
	t.Helper()
	rows := Table()
	// RepoPatterns uses Linux paths; assert the table's "same" OS contract
	// before exercising each target OS through the fixture adapter.
	for _, r := range rows {
		if r.Base == BaseRepo && (r.Client == "cursor" || r.Client == "codex") {
			eq(t, "repository path on "+goos, r.Path.For(goos), r.Path.Linux)
		}
	}
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(rows)})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	res, err := w.walk(context.Background(), fixtureFS{root: dir, goos: goos}, Unit{ID: "local/repo", Root: dir})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return res
}

func cursorSystemDir(goos string) string {
	return map[string]string{
		"darwin":  "/Library/Application Support/Cursor",
		"linux":   "/etc/cursor",
		"windows": "C:/ProgramData/Cursor",
	}[goos]
}

func cursorUserWant(goos string) []found {
	u := func(p string) found { return found{"~/.cursor/" + p, FindingUser, "json"} }
	return []found{
		u("hooks.json"), u("mcp.json"), u("permissions.json"), u("sandbox.json"), u("cli-config.json"),
		{"~/.cursor/managed/team_acme/hooks/pre.json", FindingManaged, "json"},
		{cursorSystemDir(goos) + "/hooks.json", FindingManaged, "json"},
	}
}

func codexUserWant(goos string) []found {
	u := func(p, format string) found { return found{"~/.codex/" + p, FindingUser, format} }
	out := []found{
		u("config.toml", "toml"), u("work.config.toml", "toml"), u("hooks.json", "json"),
		u("rules/default.rules", "starlark"),
	}
	m := func(p, format string) found { return found{p, FindingManaged, format} }
	if goos == "windows" {
		return append(out,
			m("~/.codex/managed_config.toml", "toml"),
			m("C:/ProgramData/OpenAI/Codex/requirements.toml", "toml"),
			m("C:/ProgramData/OpenAI/Codex/hooks.json", "json"))
	}
	return append(out,
		m("/etc/codex/config.toml", "toml"), m("/etc/codex/requirements.toml", "toml"),
		m("/etc/codex/managed_config.toml", "toml"), m("/etc/codex/hooks.json", "json"))
}

// Criterion 1 (user, managed and system rows): every read row of §2.2.2 and
// §2.2.3 that applies to an operating system is found in its fixture with
// the scope and format of the table, and no file outside the table is
// touched.
func TestCursorCodexUserRowsPerOS(t *testing.T) {
	t.Parallel()
	codexMDM := []NotAssessedRecord{{Reason: ReasonUnsupportedInMode, Detail: "Codex MDM preferences and cloud requirements"}}
	cursorState := NotAssessedRecord{Reason: ReasonUnsupportedInMode, Detail: "Cursor IDE run mode and auto-run allow-lists"}
	cursorMDM := NotAssessedRecord{Reason: ReasonUnsupportedInMode, Detail: "Cursor MDM and Group Policy sources"}
	for _, tc := range []struct {
		client, dir string
		want        func(string) []found
		wantNA      map[string][]NotAssessedRecord
	}{
		{"cursor", cursorFixtures, cursorUserWant, map[string][]NotAssessedRecord{
			"darwin": {cursorState}, "linux": {cursorMDM, cursorState}, "windows": {cursorMDM, cursorState},
		}},
		{"codex", codexFixtures, codexUserWant, map[string][]NotAssessedRecord{"darwin": codexMDM, "linux": {}, "windows": {}}},
	} {
		for _, goos := range allOS() {
			t.Run(tc.client+"/"+goos, func(t *testing.T) {
				t.Parallel()
				rows := rowsOf(tc.client)
				res, c := walkUserFixture(t, tc.dir, goos, nil, rows)
				eq(t, "files", summarise(res.Files), tc.want(goos))
				eq(t, "not assessed", res.NotAssessedRecords, tc.wantNA[goos])
				eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
				eq(t, "complete", res.Complete, true)
				matched := map[string]bool{}
				for _, f := range res.Files {
					matched[f.Pattern.Path] = true
				}
				for _, r := range rows {
					p := r.Path.For(goos)
					if r.Base == BaseRepo || r.NotRead != "" || p == "" {
						continue
					}
					if !matched[string(r.Base)+"/"+p] {
						t.Errorf("read row %s/%s found no file", r.Base, p)
					}
				}
				for _, call := range c.calls {
					if strings.Contains(call, "marker") || strings.Contains(call, "history.jsonl") {
						t.Errorf("file outside the table touched: %s", call)
					}
				}
			})
		}
	}
}

// Each new bounded glob lists only its named directories, never
// home or unrelated subtrees. Every opened file must be reported once.
func TestCursorCodexUserScopeOpensOnlyTablePaths(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		client, dir string
		listable    []string
	}{
		{"cursor", cursorFixtures, []string{".cursor/managed", ".cursor/managed/team_acme/hooks"}},
		{"codex", codexFixtures, []string{".codex", ".codex/rules"}},
	} {
		for _, goos := range allOS() {
			t.Run(tc.client+"/"+goos, func(t *testing.T) {
				t.Parallel()
				res, c := walkUserFixture(t, tc.dir, goos, nil, rowsOf(tc.client))
				home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
				listed := []string{}
				for _, dir := range c.ops("readdir") {
					dir = strings.ReplaceAll(dir, `\`, "/")
					if dir == home {
						t.Error("home directory was listed")
					}
					listed = append(listed, strings.TrimPrefix(dir, home+"/"))
				}
				eq(t, "exact bounded-glob listings", listed, tc.listable)
				opened := []string{}
				for _, p := range c.ops("open") {
					p = strings.ReplaceAll(p, `\`, "/")
					if suffix, ok := strings.CutPrefix(p, home+"/"); ok {
						p = "~/" + suffix
					}
					opened = append(opened, p)
				}
				reported := []string{}
				for _, f := range res.Files {
					reported = append(reported, f.Path)
				}
				eq(t, "opened files match reported files", opened, reported)
			})
		}
	}
}

// repoFound is a found file with its also_read_by list.
type repoFound struct {
	found
	AlsoReadBy []string
}

func summariseRepo(files []File) []repoFound {
	out := []repoFound{}
	for _, f := range summarise(files) {
		out = append(out, repoFound{found: f})
	}
	for i, f := range files {
		out[i].AlsoReadBy = f.Pattern.AlsoReadBy
	}
	return out
}

// checkRepoRowsFound fails when a read <repo> row of client matched no file.
func checkRepoRowsFound(t *testing.T, client, goos string, files []File) {
	t.Helper()
	for _, r := range rowsOf(client) {
		if r.Base != BaseRepo || r.NotRead != "" {
			continue
		}
		globs := expandDepth(r.Path.For(goos), r.MaxDepth)
		if !slices.ContainsFunc(files, func(f File) bool { return slices.Contains(globs, f.Pattern.Path) }) {
			t.Errorf("read row <repo>/%s found no file", r.Path.For(goos))
		}
	}
}

// Criteria 1 and 4 (Cursor project rows): every project row is found within
// its depth bound, and .claude/settings*.json in a repository that also has
// .cursor/ is read once, by the Claude Code row, and carries
// also_read_by ["cursor"] (difference D-2). Of the other files only .mcp.json
// has a second reader, the Copilot runtime.
func TestCursorRepoRowsAndAlsoReadBy(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res := walkRepoFixture(t, filepath.Join(cursorFixtures, "repo"), goos)
			cur := []string{"cursor"}
			p := func(path, format string, also []string) repoFound {
				return repoFound{found{path, FindingProject, format}, also}
			}
			eq(t, "files", summariseRepo(res.Files), []repoFound{
				p(".claude/settings.json", "json", cur),
				{found{".claude/settings.local.json", FindingLocal, "json"}, cur},
				p(".cursor/cli.json", "json", nil),
				p(".cursor/environment.json", "json", nil),
				p(".cursor/hooks.json", "json", nil),
				p(".cursor/mcp.json", "json", nil),
				p(".cursor/permissions.json", "json", nil),
				p(".cursor/rules/a/b/c/d/deep.mdc", "markdown", nil),
				p(".cursor/rules/style.mdc", "markdown", nil),
				p(".cursor/sandbox.json", "json", nil),
				p(".cursor/worktrees.json", "json", nil),
				p(".cursorignore", "line", nil),
				p(".cursorrules", "markdown", nil),
				p(".mcp.json", "json", []string{"copilot"}),
			})
			for _, f := range res.Files {
				if f.Pattern.Client != "claude-code" && strings.HasPrefix(f.Path, ".claude/") {
					t.Errorf("%s read by the %s row, want the Claude Code row only", f.Path, f.Pattern.Client)
				}
			}
			checkRepoRowsFound(t, "cursor", goos, res.Files)
		})
	}
}

// Criterion 1 (Codex project rows): every project row is found within its
// depth bound.
func TestCodexRepoRows(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res := walkRepoFixture(t, filepath.Join(codexFixtures, "repo"), goos)
			p := func(path, format string) found { return found{path, FindingProject, format} }
			eq(t, "files", summarise(res.Files), []found{
				p(".codex/config.toml", "toml"),
				p(".codex/hooks.json", "json"),
				p(".codex/rules/project.rules", "starlark"),
				p("AGENTS.md", "markdown"),
				p("AGENTS.override.md", "markdown"),
				p("a/b/c/AGENTS.md", "markdown"),
				p("docs/AGENTS.md", "markdown"),
			})
			checkRepoRowsFound(t, "codex", goos, res.Files)
		})
	}
}

// D-2 of §2.3 names clients that execute these files, without requiring
// .cursor/ to exist. Keep that metadata when the repository lacks .cursor/.
func TestCursorAlsoReadByWithoutCursorDirectory(t *testing.T) {
	t.Parallel()
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table())})
	if err != nil {
		t.Fatal(err)
	}
	c := &countingFS{inner: unitOf(map[string]string{
		".claude/settings.json": "{}", ".claude/settings.local.json": "{}",
	})}
	res, err := w.walk(context.Background(), c, Unit{ID: "local/repo", Root: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "files without .cursor", summariseRepo(res.Files), []repoFound{
		{found{".claude/settings.json", FindingProject, "json"}, []string{"cursor"}},
		{found{".claude/settings.local.json", FindingLocal, "json"}, []string{"cursor"}},
	})
	eq(t, "opened once", c.ops("open"), []string{".claude/settings.json", ".claude/settings.local.json"})
}

// Section 2.2.3 fixes Windows config.toml at %USERPROFILE%/.codex;
// other user rows still follow CODEX_HOME, as do Unix config.toml rows.
func TestCodexConfigHomePerOS(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			sep := "/"
			if goos == "windows" {
				sep = `\`
			}
			res, c := walkUserFixture(t, codexFixtures, goos,
				map[string]string{"CODEX_HOME": fixtureHome(goos) + sep + "codex-relocated"}, rowsOf("codex"))
			want := codexUserWant(goos)
			for i := range want {
				if goos == "windows" && want[i].Path == "~/.codex/config.toml" {
					continue
				}
				want[i].Path = strings.Replace(want[i].Path, "~/.codex/", "$CODEX_HOME/", 1)
			}
			eq(t, "files", summarise(res.Files), want)
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			eq(t, "complete", res.Complete, true)
			for _, call := range c.calls {
				p := strings.ReplaceAll(call, `\`, "/")
				if goos == "windows" && strings.HasSuffix(p, "/codex-relocated/config.toml") {
					t.Errorf("Windows config.toml must not relocate: %s", call)
				}
			}
		})
	}
}

// Criterion 2: $CODEX/auth.json and $CODEX/packages/ are rows that are never
// read, and no file-system call names them, although both are present.
func TestCodexAuthAndPackagesNeverOpened(t *testing.T) {
	t.Parallel()
	var never []string
	for _, r := range rowsOf("codex") {
		if r.Base == BaseCodex && r.NotRead != "" {
			never = append(never, r.Path.Linux)
		}
	}
	eq(t, "never-read rows", never, []string{"auth.json", "packages/"})
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			fsys := fixtureFS{root: filepath.Join(codexFixtures, goos), goos: goos}
			home := strings.TrimSuffix(fixtureHome(goos), "/")
			sep := map[bool]string{true: `\`, false: "/"}[goos == "windows"]
			for _, n := range []string{"auth.json", "packages"} {
				if _, err := os.Stat(fsys.disk(home + sep + ".codex" + sep + n)); err != nil {
					t.Fatalf("fixture must contain $CODEX/%s: %v", n, err)
				}
			}
			_, c := walkUserFixture(t, codexFixtures, goos, nil, Table())
			for _, call := range c.calls {
				segs := strings.FieldsFunc(call, func(r rune) bool { return r == '/' || r == '\\' || r == ' ' })
				if slices.Contains(segs, "auth.json") || slices.Contains(segs, "packages") {
					t.Errorf("never-read location touched: %s", call)
				}
			}
		})
	}
}

// Relocation must not broaden discovery into credentials or package contents,
// even when a package contains names that match the configuration table.
func TestCodexRelocatedHomeNeverReadsPrivatePaths(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
			root := home + "/codex-relocated"
			image := strings.TrimPrefix(strings.ReplaceAll(root, ":", ""), "/")
			res, c := walkUserFiles(t, goos, []string{
				image + "/work.config.toml",
				image + "/hooks.json",
				image + "/rules/default.rules",
				image + "/auth.json",
				image + "/packages/standalone/config.toml",
				image + "/packages/standalone/work.config.toml",
				image + "/packages/standalone/hooks.json",
				image + "/packages/standalone/rules/default.rules",
			}, map[string]string{"CODEX_HOME": root}, rowsOf("codex"))
			eq(t, "files", filePaths(res.WalkResult), []string{
				"$CODEX_HOME/work.config.toml", "$CODEX_HOME/hooks.json", "$CODEX_HOME/rules/default.rules",
			})
			eq(t, "complete", res.Complete, true)
			for _, call := range c.calls {
				segs := strings.FieldsFunc(call, func(r rune) bool { return r == '/' || r == '\\' || r == ' ' })
				if slices.Contains(segs, "auth.json") || slices.Contains(segs, "packages") {
					t.Errorf("never-read location touched after relocation: %s", call)
				}
			}
		})
	}
}

// Criterion 3: CURSOR_CONFIG_DIR relocates cli-config.json only. Every
// existing $CURSOR_CLI candidate is read (§2.4 explicitly requires all
// existing candidates, the relocated one first); hooks,
// MCP, permissions and sandbox stay in ~/.cursor, and no other file of the
// relocated directory is touched. The row keeps the allow-list of keys.
func TestCursorConfigDirRelocatesOnlyCLIConfig(t *testing.T) {
	t.Parallel()
	res, c := walkUserFixture(t, cursorFixtures, "linux",
		map[string]string{"CURSOR_CONFIG_DIR": "/home/bob/cursor-relocated"}, rowsOf("cursor"))
	u := func(p string) found { return found{"~/.cursor/" + p, FindingUser, "json"} }
	eq(t, "files", summarise(res.Files), []found{
		u("hooks.json"), u("mcp.json"), u("permissions.json"), u("sandbox.json"),
		{"$CURSOR_CONFIG_DIR/cli-config.json", FindingUser, "json"},
		u("cli-config.json"),
		{"~/.cursor/managed/team_acme/hooks/pre.json", FindingManaged, "json"},
		{"/etc/cursor/hooks.json", FindingManaged, "json"},
	})
	for _, call := range c.calls {
		if strings.Contains(call, "/cursor-relocated/") && !strings.HasSuffix(call, "/cursor-relocated/cli-config.json") {
			t.Errorf("relocated directory touched beyond cli-config.json: %s", call)
		}
	}
	var keys [][]string
	for _, r := range rowsOf("cursor") {
		if r.Base == BaseCursorCLI {
			keys = append(keys, r.Keys)
		}
	}
	eq(t, "cli-config.json rows and keys", keys, [][]string{{"version", "permissions", "approvalMode", "sandbox"}})
}

// walkUserFiles walks the user scope of an in-memory goos image that holds
// files ("home/bob/x" for "/home/bob/x") and returns the counting file system.
func walkUserFiles(t *testing.T, goos string, files []string, vars map[string]string, rows []Row) (UserResult, *countingFS) {
	t.Helper()
	fsys := memUserFS{fstest.MapFS{}}
	for _, p := range files {
		fsys.m[p] = &fstest.MapFile{Data: []byte("{}")}
	}
	r, err := paths.New(paths.Env{
		OS:        goos,
		Home:      fixtureHome(goos),
		LookupEnv: func(n string) (string, bool) { v, ok := vars[n]; return v, ok },
		Exists:    fsys.isDir,
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(context.Background(), c, r, goos, rows)
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	return res, c
}

// CURSOR_CONFIG_DIR may name ~/.cursor itself: the two candidates of
// $CURSOR_CLI are then one directory, and cli-config.json is read once.
func TestCursorConfigDirNamingDefaultReadsOnce(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			dir := fixtureHome(goos) + map[bool]string{true: `\`, false: "/"}[goos == "windows"] + ".cursor"
			res, c := walkUserFixture(t, cursorFixtures, goos, map[string]string{"CURSOR_CONFIG_DIR": dir}, rowsOf("cursor"))
			want := cursorUserWant(goos)
			for i := range want {
				// Paths under a directory that a variable names are reported
				// with the variable (scan-engine §5.3).
				want[i].Path = strings.Replace(want[i].Path, "~/.cursor/", "$CURSOR_CONFIG_DIR/", 1)
			}
			eq(t, "files", summarise(res.Files), want)
			opened := slices.DeleteFunc(c.ops("open"), func(p string) bool { return !strings.HasSuffix(p, "cli-config.json") })
			if len(opened) != 1 {
				t.Errorf("cli-config.json opened %d times, want once: %v", len(opened), opened)
			}
		})
	}
}

// XDG_CONFIG_HOME relocates cli-config.json to $XDG_CONFIG_HOME/cursor on
// macOS and Linux, after CURSOR_CONFIG_DIR and before ~/.cursor; Windows
// ignores it (§2.4). No other Cursor file is looked up there.
func TestCursorXDGConfigHomeRelocatesOnlyCLIConfig(t *testing.T) {
	t.Parallel()
	const (
		viaDir  = "$CURSOR_CONFIG_DIR/cli-config.json"
		viaXDG  = "$XDG_CONFIG_HOME/cursor/cli-config.json"
		viaHome = "~/.cursor/cli-config.json"
	)
	for _, goos := range allOS() {
		home := fixtureHome(goos)
		sep := map[bool]string{true: `\`, false: "/"}[goos == "windows"]
		image := memUserFS{}.key(home)
		files := []string{
			image + "/.cursor/hooks.json", image + "/.cursor/cli-config.json",
			image + "/xdg/cursor/hooks.json", image + "/xdg/cursor/mcp.json", image + "/xdg/cursor/cli-config.json",
			image + "/alt/cli-config.json",
		}
		xdg := map[string]string{"XDG_CONFIG_HOME": home + sep + "xdg"}
		both := map[string]string{"XDG_CONFIG_HOME": home + sep + "xdg", "CURSOR_CONFIG_DIR": home + sep + "alt"}
		wantXDG, wantBoth := []string{viaXDG, viaHome}, []string{viaDir, viaXDG, viaHome}
		if goos == "windows" {
			wantXDG, wantBoth = []string{viaHome}, []string{viaDir, viaHome}
		}
		for _, tc := range []struct {
			name string
			vars map[string]string
			want []string
		}{
			{"xdg", xdg, wantXDG},
			{"xdg and config dir", both, wantBoth},
		} {
			t.Run(goos+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				res, c := walkUserFiles(t, goos, files, tc.vars, rowsOf("cursor"))
				eq(t, "files", filePaths(res.WalkResult), append([]string{"~/.cursor/hooks.json"}, tc.want...))
				eq(t, "complete", res.Complete, true)
				for _, call := range c.calls {
					p := strings.ReplaceAll(call, `\`, "/")
					if strings.Contains(p, "/xdg/") && !strings.HasSuffix(p, "/xdg/cursor/cli-config.json") {
						t.Errorf("$XDG_CONFIG_HOME touched beyond cli-config.json: %s", call)
					}
				}
			})
		}
	}
}

// A machine without Codex has no $CODEX: that is no error and no gap, and the
// system files are still read. A CODEX_HOME that names no directory falls
// back to ~/.codex (§2.4).
func TestCodexMissingHome(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		files []string
		vars  map[string]string
		want  []string
	}{
		{"no directory", nil, nil, nil},
		{"CODEX_HOME names no directory", []string{"home/bob/.codex/work.config.toml"}, map[string]string{"CODEX_HOME": "/srv/gone"}, []string{"~/.codex/work.config.toml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, _ := walkUserFiles(t, "linux", append([]string{"home/bob/marker", "etc/codex/config.toml"}, tc.files...), tc.vars, rowsOf("codex"))
			eq(t, "files", filePaths(res.WalkResult), append(slices.Clone(tc.want), "/etc/codex/config.toml"))
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			eq(t, "complete", res.Complete, true)
		})
	}
}

// A $CODEX that cannot be listed may hide profile files, so the result is
// incomplete and never clean; the files named by the table are still read.
func TestCodexDeniedHomeIsIncomplete(t *testing.T) {
	t.Parallel()
	for _, goos := range allOS() {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			fsys := fixtureFS{root: filepath.Join(codexFixtures, goos), goos: goos}
			dir := fixtureHome(goos) + map[bool]string{true: `\`, false: "/"}[goos == "windows"] + ".codex"
			c := &countingFS{inner: fsys, denied: map[string]bool{filepath.ToSlash(dir): true}}
			res, err := walkUser(context.Background(), c, fixtureResolver(t, fsys, nil), goos, rowsOf("codex"))
			if err != nil {
				t.Fatalf("walkUser: %v", err)
			}
			eq(t, "files", summarise(res.Files), slices.DeleteFunc(codexUserWant(goos), func(f found) bool {
				return f.Path == "~/.codex/work.config.toml"
			}))
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagPermissionDenied, Path: "~/.codex"}})
			eq(t, "outcome", []any{res.Complete, res.IncompleteReason, res.NotAssessed},
				[]any{false, DiagPermissionDenied, NotAssessedTreeTruncated})
		})
	}
}

// Any other error of a $CODEX listing fails the user unit. It names the
// logical path, never the absolute home path, and keeps its cause.
func TestCodexListingErrorFailsTheUnit(t *testing.T) {
	t.Parallel()
	injected := errors.New("injected I/O failure")
	for _, tc := range []struct {
		name, dir, logical string
		vars               map[string]string
	}{
		{"home", "/home/bob/.codex", "~/.codex", nil},
		{"rules", "/home/bob/.codex/rules", "~/.codex/rules", nil},
		{"relocated home", "/home/bob/codex-relocated", "$CODEX_HOME", map[string]string{"CODEX_HOME": "/home/bob/codex-relocated"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fsys := fixtureFS{root: filepath.Join(codexFixtures, "linux"), goos: "linux"}
			faulty := faultFS{walkFS: fsys, readDir: map[string]error{tc.dir: injected}}
			res, err := walkUser(context.Background(), faulty, fixtureResolver(t, fsys, tc.vars), "linux", rowsOf("codex"))
			if !errors.Is(err, injected) {
				t.Fatalf("want the wrapped injected error, got %v", err)
			}
			eq(t, "files of a failed unit", len(res.Files), 0)
			if msg := err.Error(); strings.Contains(msg, "/home/bob") || !strings.Contains(msg, tc.logical+":") {
				t.Errorf("error %q: want the logical path %s and no absolute home path", msg, tc.logical)
			}
		})
	}
}

// The allow-list of the cli-config.json row is enforced, not only declared:
// the model built from the row holds the allowed keys of both candidates and
// none of the identity keys that the files contain (§2.2.2, §2.9).
func TestCursorCLIConfigIdentityKeysDiscarded(t *testing.T) {
	t.Parallel()
	rows := slices.DeleteFunc(rowsOf("cursor"), func(r Row) bool { return r.Base != BaseCursorCLI })
	if len(rows) != 1 {
		t.Fatalf("want one $CURSOR_CLI row, got %d", len(rows))
	}
	row := rows[0]
	res, _ := walkUserFixture(t, cursorFixtures, "linux",
		map[string]string{"CURSOR_CONFIG_DIR": "/home/bob/cursor-relocated"}, rows)
	in := parse.UnitInput{ID: "user", Kind: "user", OS: "linux", Mode: "local"}
	for _, f := range res.Files {
		for _, key := range []string{"authInfo", "model"} {
			if !strings.Contains(string(f.Content), `"`+key+`"`) {
				t.Fatalf("fixture %s must contain the key %s", f.Path, key)
			}
		}
		in.Files = append(in.Files, parse.FileInput{
			Path: f.Path, Client: row.Client, Scope: model.Scope(row.Scope), Format: row.Format, Size: f.Size,
			Settings: slices.Contains(row.Nodes, parse.KindSettings), Keys: row.Keys, Data: f.Content,
		})
	}
	got := map[string][]string{}
	for _, n := range parse.ModelUnit(context.Background(), in).Nodes {
		if n.Kind != parse.KindSettings {
			continue
		}
		if !n.PrivacyRestricted {
			t.Errorf("%s: settings node is not privacy_restricted", n.File)
		}
		doc, status := n.Root().Get("doc")
		if status != model.StatusFound {
			t.Fatalf("%s: no doc", n.File)
		}
		for _, m := range doc.Members() {
			got[n.File] = append(got[n.File], m.Key)
		}
	}
	eq(t, "modelled keys", got, map[string][]string{
		"$CURSOR_CONFIG_DIR/cli-config.json": {"version", "approvalMode"},
		"~/.cursor/cli-config.json":          {"version", "permissions"},
	})
}

// The rows marked not read in §2.2.2 and §2.2.3 are in the table as data;
// unsupported Cursor policy/state and Codex MDM sources report not_assessed.
func TestCursorCodexNotReadRows(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		client    string
		notRead   int
		notAssess []string
	}{
		{"cursor", 2, []string{ReasonUnsupportedInMode, ReasonUnsupportedInMode}},
		{"codex", 3, []string{ReasonUnsupportedInMode}},
	} {
		var n int
		var na []string
		for _, r := range rowsOf(tc.client) {
			if r.NotRead == "" {
				continue
			}
			n++
			if r.NotAssessed != "" {
				na = append(na, r.NotAssessed)
			}
		}
		if n != tc.notRead {
			t.Errorf("%s: want %d not-read rows, got %d", tc.client, tc.notRead, n)
		}
		eq(t, tc.client+" not assessed", na, tc.notAssess)
	}
}
