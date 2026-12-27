// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/platform/paths"
)

// claudeFixtures is the fixture tree (testdata/fixtures/discovery/claude-code).
const claudeFixtures = "../../../testdata/fixtures/discovery/claude-code"

// fixtureFS serves a target-OS file system from a fixture directory, so that
// macOS and Windows paths are walked on any runner. Absolute names are paths
// of the target OS (C:\Profiles\bob is <root>/C/Profiles/bob); relative names
// are under root. Stored names are mapped as the fixture README says.
type fixtureFS struct {
	root string
	goos string
}

// dotName reports the dot names the fixtures store with a leading "_" instead
// (README "Stored names"). Only these are mapped, so a genuine "_x" entry keeps
// its name.
func dotName(seg string) bool {
	switch seg {
	case ".bash_profile", ".bashrc", ".claude", ".claude.json", ".codex", ".config", ".copilot",
		".credentials.json", ".cursor", ".cursorignore", ".cursorrules", ".devcontainer", ".env", ".env.local",
		".env.production", ".gemini", ".github", ".mcp.json", ".profile", ".vscode", ".zprofile", ".zshrc":
		return true
	}
	return false
}

func toDisk(seg string) string {
	switch {
	case seg == "CLAUDE.md":
		return "CLAUDE.fixture.md"
	case seg == "AGENTS.md":
		return "AGENTS.fixture.md"
	case dotName(seg):
		return "_" + seg[1:]
	}
	return seg
}

func fromDisk(seg string) string {
	switch {
	case seg == "CLAUDE.fixture.md":
		return "CLAUDE.md"
	case seg == "AGENTS.fixture.md":
		return "AGENTS.md"
	case strings.HasPrefix(seg, "_") && dotName("."+seg[1:]):
		return "." + seg[1:]
	}
	return seg
}

func (f fixtureFS) disk(name string) string {
	p := name
	if f.goos == "windows" {
		p = strings.ReplaceAll(p, `\`, "/")
		if len(p) >= 2 && p[1] == ':' {
			p = p[:1] + p[2:]
		}
	}
	p = strings.TrimPrefix(p, "/")
	if p == "." || p == "" {
		return f.root
	}
	segs := []string{f.root}
	for _, s := range strings.Split(p, "/") {
		segs = append(segs, toDisk(s))
	}
	return filepath.Join(segs...)
}

type renamedEntry struct {
	fs.DirEntry
	name string
}

func (e renamedEntry) Name() string { return e.name }

func (f fixtureFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	d, err := os.Open(f.disk(name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	ents, err := d.ReadDir(n)
	out := make([]fs.DirEntry, 0, len(ents))
	for _, e := range ents {
		out = append(out, renamedEntry{DirEntry: e, name: fromDisk(e.Name())})
	}
	return out, err
}

func (f fixtureFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(f.disk(name)) }

func (f fixtureFS) Open(name string) (io.ReadCloser, error) { return os.Open(f.disk(name)) }

func (f fixtureFS) isDir(name string) bool {
	fi, err := os.Stat(f.disk(name))
	return err == nil && fi.IsDir()
}

// The fixture homes avoid the macOS home prefix, which the owner-identifier check
// refuses in any file or file name.
func fixtureHome(goos string) string {
	return map[string]string{"darwin": "/Volumes/Data/bob", "linux": "/home/bob", "windows": `C:\Profiles\bob`}[goos]
}

// walkFixtureUser walks the user scope of the goos fixture with the given
// environment variables through a counting file system.
func walkFixtureUser(t *testing.T, goos string, vars map[string]string) (UserResult, *countingFS) {
	t.Helper()
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, goos), goos: goos}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(context.Background(), c, fixtureResolver(t, fsys, vars), goos, rowsOf("claude-code"))
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	return res, c
}

// fixtureResolver resolves the roots of the fixture's OS with vars.
func fixtureResolver(t *testing.T, fsys fixtureFS, vars map[string]string) *paths.Resolver {
	t.Helper()
	r, err := paths.New(paths.Env{
		OS:        fsys.goos,
		Home:      fixtureHome(fsys.goos),
		LookupEnv: func(n string) (string, bool) { v, ok := vars[n]; return v, ok },
		Exists:    fsys.isDir,
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	return r
}

type found struct {
	Path   string
	Scope  FindingScope
	Format string
}

func summarise(files []File) []found {
	out := []found{}
	for _, f := range files {
		if f.Refused != "" {
			out = append(out, found{Path: f.Path + " refused " + f.Refused})
			continue
		}
		out = append(out, found{Path: f.Path, Scope: f.Pattern.Scope, Format: f.Pattern.Format})
	}
	return out
}

func userWant(managed string) []found {
	u := func(p, format string) found { return found{"~/.claude/" + p, FindingUser, format} }
	m := func(p string) found { return found{managed + "/" + p, FindingManaged, "json"} }
	return []found{
		u("settings.json", "json"),
		u("agents/reviewer.md", "markdown"),
		u("skills/deploy/SKILL.md", "markdown"),
		u("commands/build.md", "markdown"),
		u("commands/a/b/c/d/deep.md", "markdown"),
		u("CLAUDE.md", "markdown"),
		{"~/.claude.json", FindingUser, "json"},
		u("remote-settings.json", "json"),
		m("managed-settings.json"),
		m("managed-settings.d/10-base.json"),
		m("managed-mcp.json"),
	}
}

func managedDir(goos string) string {
	return map[string]string{
		"darwin":  "/Library/Application Support/ClaudeCode",
		"linux":   "/etc/claude-code",
		"windows": "C:/Program Files/ClaudeCode",
	}[goos]
}

func mdmNotAssessed() []NotAssessedRecord {
	return []NotAssessedRecord{{Reason: "unsupported_in_mode", Detail: "MDM and registry policy sources"}}
}

// Criterion 1 (user and managed rows): every read row of §2.2.1 is found in
// the fixture of each operating system with the scope and format of the
// table; the rows that are not read yield their not_assessed record.
func TestClaudeUserRowsPerOS(t *testing.T) {
	t.Parallel()
	wantNA := map[string][]NotAssessedRecord{"darwin": mdmNotAssessed(), "linux": {}, "windows": mdmNotAssessed()}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res, _ := walkFixtureUser(t, goos, nil)
			eq(t, "files", summarise(res.Files), userWant(managedDir(goos)))
			eq(t, "not assessed", res.NotAssessedRecords, wantNA[goos])
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			eq(t, "complete", res.Complete, true)
		})
	}
}

// Criterion 1 (project and local rows): the repository rows are found by the
// walk with the scope and format of the table, within their depth bounds.
func TestClaudeRepoRows(t *testing.T) {
	t.Parallel()
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table())})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	root := filepath.Join(claudeFixtures, "repo")
	// The repository rows are the same on every OS (TestRepoRowsSameOnEveryOS);
	// the walk runs once per OS of the injected file system.
	for _, goos := range []string{"darwin", "linux", "windows"} {
		res, err := w.walk(context.Background(), fixtureFS{root: root, goos: goos}, Unit{ID: "local/repo", Root: root})
		if err != nil {
			t.Fatalf("%s walk: %v", goos, err)
		}
		eq(t, goos+" files", summarise(res.Files), repoWant())
	}
}

// repoWant is what the project and local rows find in the repo fixture.
func repoWant() []found {
	p := func(path, format string) found { return found{path, FindingProject, format} }
	return []found{
		p(".claude/agents/reviewer.md", "markdown"),
		p(".claude/commands/a/b/c/d/deep.md", "markdown"),
		p(".claude/commands/build.md", "markdown"),
		p(".claude/settings.json", "json"),
		{".claude/settings.local.json", FindingLocal, "json"},
		p(".claude/skills/deploy/SKILL.md", "markdown"),
		p(".mcp.json", "json"),
		p("CLAUDE.local.md", "markdown"),
		p("CLAUDE.md", "markdown"),
		p("a/b/c/CLAUDE.md", "markdown"),
		p("docs/CLAUDE.md", "markdown"),
	}
}

// realLayout copies the fixture directory src into a temporary directory under
// the real Claude Code names and returns that directory.
func realLayout(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	out, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatalf("open temporary directory: %v", err)
	}
	defer func() { _ = out.Close() }()
	in := os.DirFS(src)
	err = fs.WalkDir(in, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		segs := strings.Split(p, "/")
		for i, s := range segs {
			segs[i] = fromDisk(s)
		}
		to := filepath.Join(segs...)
		if d.IsDir() {
			return out.Mkdir(to, 0o700)
		}
		data, err := fs.ReadFile(in, p)
		if err != nil {
			return err
		}
		return out.WriteFile(to, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	return dst
}

// The fixtures in their real layout, on the real file system of the runner:
// the exported walks find the same files as through the injected file system.
// The managed rows are absolute paths of the runner and are left out.
func TestClaudeFixturesInRealLayout(t *testing.T) {
	t.Parallel()
	home := realLayout(t, filepath.Join(claudeFixtures, "linux", "home", "bob"))
	r, err := paths.New(paths.Env{
		OS: runtime.GOOS, Home: home,
		LookupEnv: func(string) (string, bool) { return "", false },
		Exists: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && fi.IsDir()
		},
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	var rows []Row
	for _, row := range rowsOf("claude-code") {
		if row.Base != BaseSystem {
			rows = append(rows, row)
		}
	}
	user, err := WalkUser(context.Background(), r, runtime.GOOS, rows)
	if err != nil {
		t.Fatalf("WalkUser: %v", err)
	}
	var want []found
	for _, f := range userWant("") {
		if f.Scope == FindingUser {
			want = append(want, f)
		}
	}
	eq(t, "user files", summarise(user.Files), want)
	eq(t, "user complete", user.Complete, true)

	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table())})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	repo, err := w.Walk(context.Background(), Unit{ID: "local/repo", Root: realLayout(t, filepath.Join(claudeFixtures, "repo"))})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	eq(t, "repo files", summarise(repo.Files), repoWant())
	eq(t, "repo complete", repo.Complete, true)
}

// Criterion 2: with CLAUDE_CONFIG_DIR set, settings and the other $CLAUDE
// files are read from the relocated root and never from ~/.claude; the
// .claude.json of the relocated root is used when it exists, else
// ~/.claude.json (assumption A-3).
func TestClaudeConfigDirRelocation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, dir, claudeJSON string
	}{
		{"with .claude.json", "/home/bob/relocated", "$CLAUDE_CONFIG_DIR/.claude.json"},
		{"without .claude.json", "/home/bob/relocated-bare", "~/.claude.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, c := walkFixtureUser(t, "linux", map[string]string{"CLAUDE_CONFIG_DIR": tc.dir})
			m := func(p string) found { return found{"/etc/claude-code/" + p, FindingManaged, "json"} }
			eq(t, "files", summarise(res.Files), []found{
				{"$CLAUDE_CONFIG_DIR/settings.json", FindingUser, "json"},
				{tc.claudeJSON, FindingUser, "json"},
				m("managed-settings.json"), m("managed-settings.d/10-base.json"), m("managed-mcp.json"),
			})
			for _, call := range c.calls {
				if strings.Contains(call, "/home/bob/.claude/") {
					t.Errorf("default root touched while relocated: %s", call)
				}
			}
		})
	}
}

type claudeStatErrorFS struct {
	walkFS
	path string
	err  error
}

func (f claudeStatErrorFS) Lstat(name string) (fs.FileInfo, error) {
	if name == f.path {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: f.err}
	}
	return f.walkFS.Lstat(name)
}

// A-3 permits the home fallback only for absence, never for an inaccessible
// relocated file. Other lookup errors must fail discovery.
func TestClaudeConfigDirLookupErrors(t *testing.T) {
	t.Parallel()
	const dir = "/home/bob/relocated"
	const target = dir + "/.claude.json"
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
	// Obtain a real ENOTDIR without importing the forbidden syscall package.
	_, notDirErr := fsys.Lstat(dir + "/settings.json/child")
	if runtime.GOOS == "windows" && errors.Is(notDirErr, fs.ErrNotExist) {
		// Windows reports a path below a regular file as absent
		// (ERROR_PATH_NOT_FOUND); the case keeps a lookup error of that
		// path that is not an absence.
		notDirErr = &fs.PathError{Op: "lstat", Path: dir + "/settings.json/child", Err: errors.New("not a directory")}
	}
	if notDirErr == nil || errors.Is(notDirErr, fs.ErrNotExist) {
		t.Fatalf("want a non-absence error below a regular file, got %v", notDirErr)
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"permission", fs.ErrPermission},
		{"io", errors.New("injected I/O failure")},
		{"not_directory", notDirErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := paths.New(paths.Env{
				OS: "linux", Home: fixtureHome("linux"), Exists: fsys.isDir,
				LookupEnv: func(n string) (string, bool) { return dir, n == "CLAUDE_CONFIG_DIR" },
			})
			if err != nil {
				t.Fatalf("paths.New: %v", err)
			}
			c := &countingFS{
				inner:  claudeStatErrorFS{walkFS: fsys, path: target, err: tc.err},
				denied: map[string]bool{target: errors.Is(tc.err, fs.ErrPermission)},
			}
			res, err := walkUser(context.Background(), c, r, "linux", rowsOf("claude-code"))
			if !errors.Is(err, tc.err) {
				t.Errorf("want wrapped %v, got %v", tc.err, err)
			}
			if msg := fmt.Sprint(err); strings.Contains(msg, target) || !strings.Contains(msg, "$CLAUDE_CONFIG_DIR/.claude.json") {
				t.Errorf("error %q: want the logical path, not %s", msg, target)
			}
			eq(t, "complete", res.Complete, false)
			for _, f := range res.Files {
				if f.Path == "~/.claude.json" {
					t.Error("reported home fallback after relocated lookup error")
				}
			}
			for _, call := range c.calls {
				if strings.HasSuffix(call, " /home/bob/.claude.json") {
					t.Errorf("home fallback touched after relocated lookup error: %s", call)
				}
			}
		})
	}
}

// Criterion 3: the legacy C:\ProgramData\ClaudeCode\ is a row that is not
// read, and no file-system call names it (difference D-5).
func TestClaudeLegacyWindowsPathNotRead(t *testing.T) {
	t.Parallel()
	var legacy []Row
	for _, r := range rowsOf("claude-code") {
		if strings.Contains(r.Path.Windows, "ProgramData") {
			legacy = append(legacy, r)
		}
	}
	if len(legacy) != 1 || legacy[0].NotRead == "" || legacy[0].Scope != FindingManaged {
		t.Fatalf("want one managed not-read row for C:/ProgramData/ClaudeCode, got %+v", legacy)
	}
	_, c := walkFixtureUser(t, "windows", nil)
	for _, call := range c.calls {
		if strings.Contains(call, `ProgramData\ClaudeCode`) {
			t.Errorf("legacy path touched: %s", call)
		}
	}
}

// The rows marked not read in §2.2.1 are in the table as data with their
// reason; only the MDM and registry row reports not_assessed.
func TestClaudeNotReadRows(t *testing.T) {
	t.Parallel()
	got := map[string]Row{}
	for _, r := range rowsOf("claude-code") {
		if r.NotRead != "" {
			got[r.Path.Darwin+"|"+r.Path.Windows] = r
		}
	}
	// The plugin directory is read since Scan v0.2 (plugins.go); only the
	// plugin parts that no row reads are listed (TestPluginRowsUnreadPartsListed).
	if len(got) != 3 {
		t.Fatalf("want 3 not-read rows (legacy Windows path, MDM and registry, unread plugin parts), got %d: %+v", len(got), got)
	}
	var mdm int
	for _, r := range got {
		if r.NotAssessed == "" {
			continue
		}
		mdm++
		eq(t, "mdm row", []string{r.NotAssessed, r.Detail, r.Path.Linux},
			[]string{"unsupported_in_mode", "MDM and registry policy sources", ""})
	}
	if mdm != 1 {
		t.Errorf("want exactly one not-read row with a not_assessed reason, got %d", mdm)
	}
}

// The parser and node kinds of every read row are table data.
// CLAUDE.md files use the frontmatter parser, which §3.1 gives
// for every *.md instruction file; the managed cache is inventory only and
// produces no settings node.
func TestClaudeRowParsersAndNodes(t *testing.T) {
	t.Parallel()
	settings := "jsonc file settings hook permission_rule command"
	mcp := "jsonc file mcp_server command"
	doc := "frontmatter file agent_doc instruction_file hook command"
	instr := "frontmatter file instruction_file"
	script := "shell file command"
	want := map[string]string{
		"settings.json": settings, "agents/*.md": doc, "skills/*/SKILL.md": doc, "commands/**/*.md": doc,
		"CLAUDE.md": instr, ".claude.json": "claudejson file mcp_server trust_entry command",
		"remote-settings.json":  "jsonc file",
		".claude/settings.json": settings, ".claude/settings.local.json": settings, ".mcp.json": mcp,
		".claude/agents/*.md": doc, ".claude/skills/*/SKILL.md": doc, ".claude/commands/**/*.md": doc,
		"CLAUDE.local.md": instr, "**/CLAUDE.md": instr,
		"/etc/claude-code/managed-settings.json": settings, "/etc/claude-code/managed-settings.d/*.json": settings,
		"/etc/claude-code/managed-mcp.json": mcp,
		// Scan v0.2 plugin and skill-script rows (plugins.go).
		"plugins/**/.claude-plugin/plugin.json": "jsonc file agent_doc hook command", "plugins/**/hooks/hooks.json": "jsonc file hook command",
		"plugins/**/.mcp.json": mcp, "plugins/**/skills/*/SKILL.md": doc, "plugins/**/agents/*.md": doc,
		"plugins/**/commands/*.md": doc, "skills/*/**/*.sh": script, "skills/*/**/*.bash": script,
		"plugins/**/skills/*/*.sh": script, "plugins/**/skills/*/*.bash": script,
		"plugins/**/skills/*/*/*.sh": script, "plugins/**/skills/*/*/*.bash": script,
		".claude/skills/*/**/*.sh": script, ".claude/skills/*/**/*.bash": script,
	}
	got := map[string]string{}
	for _, r := range rowsOf("claude-code") {
		if r.NotRead != "" {
			continue
		}
		p := r.Path.Linux
		if p == "" {
			p = r.Path.Windows
		}
		v := strings.Join(append([]string{r.Parser}, r.Nodes...), " ")
		// The .claude.json rows of macOS and Linux and of Windows share a path.
		if prev, ok := got[p]; ok && prev != v {
			t.Errorf("rows of %s differ: %q and %q", p, prev, v)
		}
		got[p] = v
	}
	eq(t, "parser and nodes", got, want)
}

// Criterion 1 needs no OS-specific repository path: RepoPatterns takes the
// Linux path, so every <repo> row of the table must be the same on every
// OS.
func TestRepoRowsSameOnEveryOS(t *testing.T) {
	t.Parallel()
	for _, r := range Table() {
		if r.Base == BaseRepo && (r.Path.Darwin != r.Path.Linux || r.Path.Windows != r.Path.Linux) {
			t.Errorf("%s <repo> row differs per OS: %+v", r.Client, r.Path)
		}
	}
}

// The Windows column of the .claude.json row is %USERPROFILE%\.claude.json,
// not "same": CLAUDE_CONFIG_DIR does not relocate it there.
func TestClaudeWindowsClaudeJSONNotRelocated(t *testing.T) {
	t.Parallel()
	res, c := walkFixtureUser(t, "windows", map[string]string{"CLAUDE_CONFIG_DIR": `C:\Profiles\bob\relocated`})
	m := func(p string) found { return found{"C:/Program Files/ClaudeCode/" + p, FindingManaged, "json"} }
	eq(t, "files", summarise(res.Files), []found{
		{"$CLAUDE_CONFIG_DIR/settings.json", FindingUser, "json"},
		{"~/.claude.json", FindingUser, "json"},
		m("managed-settings.json"), m("managed-settings.d/10-base.json"), m("managed-mcp.json"),
	})
	for _, call := range c.calls {
		if strings.Contains(call, `relocated\.claude.json`) {
			t.Errorf("relocated .claude.json touched on Windows: %s", call)
		}
	}
}

// A denied user directory is a diagnostic at its logical path and makes the
// result incomplete: it is never reported as complete.
func TestClaudeDeniedUserDirIsIncomplete(t *testing.T) {
	t.Parallel()
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
	r := fixtureResolver(t, fsys, nil)
	c := &countingFS{inner: fsys, denied: map[string]bool{"/home/bob/.claude/agents": true}}
	res, err := walkUser(context.Background(), c, r, "linux", rowsOf("claude-code"))
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagPermissionDenied, Path: "~/.claude/agents"}})
	eq(t, "complete", []any{res.Complete, res.IncompleteReason}, []any{false, DiagPermissionDenied})
}

// A denied user file is refused at its logical path and never read as empty;
// the files beside it are still reported.
func TestClaudeDeniedUserFileIsRefused(t *testing.T) {
	t.Parallel()
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
	c := &countingFS{inner: fsys, denied: map[string]bool{"/home/bob/.claude/settings.json": true}}
	res, err := walkUser(context.Background(), c, fixtureResolver(t, fsys, nil), "linux", rowsOf("claude-code"))
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	want := userWant(managedDir("linux"))
	want[0] = found{Path: "~/.claude/settings.json refused " + DiagPermissionDenied}
	eq(t, "files", summarise(res.Files), want)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagPermissionDenied, Path: "~/.claude/settings.json"}})
}

// crowdedFS lists more entries of one directory than any budget allows.
type crowdedFS struct {
	walkFS
	dir string
}

func (f crowdedFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	ents, err := f.walkFS.ReadDir(name, n)
	if name != f.dir || err != nil {
		return ents, err
	}
	return slices.Repeat(ents[:1], n), nil
}

// The user scope has the entry budget of the repository walk: a directory
// that exceeds it yields no file, the result is incomplete, and the other
// rows are still read.
func TestClaudeUserEntryLimit(t *testing.T) {
	t.Parallel()
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
	c := crowdedFS{walkFS: fsys, dir: "/home/bob/.claude/agents"}
	res, err := walkUser(context.Background(), c, fixtureResolver(t, fsys, nil), "linux", rowsOf("claude-code"))
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	want := slices.DeleteFunc(userWant(managedDir("linux")), func(f found) bool {
		return strings.HasPrefix(f.Path, "~/.claude/agents/")
	})
	eq(t, "files", summarise(res.Files), want)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagWalkLimitReached, Path: "~/.claude/agents", Detail: "entries"}})
	eq(t, "complete", []any{res.Complete, res.IncompleteReason, res.NotAssessed},
		[]any{false, IncompleteWalkLimit, NotAssessedTreeTruncated})
}

// An operating system that is not the one the roots were resolved for would
// read the wrong managed locations, and an unknown one would read nothing:
// both are errors, never an empty complete result.
func TestWalkUserRefusesOtherOS(t *testing.T) {
	t.Parallel()
	for _, resolved := range []string{"darwin", "linux", "windows"} {
		fsys := fixtureFS{root: filepath.Join(claudeFixtures, resolved), goos: resolved}
		r := fixtureResolver(t, fsys, nil)
		for _, goos := range []string{"darwin", "linux", "windows", "plan9", ""} {
			res, err := walkUser(context.Background(), fsys, r, goos, rowsOf("claude-code"))
			if goos == resolved {
				if err != nil {
					t.Errorf("roots of %s walked for %s: %v", resolved, goos, err)
				}
				continue
			}
			if err == nil || res.Complete {
				t.Errorf("roots of %s walked for %q: complete %v, error %v; want an error", resolved, goos, res.Complete, err)
			}
		}
	}
}

type faultFS struct {
	walkFS
	readDir, open map[string]error
	// plain returns the errors as they are, without an *fs.PathError.
	plain bool
}

func (f faultFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	if err, ok := f.readDir[name]; ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return f.walkFS.ReadDir(name, n)
}

func (f faultFS) Open(name string) (io.ReadCloser, error) {
	if err, ok := f.open[name]; ok {
		if f.plain {
			return nil, err
		}
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return f.walkFS.Open(name)
}

// An error of the user walk names the logical path of §5.3, never the
// absolute home path, and keeps its cause.
func TestClaudeUserErrorsCarryLogicalPath(t *testing.T) {
	t.Parallel()
	injected := errors.New("injected I/O failure")
	for _, tc := range []struct {
		name, logical string
		fsys          faultFS
	}{
		{"readdir", "~/.claude/agents", faultFS{readDir: map[string]error{"/home/bob/.claude/agents": injected}}},
		{"open", "~/.claude/settings.json", faultFS{open: map[string]error{"/home/bob/.claude/settings.json": injected}}},
		{"open without a path error", "~/.claude/settings.json", faultFS{open: map[string]error{"/home/bob/.claude/settings.json": injected}, plain: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
			tc.fsys.walkFS = fsys
			_, err := walkUser(context.Background(), tc.fsys, fixtureResolver(t, fsys, nil), "linux", rowsOf("claude-code"))
			if !errors.Is(err, injected) {
				t.Fatalf("want wrapped injected error, got %v", err)
			}
			if msg := err.Error(); strings.Contains(msg, "/home/bob") || !strings.Contains(msg, tc.logical) {
				t.Errorf("error %q: want the logical path %s and no absolute home path", msg, tc.logical)
			}
		})
	}
}

// cancelFS cancels the walk while a file is opened.
type cancelFS struct {
	walkFS
	cancel context.CancelFunc
}

func (f cancelFS) Open(string) (io.ReadCloser, error) {
	f.cancel()
	return nil, context.Canceled
}

// A walk cancelled during a read reports the cancellation without the
// absolute home path.
func TestClaudeUserCancelledDuringRead(t *testing.T) {
	t.Parallel()
	fsys := fixtureFS{root: filepath.Join(claudeFixtures, "linux"), goos: "linux"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := walkUser(ctx, cancelFS{fsys, cancel}, fixtureResolver(t, fsys, nil), "linux", rowsOf("claude-code"))
	if !errors.Is(err, context.Canceled) || strings.Contains(fmt.Sprint(err), "/home/bob") {
		t.Errorf("error %v: want the cancellation and no absolute home path", err)
	}
}

// The fixture name mapping renames only the listed stand-in names, so a
// genuine "_x" entry keeps its name.
func TestFixtureNameMapping(t *testing.T) {
	t.Parallel()
	for disk, want := range map[string]string{
		"_claude": ".claude", "_claude.json": ".claude.json", "_mcp.json": ".mcp.json",
		"CLAUDE.fixture.md": "CLAUDE.md", "_x": "_x", "__init__.py": "__init__.py",
	} {
		if got := fromDisk(disk); got != want {
			t.Errorf("fromDisk(%q) = %q, want %q", disk, got, want)
		}
		if got := toDisk(want); got != disk {
			t.Errorf("toDisk(%q) = %q, want %q", want, got, disk)
		}
	}
}

// Criterion 4: scope user opens only paths of the table. No call names a
// marker file, the home directory and $CLAUDE are never listed, every listing
// is a directory a bounded glob of the table names, and every opened file is
// a reported candidate.
func TestClaudeUserScopeOpensOnlyTablePaths(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res, c := walkFixtureUser(t, goos, nil)
			home := fixtureHome(goos)
			sep := "/"
			if goos == "windows" {
				sep = `\`
			}
			claude := home + sep + ".claude"
			managed := strings.ReplaceAll(managedDir(goos), "/", sep)
			listable := []string{
				claude + sep + "agents", claude + sep + "skills", claude + sep + "commands", claude + sep + "plugins",
				managed + sep + "managed-settings.d",
			}
			// The bounded globs of the other rows (scan-engine §2.2.4 to §2.2.6), present in Table().
			for _, d := range otherListable(goos) {
				listable = append(listable, strings.ReplaceAll(d, "/", sep))
			}
			for _, call := range c.calls {
				if strings.Contains(strings.ToLower(call), "marker") || strings.Contains(call, "unlisted") {
					t.Errorf("file outside the table touched: %s", call)
				}
			}
			for _, d := range c.ops("readdir") {
				ok := false
				for _, l := range listable {
					// countingFS records host-slashed names (filepath.ToSlash).
					l = filepath.ToSlash(l)
					ok = ok || d == l || strings.HasPrefix(d, l+filepath.ToSlash(sep))
				}
				if !ok {
					t.Errorf("directory listed that no bounded glob names: %s", d)
				}
			}
			opened := c.ops("open")
			var reported []string
			for _, f := range res.Files {
				reported = append(reported, f.Path)
			}
			if len(opened) != len(reported) {
				t.Errorf("opened %d files, reported %d:\n opened %v\n reported %v", len(opened), len(reported), opened, reported)
			}
		})
	}
}
