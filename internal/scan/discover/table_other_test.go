// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// otherFixtures is the fixture tree (testdata/fixtures/discovery/other):
// the rows of scan-engine §2.2.4 to §2.2.6.
const otherFixtures = "../../../testdata/fixtures/discovery/other"

type otherFound struct {
	Path   string
	Client string
	Scope  FindingScope
	Format string
	Unread bool
}

func summariseOther(files []File) []otherFound {
	out := []otherFound{}
	for _, f := range files {
		if f.Refused != "" {
			out = append(out, otherFound{Path: f.Path + " refused " + f.Refused})
			continue
		}
		if f.Unread && f.Content != nil {
			out = append(out, otherFound{Path: f.Path + " unread but has content"})
			continue
		}
		out = append(out, otherFound{Path: f.Path, Client: f.Pattern.Client, Scope: f.Pattern.Scope, Format: f.Pattern.Format, Unread: f.Unread})
	}
	return out
}

func sortedByPath(in []otherFound) []otherFound {
	out := append([]otherFound{}, in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func walkOtherUser(t *testing.T, goos string) (UserResult, *countingFS) {
	t.Helper()
	return walkOtherUserEnv(t, goos, nil)
}

func walkOtherUserEnv(t *testing.T, goos string, env map[string]string) (UserResult, *countingFS) {
	t.Helper()
	fsys := fixtureFS{root: filepath.Join(otherFixtures, goos), goos: goos}
	r, err := paths.New(paths.Env{
		OS:        goos,
		Home:      fixtureHome(goos),
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		Exists:    fsys.isDir,
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(context.Background(), c, r, goos, Table())
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	return res, c
}

func otherUserWant(goos string) []otherFound {
	app := map[string]string{
		"darwin":  "~/Library/Application Support",
		"linux":   "~/.config",
		"windows": "~/AppData/Roaming",
	}[goos]
	managed := map[string][2]string{
		"darwin":  {"/Library/Application Support/GitHubCopilot/managed-settings.json", "/etc/github-copilot/policy.d/10-base.json"},
		"linux":   {"/etc/github-copilot/managed-settings.json", "/etc/github-copilot/policy.d/10-base.json"},
		"windows": {"C:/Program Files/GitHubCopilot/managed-settings.json", "C:/ProgramData/GitHub/Copilot/policy.d/10-base.json"},
	}[goos]
	u := func(client, p, format string) otherFound { return otherFound{p, client, FindingUser, format, false} }
	want := []otherFound{
		u("copilot", "~/.copilot/settings.json", "json"),
		u("copilot", "~/.copilot/mcp-config.json", "json"),
		u("copilot", "~/.copilot/permissions-config.json", "json"),
		u("copilot", "~/.copilot/hooks/pre.json", "json"),
		u("copilot", "~/.copilot/copilot-instructions.md", "markdown"),
		{managed[0], "copilot", FindingManaged, "json", false},
		{managed[1], "copilot", FindingManaged, "json", false},
		u("vscode", app+"/Code/User/settings.json", "jsonc"),
		u("vscode", app+"/Code/User/mcp.json", "jsonc"),
		u("vscode", app+"/Code/User/profiles/work/settings.json", "jsonc"),
		u("vscode", app+"/Code/User/profiles/work/mcp.json", "jsonc"),
		u("vscode", app+"/Code - Insiders/User/settings.json", "jsonc"),
		u("vscode", app+"/Code - Insiders/User/mcp.json", "jsonc"),
		u("vscode", app+"/Code - Insiders/User/profiles/work/settings.json", "jsonc"),
		u("vscode", app+"/Code - Insiders/User/profiles/work/mcp.json", "jsonc"),
	}
	if goos == "linux" {
		want = append(want, otherFound{"/etc/vscode/policy.json", "vscode", FindingManaged, "json", false})
	}
	for _, p := range []string{"~/.zshrc", "~/.zprofile", "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.config/fish/config.fish"} {
		want = append(want, u("cross-tool", p, "line"))
	}
	if goos == "windows" {
		want = append(want,
			u("cross-tool", "~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1", "line"),
			u("cross-tool", "~/Documents/PowerShell/Profile.ps1", "line"),
			u("cross-tool", "~/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", "line"))
	} else {
		want = append(want,
			u("cross-tool", "~/.config/powershell/Microsoft.PowerShell_profile.ps1", "line"),
			u("cross-tool", "~/.config/powershell/profile.ps1", "line"))
	}
	if goos != "linux" {
		want = append(want, u("claude-desktop", app+"/Claude/claude_desktop_config.json", "json"))
	}
	return want
}

// Criterion 1 (user, managed and system rows): every read row of §2.2.4 and
// §2.2.6 is found on the fixture of each operating system, in table order,
// with the client, scope and format of the table; nothing else is found.
func TestOtherUserRowsPerOS(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res, _ := walkOtherUser(t, goos)
			eq(t, "files", summariseOther(res.Files), otherUserWant(goos))
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			eq(t, "complete", res.Complete, true)
		})
	}
}

// Criterion 2: $COPILOT/config.json, mcp-oauth-config/, mcp-secrets/, logs/,
// session-state/ and session-store.db are rows that are not read, and no
// file-system call of the user walk names them; $COPILOT is never listed.
func TestCopilotNeverReadRows(t *testing.T) {
	t.Parallel()
	never := []string{"config.json", "mcp-oauth-config/", "mcp-secrets/", "logs/", "session-state/", "session-store.db"}
	var rows []string
	for _, r := range Table() {
		if r.Base == BaseCopilot && r.NotRead != "" {
			rows = append(rows, r.Path.Linux)
		}
	}
	eq(t, "never-read rows", rows, never)
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			_, c := walkOtherUser(t, goos)
			for _, call := range c.calls {
				call = strings.ReplaceAll(call, `\`, "/")
				for _, n := range never {
					if strings.Contains(call, "/.copilot/"+strings.TrimSuffix(n, "/")) {
						t.Errorf("never-read location touched: %s", call)
					}
				}
				home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
				if call == "readdir "+home || call == "readdir "+home+"/.copilot" {
					t.Errorf("$COPILOT or the home directory listed: %s", call)
				}
			}
		})
	}
}

// otherListable are the directories that the bounded globs of §2.2.4 to
// §2.2.6 name for goos, absolute, written with "/".
func otherListable(goos string) []string {
	home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
	app := map[string]string{
		"darwin": home + "/Library/Application Support", "linux": home + "/.config", "windows": home + "/AppData/Roaming",
	}[goos]
	policy := map[string]string{
		"darwin": "/etc/github-copilot/policy.d", "linux": "/etc/github-copilot/policy.d", "windows": "C:/ProgramData/GitHub/Copilot/policy.d",
	}[goos]
	claudeManaged := map[string]string{
		"darwin": "/Library/Application Support/ClaudeCode/managed-settings.d",
		"linux":  "/etc/claude-code/managed-settings.d", "windows": "C:/Program Files/ClaudeCode/managed-settings.d",
	}[goos]
	listable := []string{
		home + "/.copilot/hooks", policy, app + "/Code/User/profiles", app + "/Code - Insiders/User/profiles",
		// The bounded globs of the Cursor and Codex rows (§2.2.3, merged from main).
		home + "/.cursor/managed", home + "/.cursor/managed/team_*/hooks", home + "/.codex", home + "/.codex/rules",
		// Claude Code (§2.2.1): exact parents and one skill directory.
		claudeManaged, home + "/.claude/agents", home + "/.claude/skills", home + "/.claude/skills/*",
	}
	// Claude commands may list only four directory levels below commands/.
	for depth := 0; depth <= 4; depth++ {
		listable = append(listable, home+"/.claude/commands"+strings.Repeat("/*", depth))
	}
	// Plugin roots up to four levels below plugins/ and their skills, agents
	// and commands directories, a plugin skill and the directories in it;
	// scripts of user skills up to two levels below a skill.
	for depth := 0; depth <= 4; depth++ {
		dir := home + "/.claude/plugins" + strings.Repeat("/*", depth)
		listable = append(listable, dir, dir+"/skills", dir+"/agents", dir+"/commands",
			dir+"/skills/*", dir+"/skills/*/*")
	}
	listable = append(listable, home+"/.claude/skills/*/*", home+"/.claude/skills/*/*/*")
	return listable
}

// Discovery never lists or recurses the home directory (§2.2): every
// listing of the user walk is a directory that a bounded glob names.
func TestOtherUserListsOnlyBoundedGlobs(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			_, c := walkOtherUser(t, goos)
			for _, d := range c.ops("readdir") {
				d = strings.ReplaceAll(d, `\`, "/")
				if !otherDirectoryListable(goos, d) {
					t.Errorf("directory listed that no bounded glob names: %s", d)
				}
			}
		})
	}
}

func otherDirectoryListable(goos, dir string) bool {
	for _, pattern := range otherListable(goos) {
		if ok, err := path.Match(pattern, dir); err == nil && ok {
			return true
		}
	}
	return false
}

// The listing assertion must reject extra directories, including descendants
// of legitimate locations. These probes caught the old prefix exceptions.
func TestOtherListingAllowlistRejectsExtraDirectories(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			home := strings.ReplaceAll(fixtureHome(goos), `\`, "/")
			for _, dir := range []string{
				home + "/.claude/agents", home + "/.claude/skills/x", home + "/.claude/skills/x/scripts/sub",
				home + "/.claude/commands", home + "/.claude/commands/a/b/c/d",
				home + "/.claude/plugins/cache/acme/lint/1.0.0/skills",
				home + "/.claude/plugins/cache/acme/lint/1.0.0/skills/fmt/scripts",
				home + "/.cursor/managed/team_acme/hooks",
			} {
				if !otherDirectoryListable(goos, dir) {
					t.Errorf("documented listing rejected: %s", dir)
				}
			}
			for _, dir := range []string{
				home, home + "/.claude", home + "/.claude/unlisted",
				home + "/.claude/agents/nested", home + "/.claude/skills/x/scripts/sub/nested",
				home + "/.claude/plugins/a/b/c/d/e", home + "/.claude/plugins/cache/acme/lint/1.0.0/hooks",
				home + "/.claude/plugins/cache/acme/lint/1.0.0/skills/fmt/scripts/lib",
				home + "/.claude/commands/a/b/c/d/e",
				home + "/managed-settings.d", "/etc/claude-code/managed-settings.d/nested",
				home + "/.copilot/hooks/nested", home + "/.cursor/managed/team_acme/hooks/nested",
			} {
				if otherDirectoryListable(goos, dir) {
					t.Errorf("unexpected listing permitted: %s", dir)
				}
			}
		})
	}
}

// §2.2.4 gives instruction files no row-specific depth cap. Only the
// repository-wide limit of §2.5 applies, including its truncation diagnostic.
func TestCopilotInstructionsWalkDepth(t *testing.T) {
	t.Parallel()
	for _, depth := range []int{0, 4, 5, MaxWalkDepth - 2, MaxWalkDepth - 1} {
		t.Run(strconv.Itoa(depth), func(t *testing.T) {
			p := ".github/instructions/" + strings.Repeat("nested/", depth) + "style.instructions.md"
			res, c := walkOtherRepo(t, unitOf(map[string]string{p: "Fixture instruction text.\n"}), nil)
			if depth+2 > MaxWalkDepth {
				eq(t, "files", paths0(res.Files), []string{})
				eq(t, "complete", res.Complete, false)
				eq(t, "not assessed", res.NotAssessed, NotAssessedTreeTruncated)
				eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagWalkLimitReached, Path: path.Dir(p), Detail: "depth"}})
				eq(t, "opens", c.ops("open"), []string(nil))
				return
			}
			eq(t, "files", paths0(res.Files), []string{p})
			eq(t, "opens", c.ops("open"), []string{p})
			eq(t, "complete", res.Complete, true)
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
		})
	}
}

// otherTracked is the git index of the repo fixture.
func otherTracked(p string) gitindex.Tracked {
	switch p {
	case ".env", ".env.production", ".claude.json", ".claude/.credentials.json", ".codex/auth.json",
		".cursor/cli-config.json", "claude_desktop_config.json":
		return gitindex.TrackedTrue
	}
	return gitindex.TrackedFalse
}

func walkOtherRepo(t *testing.T, fsys walkFS, tracked func(string) gitindex.Tracked) (WalkResult, *countingFS) {
	t.Helper()
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), Tracked: tracked})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := w.walk(context.Background(), c, Unit{ID: "local/repo", Root: "repo"})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return res, c
}

// Criterion 1 (project rows), 3, 4 and 5 on the repo fixture: every
// read row of §2.2.4 to §2.2.6 is found; tracked .env files are read and
// untracked ones are not candidates; credential-store names are listed and
// never opened; .github/CODEOWNERS wins; only the referenced composite action
// is a candidate; files beyond depth 4 are not candidates.
func TestOtherRepoRows(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(otherFixtures, "repo")
			res, c := walkOtherRepo(t, fixtureFS{root: root, goos: goos}, otherTracked)
			p := func(client, path, format string) otherFound {
				return otherFound{path, client, FindingProject, format, false}
			}
			n := func(path string) otherFound { return otherFound{path, "cross-tool", FindingProject, "name", true} }
			want := []otherFound{
				p("copilot", ".github/copilot/settings.json", "json"),
				p("copilot", ".github/copilot/settings.local.json", "json"),
				p("claude-code", ".mcp.json", "json"),
				p("copilot", ".github/hooks/pre.json", "json"),
				p("copilot", ".github/mcp.json", "json"),
				p("copilot", ".github/copilot-instructions.md", "markdown"),
				p("copilot", ".github/instructions/go/style.instructions.md", "markdown"),
				p("copilot", ".github/agents/review.agent.md", "markdown"),
				p("copilot", ".github/workflows/copilot-setup-steps.yml", "yaml"),
				p("vscode", ".vscode/settings.json", "jsonc"),
				p("vscode", ".vscode/mcp.json", "jsonc"),
				p("github-actions", ".github/workflows/ci.yml", "yaml"),
				p("github-actions", ".github/workflows/agent.lock.yml", "yaml"),
				p("github-actions", ".github/workflows/release.yaml", "yaml"),
				p("github-actions", ".github/workflows/agent.md", "markdown"),
				p("github-actions", ".github/actions/x/action.yml", "yaml"),
				p("github-actions", ".github/actions/y/action.yaml", "yaml"),
				p("github-actions", ".github/workflows/actions.lock", "yaml"),
				p("github-actions", ".github/CODEOWNERS", "line"),
				p("gemini", "GEMINI.md", "markdown"),
				p("gemini", ".gemini/settings.json", "json"),
				p("cross-tool", "package.json", "json"),
				p("cross-tool", "Makefile", "line"),
				p("cross-tool", "GNUmakefile", "line"),
				p("cross-tool", "justfile", "line"),
				p("cross-tool", "Taskfile.yml", "yaml"),
				p("cross-tool", "Taskfile.yaml", "yaml"),
				p("cross-tool", "scripts/build.sh", "line"),
				p("cross-tool", "scripts/env.bash", "line"),
				p("cross-tool", "scripts/prompt.zsh", "line"),
				p("cross-tool", "scripts/a/b/c/run.ps1", "line"),
				p("cross-tool", "Dockerfile", "line"),
				p("cross-tool", "Dockerfile.dev", "line"),
				p("cross-tool", ".devcontainer/Dockerfile", "line"),
				p("cross-tool", ".devcontainer/devcontainer.json", "json"),
				p("cross-tool", "docker-compose.yml", "yaml"),
				p("cross-tool", "compose.yaml", "yaml"),
				p("cross-tool", "compose.yml", "yaml"),
				p("cross-tool", "docker-compose.dev.yaml", "yaml"),
				p("cross-tool", ".env", "line"),
				p("cross-tool", ".env.production", "line"),
				n(".claude.json"),
				n(".claude/.credentials.json"),
				n(".codex/auth.json"),
				n(".cursor/cli-config.json"),
				n("claude_desktop_config.json"),
			}
			eq(t, "files", sortedByPath(summariseOther(res.Files)), sortedByPath(want))
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			for _, o := range c.ops("open") {
				for _, name := range []string{"auth.json", ".credentials.json", ".claude.json", "cli-config.json", "claude_desktop_config.json", ".env.local"} {
					if strings.HasSuffix(o, "/"+name) || o == name {
						t.Errorf("name-only or untracked file opened: %s", o)
					}
				}
			}
		})
	}
}

// mapFS serves an in-memory unit to the walk.
type mapFS struct{ m fstest.MapFS }

func (f mapFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) { return fs.ReadDir(f.m, name) }
func (f mapFS) Lstat(name string) (fs.FileInfo, error)            { return fs.Stat(f.m, name) }
func (f mapFS) Open(name string) (io.ReadCloser, error)           { return f.m.Open(name) }

func unitOf(files map[string]string) mapFS {
	m := fstest.MapFS{}
	for p, s := range files {
		m[p] = &fstest.MapFile{Data: []byte(s), Mode: 0o644}
	}
	return mapFS{m}
}

func paths0(files []File) []string {
	out := []string{}
	for _, f := range files {
		out = append(out, f.Path)
	}
	return out
}

// Criterion 3: a tracked .codex/auth.json is a candidate by name and is never
// opened; an untracked one is no candidate; with an unknown git state the
// tracked-only rows are listed by name and nothing is read (fail closed).
func TestNameOnlyAndTrackedRows(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		".codex/auth.json":     "fixture content that must not be read",
		"sub/.codex/auth.json": "fixture content that must not be read",
		".env":                 "FIXTURE=1\n",
	}
	tracked := func(p string) gitindex.Tracked {
		if p == ".codex/auth.json" || p == ".env" {
			return gitindex.TrackedTrue
		}
		return gitindex.TrackedFalse
	}
	for _, tc := range []struct {
		name    string
		tracked func(string) gitindex.Tracked
		want    []otherFound
	}{
		{"index read", tracked, []otherFound{
			{".codex/auth.json", "cross-tool", FindingProject, "name", true},
			{".env", "cross-tool", FindingProject, "line", false},
		}},
		{"index unknown", nil, []otherFound{
			{".codex/auth.json", "cross-tool", FindingProject, "name", true},
			{".env", "cross-tool", FindingProject, "line", true},
			{"sub/.codex/auth.json", "cross-tool", FindingProject, "name", true},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, c := walkOtherRepo(t, unitOf(files), tc.tracked)
			eq(t, "files", sortedByPath(summariseOther(res.Files)), tc.want)
			for _, o := range c.ops("open") {
				if strings.HasSuffix(o, "auth.json") || (tc.tracked == nil && o == ".env") {
					t.Errorf("opened %s", o)
				}
			}
		})
	}
}

// Criterion 4: the first CODEOWNERS of the GitHub order wins.
func TestCODEOWNERSFirstFoundWins(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		have []string
		want string
	}{
		{[]string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}, ".github/CODEOWNERS"},
		{[]string{".github/CODEOWNERS", "docs/CODEOWNERS"}, ".github/CODEOWNERS"},
		{[]string{"CODEOWNERS", "docs/CODEOWNERS"}, "CODEOWNERS"},
		{[]string{"docs/CODEOWNERS"}, "docs/CODEOWNERS"},
	} {
		t.Run(strings.Join(tc.have, "+"), func(t *testing.T) {
			t.Parallel()
			files := map[string]string{}
			for _, p := range tc.have {
				files[p] = "* @acme/owners\n"
			}
			res, _ := walkOtherRepo(t, unitOf(files), nil)
			eq(t, "files", paths0(res.Files), []string{tc.want})
		})
	}
}

// Criterion 5: a local composite action is a candidate only when a workflow
// uses it as ./<dir>.
func TestReferencedCompositeActions(t *testing.T) {
	t.Parallel()
	actions := map[string]string{
		".github/actions/x/action.yml":         "runs:\n  using: composite\n",
		".github/actions/y/action.yaml":        "runs:\n  using: composite\n",
		".github/actions/a/b/action.yml":       "runs:\n  using: composite\n",
		".github/actions/xx/action.yml":        "runs:\n  using: composite\n",
		".github/actions/n/action.yml":         "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/x\n",
		".github/actions/a/b/c/d/e/action.yml": "runs:\n  using: composite\n",
	}
	for _, tc := range []struct {
		name, workflow string
		want           []string
	}{
		{"no workflow", "", []string{}},
		{"x", "jobs:\n  b:\n    steps:\n      - uses: ./.github/actions/x\n", []string{".github/actions/x/action.yml"}},
		{"quoted with slash", "jobs:\n  b:\n    steps:\n      - uses: './.github/actions/y/'\n", []string{".github/actions/y/action.yaml"}},
		{
			"nested and job level", "jobs:\n  a:\n    uses: \"./.github/actions/a/b\"\n  b:\n    steps:\n      - name: x\n        uses: ./.github/actions/x # local\n",
			[]string{".github/actions/a/b/action.yml", ".github/actions/x/action.yml"},
		},
		{"flow mapping", "jobs: {b: {steps: [{uses: ./.github/actions/x}]}}", []string{".github/actions/x/action.yml"}},
		{"quoted key", "jobs: {b: {steps: [{\"uses\": \"./.github/actions/x\"}]}}", []string{".github/actions/x/action.yml"}},
		{"block scalar", "jobs:\n  b:\n    steps:\n      - uses: >-\n          ./.github/actions/x\n", []string{".github/actions/x/action.yml"}},
		{"run text", "jobs:\n  b:\n    steps:\n      - run: |\n          uses: ./.github/actions/x\n", []string{}},
		{"remote only", "jobs:\n  b:\n    steps:\n      - uses: acme/x@v1\n", []string{}},
		// The scan expands local actions one level deep, so an action that only
		// another action uses is not read; the model reports composite_depth.
		{"used by an action only", "jobs:\n  b:\n    steps:\n      - uses: ./.github/actions/n\n", []string{".github/actions/n/action.yml"}},
		{"too deep", "jobs:\n  b:\n    steps:\n      - uses: ./.github/actions/a/b/c/d/e\n", []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{}
			for p, s := range actions {
				files[p] = s
			}
			if tc.workflow != "" {
				files[".github/workflows/ci.yml"] = tc.workflow
			}
			res, _ := walkOtherRepo(t, unitOf(files), nil)
			var got []string
			for _, p := range paths0(res.Files) {
				if strings.HasPrefix(p, ".github/actions/") {
					got = append(got, p)
				}
			}
			if got == nil {
				got = []string{}
			}
			eq(t, "composites", got, tc.want)
		})
	}
}

// §2.2.6: script and recipe files are read up to 512 KiB each.
func TestScriptRowsSizeCap(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"ok.sh":  strings.Repeat("a", 512<<10),
		"big.sh": strings.Repeat("a", 512<<10+1),
	}
	res, c := walkOtherRepo(t, unitOf(files), nil)
	eq(t, "files", summariseOther(res.Files), []otherFound{
		{Path: "big.sh refused file_too_large"},
		{"ok.sh", "cross-tool", FindingProject, "line", false},
	})
	for _, o := range c.ops("open") {
		if o == "big.sh" {
			t.Errorf("oversized script opened")
		}
	}
}

// The registry policy of VS Code on Windows is not read, so it is reported as
// a gap there; no other operating system has such a source.
func TestVSCodePolicyNotAssessed(t *testing.T) {
	t.Parallel()
	registry := []NotAssessedRecord{{Reason: ReasonUnsupportedInMode, Detail: "VS Code registry policies"}}
	for goos, want := range map[string][]NotAssessedRecord{"darwin": {}, "linux": {}, "windows": registry} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			res, _ := walkUserFixture(t, otherFixtures, goos, nil, slices.Concat(rowsOf("copilot"), rowsOf("vscode")))
			eq(t, "not assessed", res.NotAssessedRecords, want)
		})
	}
}

// Relocated roots must find the Copilot files, both VS Code variants and the
// zsh/fish profiles; the never-read rows of Copilot relocate with the others.
func TestOtherRelocatedLinuxRows(t *testing.T) {
	t.Parallel()
	res, c := walkOtherUserEnv(t, "linux", map[string]string{
		"COPILOT_HOME": "/home/bob/copilot", "XDG_CONFIG_HOME": "/home/bob/config", "ZDOTDIR": "/home/bob/zsh",
	})
	want := otherUserWant("linux")
	for i := range want {
		want[i].Path = strings.Replace(want[i].Path, "~/.copilot/", "$COPILOT_HOME/", 1)
		if strings.Contains(want[i].Path, "/Code") || strings.Contains(want[i].Path, "/fish/") {
			want[i].Path = strings.Replace(want[i].Path, "~/.config/", "$XDG_CONFIG_HOME/", 1)
		}
		if want[i].Path == "~/.zshrc" || want[i].Path == "~/.zprofile" {
			want[i].Path = strings.Replace(want[i].Path, "~/", "$ZDOTDIR/", 1)
		}
	}
	eq(t, "files", summariseOther(res.Files), want)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
	for _, p := range c.ops("open") {
		if strings.Contains(p, "/.config/Code") || p == "/home/bob/.zshrc" || p == "/home/bob/.zprofile" {
			t.Errorf("opened default instead of relocated file: %s", p)
		}
	}
	for _, call := range c.calls {
		if strings.Contains(call, "/.copilot") {
			t.Errorf("default Copilot directory touched: %s", call)
		}
		for _, r := range rowsOf("copilot") {
			if r.Base == BaseCopilot && r.NotRead != "" && strings.Contains(call, "/home/bob/copilot/"+strings.TrimSuffix(r.Path.Linux, "/")) {
				t.Errorf("never-read location touched: %s", call)
			}
		}
	}
}

// Refused and unparsable workflows cannot establish that an action is unused.
func TestCompositeUnknownReferences(t *testing.T) {
	t.Parallel()
	const action = ".github/actions/x/action.yml"
	const workflow = ".github/workflows/ci.yml"
	for _, tc := range []struct {
		name, data string
		denied     bool
	}{
		{"oversized", strings.Repeat("a", MaxCandidateBytes+1), false},
		{"binary", "\x00", false},
		{"invalid utf8", "\xff", false},
		{"permission", "jobs: {}", true},
		{"malformed", "jobs: [", false},
		{"alias", "jobs: {b: {steps: [&step {uses: ./.github/actions/x}, *step]}}", false},
		{"alias without local reference", "defaults: &step {uses: acme/x@v1}\njobs: {b: {steps: [*step]}}", false},
		{"duplicate key", "jobs: {}\njobs: {}", false},
		{"multiple documents", "jobs: {}\n---\njobs: {}", false},
		{"malformed trailing document", "jobs: {}\n---\njobs: [", false},
		{"non scalar uses", "jobs: {b: {steps: [{uses: []}]}}", false},
		{"selection byte limit", "#" + strings.Repeat("a", MaxScriptBytes), false},
		{"traversal depth limit", strings.Repeat("[", 129) + strings.Repeat("]", 129), false},
		{"traversal node limit", "[" + strings.Repeat("0,", 100_001) + "]", false},
		{"depth bomb", strings.Repeat("[", 10001) + strings.Repeat("]", 10001), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fsys := &countingFS{inner: unitOf(map[string]string{action: "runs: {using: composite}", workflow: tc.data}), denied: map[string]bool{workflow: tc.denied}}
			res, _ := walkOtherRepo(t, fsys, nil)
			found := false
			for _, f := range res.Files {
				found = found || f.Path == action
			}
			if !found {
				t.Fatal("composite dropped while workflow references are unknown")
			}
		})
	}
}

// A walk that stops before reaching workflows already reports incomplete
// coverage; selection must not erase the walk's diagnostic or not_assessed.
func TestCompositeTruncatedWalkReported(t *testing.T) {
	t.Parallel()
	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), maxEntries: 5})
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.walk(context.Background(), unitOf(map[string]string{
		".github/actions/x/action.yml": "runs: {using: composite}",
		".github/workflows/ci.yml":     "jobs: {b: {steps: [{uses: ./.github/actions/x}]}}",
	}), Unit{ID: "local/repo", Root: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "complete", res.Complete, false)
	eq(t, "not assessed", res.NotAssessed, NotAssessedTreeTruncated)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{
		Code: DiagWalkLimitReached, Path: ".github/workflows", Detail: "entries",
	}})
}

// A workflow link that leaves the unit is refused with a diagnostic, so its
// references are unknown and the composite stays a candidate.
func TestCompositeOutsideWorkflowReported(t *testing.T) {
	t.Parallel()
	const workflow = ".github/workflows/ci.yml"
	dir := buildLinkFixture(t, linkFixture{
		Outside: map[string]string{"outside.yml": "jobs: {b: {steps: [{uses: ./.github/actions/x}]}}"},
		Files:   map[string]string{".github/actions/x/action.yml": "runs: {using: composite}"},
		Links:   map[string]string{workflow: "../../../outside.yml"},
	})
	res, guard := walkGuarded(t, WalkConfig{Patterns: RepoPatterns(Table())}, dir)
	eq(t, "diagnostics", diagsAt(res, workflow), []WalkDiagnostic{{
		Code: DiagSymlinkOutsideRoot, Path: workflow, Detail: string(LinkOutside),
	}})
	f, found := findFile(res, workflow)
	eq(t, "workflow listed", found, true)
	eq(t, "workflow refused", f.Refused, DiagSymlinkOutsideRoot)
	eq(t, "workflow content", f.Content, []byte(nil))
	_, found = findFile(res, ".github/actions/x/action.yml")
	eq(t, "composite kept", found, true)
	for _, p := range guard.ops("open") {
		if p == workflow {
			t.Fatal("external workflow opened")
		}
	}
}
