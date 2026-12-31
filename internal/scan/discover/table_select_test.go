// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"encoding/json"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

const (
	compositeX    = ".github/actions/x/action.yml"
	compositeY    = ".github/actions/y/action.yml"
	selectionFlow = ".github/workflows/ci.yml"
	compositeBody = "runs: {using: composite}"
)

// A CODEOWNERS file that loses the GitHub order, or a composite that no
// workflow uses, is no candidate: whatever kept it from being read leaves no
// diagnostic, and such a composite is never opened.
func TestUnselectedFilesLeaveNoTrace(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"oversized": strings.Repeat("a", MaxCandidateBytes+1), "binary": "\x00", "invalid utf8": "\xff", "denied": "ok",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			denied := name == "denied"
			c := &countingFS{
				inner: unitOf(map[string]string{
					".github/CODEOWNERS": "* @acme/owners\n", "CODEOWNERS": content, "docs/CODEOWNERS": content,
					selectionFlow: "jobs: {}", compositeX: content,
				}),
				denied: map[string]bool{"CODEOWNERS": denied, "docs/CODEOWNERS": denied, compositeX: denied},
			}
			res, _ := walkOtherRepo(t, c, nil)
			eq(t, "files", paths0(res.Files), []string{".github/CODEOWNERS", selectionFlow})
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
			if slices.Contains(c.ops("open"), compositeX) {
				t.Error("unreferenced composite opened")
			}
		})
	}
}

// A file that is selected keeps its diagnostic, in walk order although a
// composite is read after the workflows.
func TestSelectedRefusalsAreReportedInWalkOrder(t *testing.T) {
	t.Parallel()
	res, _ := walkOtherRepo(t, unitOf(map[string]string{
		".github/CODEOWNERS": "\x00", "CODEOWNERS": "* @acme/owners\n", selectionFlow: "\x00", compositeX: "\x00",
	}), nil)
	want := []string{".github/CODEOWNERS", compositeX, selectionFlow}
	eq(t, "files", paths0(res.Files), want)
	var diags []WalkDiagnostic
	for _, p := range want {
		diags = append(diags, WalkDiagnostic{Code: DiagBinaryFile, Path: p})
	}
	eq(t, "diagnostics", res.Diagnostics, diags)
}

// Workflows that the walk did not reach cannot show that an action is unused:
// a PATH beside the workflow directory, a workflow directory that cannot be
// listed, and a walk that a limit stopped keep every action. A PATH that holds
// the workflows still selects by them.
func TestCompositeKeptWhenWorkflowsWereNotWalked(t *testing.T) {
	t.Parallel()
	const flows = ".github/workflows"
	for _, tc := range []struct {
		name, path, denied string
		maxEntries         int
		want               []string
	}{
		{name: "whole unit", want: []string{compositeX, selectionFlow}},
		{name: "path holds the workflows", path: ".github", want: []string{compositeX, selectionFlow}},
		{name: "path is the workflows", path: flows, want: []string{selectionFlow}},
		{name: "path is the actions", path: ".github/actions", want: []string{compositeX, compositeY}},
		{name: "path is one action", path: ".github/actions/y", want: []string{compositeY}},
		{name: "workflows denied", denied: flows, want: []string{compositeX, compositeY}},
		{name: "walk limit", maxEntries: 7, want: []string{compositeX, compositeY}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), maxEntries: tc.maxEntries})
			if err != nil {
				t.Fatal(err)
			}
			c := &countingFS{denied: map[string]bool{tc.denied: true}, inner: unitOf(map[string]string{
				compositeX: compositeBody, compositeY: compositeBody,
				selectionFlow: "jobs: {b: {steps: [{uses: ./.github/actions/x}]}}",
			})}
			res, err := w.walk(t.Context(), c, Unit{Root: "repo", Path: tc.path})
			if err != nil {
				t.Fatal(err)
			}
			eq(t, "files", paths0(res.Files), tc.want)
			eq(t, "complete", res.Complete, tc.maxEntries == 0 && tc.denied == "")
			for _, f := range res.Files {
				if f.Content == nil {
					t.Errorf("%s was kept but not read", f.Path)
				}
			}
		})
	}
}

// A linked workflow directory is not followed, so its references are unknown.
func TestCompositeKeptWhenWorkflowDirectoryIsALink(t *testing.T) {
	t.Parallel()
	dir := buildLinkFixture(t, linkFixture{
		Files: map[string]string{"ci/ci.yml": "jobs: {b: {steps: [{uses: ./.github/actions/x}]}}", compositeX: compositeBody},
		Links: map[string]string{".github/workflows": "../ci"},
	})
	res, _ := walkGuarded(t, WalkConfig{Patterns: RepoPatterns(Table())}, dir)
	eq(t, "files", paths0(res.Files), []string{compositeX})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagSymlinkDirSkipped, Path: ".github/workflows"}})
}

// Any workflow, malformed or not, yields clean relative references, the same
// ones every time. A string is a reference as the value of uses and never as
// the text of run.
func TestWorkflowRefsProperties(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"jobs: {b: {steps: [{uses: ./.github/actions/x}]}}",
		"jobs:\n  b:\n    steps:\n      - run: |\n          uses: ./.github/actions/x\n",
		"a: &a {uses: ./x}\nb: *a", "a: 1\n---\nb: 2", "uses: []", "uses: !!binary Li94", "? [uses]\n: ./x", "jobs: [",
		"./.github/actions/x", "./../x", "./x\nuses: ./y", "\x00", "\xff", "",
	} {
		refs, again := map[string]bool{}, map[string]bool{}
		if workflowRefs([]byte(s), refs) != workflowRefs([]byte(s), again) || !maps.Equal(refs, again) {
			t.Errorf("two readings of %q differ", s)
		}
		for r := range refs {
			if path.Clean(r) != r || path.IsAbs(r) {
				t.Errorf("reference %q of %q is no clean relative path", r, s)
			}
		}
		// U+0085 is a line break in YAML, which folds it, and not in JSON.
		if !utf8.ValidString(s) || strings.Contains(s, "\u0085") {
			continue
		}
		text, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		run := map[string]bool{}
		workflowRefs([]byte(`{"run": `+string(text)+`}`), run)
		if len(run) > 0 {
			t.Errorf("run text %q yields references %v", s, run)
		}
		uses, want := map[string]bool{}, map[string]bool{}
		if strings.HasPrefix(s, "./") {
			want[path.Clean(s)] = true
		}
		if workflowRefs([]byte(`{"uses": `+string(text)+`}`), uses) && !maps.Equal(uses, want) {
			t.Errorf("uses %q yields references %v, want %v", s, uses, want)
		}
	}
}

// Links inside the unit count for the selection: a linked workflow
// references composites, and a linked composite is read at the link's path.
func TestCompositeSelectionFollowsInsideLinks(t *testing.T) {
	t.Parallel()
	dir := buildLinkFixture(t, linkFixture{
		Files: map[string]string{
			"ci/ci.yml":     "jobs: {b: {steps: [{uses: ./.github/actions/x}, {uses: ./.github/actions/y}]}}",
			"ci/shared.yml": compositeBody, compositeX: compositeBody,
		},
		Links: map[string]string{selectionFlow: "../../ci/ci.yml", compositeY: "../../../ci/shared.yml"},
	})
	res, _ := walkGuarded(t, WalkConfig{Patterns: RepoPatterns(Table())}, dir)
	eq(t, "files", paths0(res.Files), []string{compositeX, compositeY, selectionFlow})
	for _, p := range []string{compositeX, compositeY} {
		f, _ := findFile(res, p)
		eq(t, p+" content", string(f.Content), compositeBody)
		eq(t, p+" symlink", f.Symlink, p == compositeY)
	}
}

// Wanted names every composite: which ones a workflow uses is known only
// after the workflows were fetched.
func TestWantedKeepsComposites(t *testing.T) {
	t.Parallel()
	src, err := NewMemSource([]MemFile{{Path: compositeX, Size: 9}, {Path: selectionFlow, Size: 9}, {Path: "Makefile", Size: 9}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := repoWalker(t).Wanted(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "wanted", got, []string{compositeX, selectionFlow, "Makefile"})
}

// deniedLinkFS refuses the lstat of one recorded link.
type deniedLinkFS struct {
	linkFS
	name string
}

func (f deniedLinkFS) Lstat(name string) (fs.FileInfo, error) {
	if name == f.name {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrPermission}
	}
	return f.linkFS.Lstat(name)
}

// A link that is not followed is a candidate of a tracked-only row only when
// git tracks the link, or may track it. Its diagnostic does not depend on that.
func TestRefusedLinkOfTrackedOnlyRow(t *testing.T) {
	t.Parallel()
	const store = ".codex/auth.json"
	for _, tc := range []struct {
		name    string
		tracked func(string) gitindex.Tracked
		listed  bool
	}{
		{"tracked", AllTracked, true},
		{"untracked", func(string) gitindex.Tracked { return gitindex.TrackedFalse }, false},
		{"unknown", nil, true},
	} {
		for _, denied := range []bool{false, true} {
			t.Run(tc.name+" denied="+strconv.FormatBool(denied), func(t *testing.T) {
				t.Parallel()
				dir := buildLinkFixture(t, linkFixture{
					Outside: map[string]string{"outside/store.json": "MARKER"},
					Links:   map[string]string{store: "../../outside/store.json"},
				})
				w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), Tracked: tc.tracked})
				if err != nil {
					t.Fatal(err)
				}
				var fsys linkFS = newGuard(t, dir)
				want := WalkDiagnostic{Code: DiagSymlinkOutsideRoot, Path: store, Detail: string(LinkOutside)}
				if denied {
					fsys, want = deniedLinkFS{fsys, store}, WalkDiagnostic{Code: DiagPermissionDenied, Path: store}
				}
				res, err := w.walkLinks(t.Context(), fsys, Unit{Root: dir})
				if err != nil {
					t.Fatal(err)
				}
				f, found := findFile(res, store)
				eq(t, "listed", found, tc.listed)
				if found {
					eq(t, "refused", f.Refused, want.Code)
				}
				eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{want})
			})
		}
	}
}

// An unread file says why: by design (a name-only row), or because the git
// state that its row needs is unknown, which is not assessed.
func TestUnreadNamesUnknownGitState(t *testing.T) {
	t.Parallel()
	files := map[string]string{".codex/auth.json": "{}", ".env": "A=1\n", "Makefile": "all:\n"}
	for name, tc := range map[string]struct {
		tracked func(string) gitindex.Tracked
		want    map[string]string
	}{
		"read":    {AllTracked, map[string]string{".codex/auth.json": "", ".env": "", "Makefile": ""}},
		"unknown": {nil, map[string]string{".codex/auth.json": ReasonGitStateUnknown, ".env": ReasonGitStateUnknown, "Makefile": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, _ := walkOtherRepo(t, unitOf(files), tc.tracked)
			got := map[string]string{}
			for _, f := range res.Files {
				got[f.Path] = f.NotAssessed
			}
			eq(t, "not assessed", got, tc.want)
		})
	}
}

// .mcp.json is read once, by the Claude Code row, for the Copilot runtime too.
func TestMCPJSONAlsoReadByCopilot(t *testing.T) {
	t.Parallel()
	res, c := walkOtherRepo(t, unitOf(map[string]string{".mcp.json": "{}"}), nil)
	eq(t, "files", summariseRepo(res.Files), []repoFound{{found{".mcp.json", FindingProject, "json"}, []string{"copilot"}}})
	eq(t, "opens", c.ops("open"), []string{".mcp.json"})
	for _, r := range Table() {
		if r.Base == BaseRepo && r.Path.Linux == ".mcp.json" && r.Client != "claude-code" {
			t.Errorf("the row of %s for .mcp.json never matches", r.Client)
		}
	}
}

// The flags of a row hold for a user row too: a name-only file is not
// opened, a tracked-only one is unread because a home directory has no git
// index, and the size limit of the row applies. Select works on the files of a
// repository, so a user row with it is an error.
func TestUserRowFlags(t *testing.T) {
	t.Parallel()
	fsys := fixtureFS{root: filepath.Join(otherFixtures, "linux"), goos: "linux"}
	r := fixtureResolver(t, fsys, nil)
	row := func(p string) Row {
		return Row{Client: "cross-tool", Scope: FindingUser, Base: BaseHome, Path: same(p), Format: "line"}
	}
	nameOnly, tracked, capped, selected := row(".zshrc"), row(".zprofile"), row(".bashrc"), row(".profile")
	nameOnly.NameOnly, tracked.TrackedOnly, capped.MaxBytes, selected.Select = true, true, 1, SelectFirstFound

	c := &countingFS{inner: fsys, denied: map[string]bool{}}
	res, err := walkUser(t.Context(), c, r, "linux", []Row{nameOnly, tracked, capped})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "files", summariseOther(res.Files), []otherFound{
		{"~/.zshrc", "cross-tool", FindingUser, "line", true},
		{"~/.zprofile", "cross-tool", FindingUser, "line", true},
		{Path: "~/.bashrc refused file_too_large"},
	})
	eq(t, "opens", c.ops("open"), []string(nil))

	if res, err := walkUser(t.Context(), fsys, r, "linux", []Row{selected}); err == nil || res.Complete {
		t.Errorf("user row with a Select rule: complete %v, error %v; want an error", res.Complete, err)
	}
}

// The application configuration directory is the parent of the VS Code
// directory only while that is called Code; anything else is refused, never
// read as a path from the file-system root.
func TestAppConfigDir(t *testing.T) {
	t.Parallel()
	for dir, want := range map[string]string{
		"/home/bob/.config/Code":               "/home/bob/.config",
		`C:\Profiles\bob\AppData\Roaming\Code`: `C:\Profiles\bob\AppData\Roaming`,
		"/Code":                                "", // XDG_CONFIG_HOME names "/"
	} {
		if got, err := appConfigDir(dir); err != nil || got != want {
			t.Errorf("appConfigDir(%q) = %q, %v; want %q", dir, got, err, want)
		}
	}
	for _, dir := range []string{"", "Code", "/", "/opt/portable/data", "/home/bob/.config/Code/"} {
		if got, err := appConfigDir(dir); err == nil {
			t.Errorf("appConfigDir(%q) = %q, want an error", dir, got)
		}
	}
	// What internal/platform/paths resolves, with and without a relocation.
	for goos, vars := range map[string]map[string]string{
		"darwin": nil, "linux": {"XDG_CONFIG_HOME": "/home/bob/config"}, "windows": {"APPDATA": `C:\Profiles\bob\AppData\Roaming`},
	} {
		for _, env := range []map[string]string{nil, vars} {
			r := fixtureResolver(t, fixtureFS{root: filepath.Join(otherFixtures, goos), goos: goos}, env)
			for _, root := range r.Roots() {
				if root.Name != paths.RootVSCodeUser {
					continue
				}
				if _, err := appConfigDir(root.Dir); err != nil {
					t.Errorf("%s with %v: %v", goos, env, err)
				}
			}
		}
	}
}
