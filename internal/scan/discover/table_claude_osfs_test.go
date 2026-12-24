// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package discover

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/secruna/secruna/internal/platform/paths"
)

// WalkUser on the real file system: user-scope links are
// followed (scan-engine §2.5), a link to a regular file is read, and a
// link to a device is never reported, because the walk reads regular files
// only. Files outside the table are not reported.
func TestWalkUserRealFileSystem(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".claude", "settings.json"), "{}\n")
	write(filepath.Join(home, "marker.json"), "{}\n")
	write(filepath.Join(tmp, "outside", "real.md"), "# reviewer\n")
	link(filepath.Join(tmp, "outside", "real.md"), filepath.Join(home, ".claude", "agents", "link.md"))
	link(os.DevNull, filepath.Join(home, ".claude", "agents", "null.md"))
	link(os.DevNull, filepath.Join(home, ".claude", "CLAUDE.md"))

	fi, err := osFS{}.Lstat(filepath.Join(home, ".claude", "agents", "link.md"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("osFS.Lstat follows user-scope links: got %v, %v", fi, err)
	}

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
	res, err := WalkUser(context.Background(), r, runtime.GOOS, rows)
	if err != nil {
		t.Fatalf("WalkUser: %v", err)
	}
	eq(t, "files", summarise(res.Files), []found{
		{"~/.claude/settings.json", FindingUser, "json"},
		{"~/.claude/agents/link.md", FindingUser, "markdown"},
	})
	eq(t, "complete", res.Complete, true)
}

// linkHome is a temporary home directory for the directory-link tests.
type linkHome struct {
	t         *testing.T
	tmp, home string
}

func newLinkHome(t *testing.T) linkHome {
	t.Helper()
	tmp := t.TempDir()
	return linkHome{t: t, tmp: tmp, home: filepath.Join(tmp, "home")}
}

func (h linkHome) write(p string) {
	h.t.Helper()
	p = filepath.Join(h.tmp, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("# text\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// link makes p a link to target, both below the temporary directory; a
// target that starts with "." is kept relative.
func (h linkHome) link(target, p string) {
	h.t.Helper()
	p = filepath.Join(h.tmp, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if target[0] != '.' {
		target = filepath.Join(h.tmp, target)
	}
	if err := os.Symlink(target, p); err != nil {
		h.t.Fatal(err)
	}
}

func (h linkHome) walk(vars map[string]string) UserResult {
	h.t.Helper()
	r, err := paths.New(paths.Env{
		OS: runtime.GOOS, Home: h.home,
		LookupEnv: func(n string) (string, bool) { v, ok := vars[n]; return v, ok },
		Exists: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && fi.IsDir()
		},
	})
	if err != nil {
		h.t.Fatalf("paths.New: %v", err)
	}
	var rows []Row
	for _, row := range rowsOf("claude-code") {
		if row.Base == BaseClaude {
			rows = append(rows, row)
		}
	}
	res, err := WalkUser(context.Background(), r, runtime.GOOS, rows)
	if err != nil {
		h.t.Fatalf("WalkUser: %v", err)
	}
	return res
}

// A user-scope link to a directory is followed like a link to a file
// (scan-engine §2.5), within the depth bound of the row: a linked skill, a
// linked command directory and a linked plugin are read at the link's path.
func TestWalkUserFollowsDirectoryLinks(t *testing.T) {
	t.Parallel()
	h := newLinkHome(t)
	h.write("shared/deploy/SKILL.md")
	h.write("shared/deploy/scripts/run.sh")
	h.write("shared/team/check.md")
	h.write("shared/team/a/b/c/deep.md")
	h.write("shared/team/a/b/c/d/too-deep.md")
	h.write("shared/lint/hooks/hooks.json")
	h.link("shared/deploy", "home/.claude/skills/deploy")
	h.link("shared/team", "home/.claude/commands/team")
	h.link("shared/lint", "home/.claude/plugins/lint")
	h.link("shared/missing", "home/.claude/skills/gone")
	h.link("shared/team/check.md", "home/.claude/skills/file")
	res := h.walk(nil)
	eq(t, "files", summarise(res.Files), []found{
		{"~/.claude/skills/deploy/SKILL.md", FindingUser, "markdown"},
		{"~/.claude/commands/team/check.md", FindingUser, "markdown"},
		{"~/.claude/commands/team/a/b/c/deep.md", FindingUser, "markdown"},
		{"~/.claude/plugins/lint/hooks/hooks.json", FindingUser, "json"},
		{"~/.claude/skills/deploy/scripts/run.sh", FindingUser, "line"},
	})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
	eq(t, "complete", res.Complete, true)
}

// A link back into the directories the glob is walking adds nothing: each
// file is reported once.
func TestWalkUserDirectoryLinkLoop(t *testing.T) {
	t.Parallel()
	h := newLinkHome(t)
	h.write("home/.claude/commands/ops/build.md")
	h.link(".", "home/.claude/commands/self")
	h.link("..", "home/.claude/commands/ops/up")
	res := h.walk(nil)
	eq(t, "files", summarise(res.Files), []found{{"~/.claude/commands/ops/build.md", FindingUser, "markdown"}})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
	eq(t, "complete", res.Complete, true)
}

// A link to the home directory or to a directory above it is not walked,
// because discovery never lists the home directory; the skipped link is
// recorded, also when the roots are relocated outside the home directory.
func TestWalkUserNeverListsHomeThroughLink(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, root, logical string
		vars                func(h linkHome) map[string]string
	}{
		{"default root", "home/.claude", "~/.claude", func(linkHome) map[string]string { return nil }},
		{"relocated root", "conf", "$CLAUDE_CONFIG_DIR", func(h linkHome) map[string]string {
			return map[string]string{"CLAUDE_CONFIG_DIR": filepath.Join(h.tmp, "conf")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newLinkHome(t)
			h.write("home/marker.md")
			h.write(tc.root + "/commands/build.md")
			h.link("home", tc.root+"/commands/home")
			h.link("home/..", tc.root+"/commands/parent")
			res := h.walk(tc.vars(h))
			eq(t, "files", summarise(res.Files), []found{{tc.logical + "/commands/build.md", FindingUser, "markdown"}})
			eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
				{Code: DiagSymlinkDirSkipped, Path: tc.logical + "/commands/home"},
				{Code: DiagSymlinkDirSkipped, Path: tc.logical + "/commands/parent"},
			})
		})
	}
}

// A link whose target cannot be resolved is recorded once, although several
// rows pass it, and does not stop the walk.
func TestWalkUserUnresolvableDirectoryLink(t *testing.T) {
	t.Parallel()
	h := newLinkHome(t)
	h.write("home/.claude/skills/deploy/SKILL.md")
	h.link("./loop", "home/.claude/skills/loop")
	res := h.walk(nil)
	eq(t, "files", summarise(res.Files), []found{{"~/.claude/skills/deploy/SKILL.md", FindingUser, "markdown"}})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagSymlinkOutsideRoot, Path: "~/.claude/skills/loop", Detail: string(LinkDangling)},
	})
}

// deniedStatFS refuses to resolve one path.
type deniedStatFS struct {
	walkFS
	path string
}

func (f deniedStatFS) Lstat(name string) (fs.FileInfo, error) {
	if name == f.path {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	return f.walkFS.Lstat(name)
}

// A link whose target may not be looked up could be a directory with files
// of the table: the result is incomplete.
func TestWalkUserDeniedDirectoryLink(t *testing.T) {
	t.Parallel()
	h := newLinkHome(t)
	h.write("shared/deploy/SKILL.md")
	h.link("shared/deploy", "home/.claude/skills/deploy")
	r, err := paths.New(paths.Env{
		OS: runtime.GOOS, Home: h.home,
		LookupEnv: func(string) (string, bool) { return "", false }, Exists: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	fsys := deniedStatFS{osFS{}, filepath.Join(h.home, ".claude", "skills", "deploy")}
	rows := []Row{{Client: "claude-code", Scope: FindingUser, Base: BaseClaude, Path: same("skills/*/SKILL.md"), Format: "markdown"}}
	res, err := walkUser(context.Background(), fsys, r, runtime.GOOS, rows)
	if err != nil {
		t.Fatalf("walkUser: %v", err)
	}
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagPermissionDenied, Path: "~/.claude/skills/deploy"}})
	eq(t, "complete", []any{res.Complete, res.IncompleteReason}, []any{false, DiagPermissionDenied})
}
