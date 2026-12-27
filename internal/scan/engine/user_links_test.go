// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
)

// userLinkTree creates a home with a Claude settings file and, beside it,
// the target directory that the links of the cases name.
func userLinkTree(t *testing.T) (home, target string) {
	t.Helper()
	dir := t.TempDir()
	home, target = filepath.Join(dir, "home"), filepath.Join(dir, "target")
	for _, d := range []string{home, target} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA"} {
		t.Setenv(name, "")
	}
	return home, target
}

// followedPaths scans the user unit and returns the paths of its
// symlink_followed diagnostics.
func followedPaths(t *testing.T) []string {
	t.Helper()
	res, err := Scan(t.Context(), Options{Scope: "user"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range res.Diagnostics {
		if d.Code == "symlink_followed" {
			got = append(got, d.Path)
		}
	}
	return got
}

// TestScanUserLinkedRoot: a configuration directory that is itself a link is
// recorded as symlink_followed (scan-engine §2.5), at its default place and
// when a variable relocates it, and so is a file below a linked skill
// directory; the same directory without a link is not, nor is a home directory
// that is itself a link.
func TestScanUserLinkedRoot(t *testing.T) {
	for _, tc := range []struct {
		name string
		// prepare returns the value of CLAUDE_CONFIG_DIR.
		prepare func(t *testing.T, home, target string) string
		want    []string
	}{
		{"default root", func(t *testing.T, home, target string) string {
			t.Helper()
			symlink(t, target, filepath.Join(home, ".claude"))
			return ""
		}, []string{"~/.claude/settings.json"}},
		{"relocated root", func(t *testing.T, home, target string) string {
			t.Helper()
			link := filepath.Join(filepath.Dir(home), "conf")
			symlink(t, target, link)
			return link
		}, []string{"$CLAUDE_CONFIG_DIR/settings.json"}},
		{"relocated root below the home directory", func(t *testing.T, home, target string) string {
			t.Helper()
			link := filepath.Join(home, "conf")
			symlink(t, target, link)
			return link
		}, []string{"$CLAUDE_CONFIG_DIR/settings.json"}},
		{"relocated root without a link", func(t *testing.T, _, target string) string {
			t.Helper()
			return target
		}, nil},
		{"linked skill directory", func(t *testing.T, home, target string) string {
			t.Helper()
			if err := os.WriteFile(filepath.Join(target, "SKILL.md"), []byte("# Deploy\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(home, ".claude", "skills"), 0o750); err != nil {
				t.Fatal(err)
			}
			symlink(t, target, filepath.Join(home, ".claude", "skills", "deploy"))
			return ""
		}, []string{"~/.claude/skills/deploy/SKILL.md"}},
		{"linked home directory beside a relocated root", func(t *testing.T, home, target string) string {
			t.Helper()
			if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(filepath.Dir(home), "home-link")
			symlink(t, home, link)
			t.Setenv("HOME", link)
			t.Setenv("USERPROFILE", link)
			t.Setenv("CODEX_HOME", target)
			return ""
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, target := userLinkTree(t)
			t.Setenv("CLAUDE_CONFIG_DIR", tc.prepare(t, home, target))
			if diff := cmp.Diff(tc.want, followedPaths(t)); diff != "" {
				t.Errorf("symlink_followed paths (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLinkFSNotesAtAccess: the record is made when the file is opened, so a
// link replaced by a plain file afterwards is still recorded, and a home
// directory that is the filesystem root hides no link.
func TestLinkFSNotesAtAccess(t *testing.T) {
	for _, tc := range []struct{ name, base, want string }{{"home", "", linkOutside}, {"filesystem root as home", "/", linkInside}} {
		t.Run(tc.name, func(t *testing.T) {
			home, target := userLinkTree(t)
			root := filepath.Join(home, ".claude")
			symlink(t, target, root)
			r, err := paths.FromProcess()
			if err != nil {
				t.Fatal(err)
			}
			l := newLinkFS(r)
			if tc.base != "" {
				base := filepath.VolumeName(home) + filepath.FromSlash(tc.base)
				l.dirs = []linkDir{{base, base}}
			}
			f, err := l.Open(filepath.Join(root, "settings.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(root); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(map[string]string{"~/.claude/settings.json": tc.want}, l.facts); diff != "" {
				t.Errorf("symlink facts (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLinkFSRelocatedRootFacts: a relocated root that is itself a link leads
// outside also when only its parent directory holds the target.
func TestLinkFSRelocatedRootFacts(t *testing.T) {
	home, target := userLinkTree(t)
	link := filepath.Join(filepath.Dir(home), "conf")
	symlink(t, target, link)
	t.Setenv("CLAUDE_CONFIG_DIR", link)
	r, err := paths.FromProcess()
	if err != nil {
		t.Fatal(err)
	}
	l := newLinkFS(r)
	if _, err := l.Lstat(filepath.Join(link, "settings.json")); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{"$CLAUDE_CONFIG_DIR/settings.json": linkOutside}, l.facts); diff != "" {
		t.Errorf("symlink facts (-want +got):\n%s", diff)
	}
}

// TestLinkFSKeepsTheFurthestAccess: a later access of the same path through a
// plain file, or through a link that stays inside, does not lower the fact.
func TestLinkFSKeepsTheFurthestAccess(t *testing.T) {
	home, target := userLinkTree(t)
	inside, name := filepath.Join(home, "dotfiles.json"), filepath.Join(home, ".claude.json")
	if err := os.WriteFile(inside, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := paths.FromProcess()
	if err != nil {
		t.Fatal(err)
	}
	l := newLinkFS(r)
	for _, step := range []struct{ target, want string }{
		{"", linkNone},
		{inside, linkInside},
		{"", linkInside},
		{filepath.Join(target, "settings.json"), linkOutside},
		{inside, linkOutside},
		{"", linkOutside},
	} {
		if step.target != "" {
			symlink(t, step.target, name)
		} else if err := os.WriteFile(name, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Lstat(name); err != nil {
			t.Fatal(err)
		}
		if got := l.facts["~/.claude.json"]; got != step.want {
			t.Errorf("after an access to %q: fact %q, want %q", step.target, got, step.want)
		}
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}
