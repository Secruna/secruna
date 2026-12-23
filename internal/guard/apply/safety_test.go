// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noState asserts that a refused apply wrote no manifest and no backup below the fixture's $SECRUNA_HOME.
func (f fixture) noState(t *testing.T) {
	t.Helper()
	for _, p := range []string{f.manifestPath(), filepath.Join(f.home, "state", "backups")} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a refused apply left %s (%v)", p, err)
		}
	}
}

// TestApplyRefusesLinkOutsideRoot: acceptance 1 (SG-19, SEC-33, §11.1 step 7.1). The client configuration path,
// or the configuration directory itself, replaced by a symbolic link to /tmp or to another place outside the
// expected configuration root refuses the whole apply with the §11.1 message and writes nothing.
func TestApplyRefusesLinkOutsideRoot(t *testing.T) {
	cases := map[string]func(t *testing.T, f fixture) string{
		"configuration directory is a link to /tmp": func(t *testing.T, f fixture) string {
			mustRemoveAll(t, f.cfg)
			mustSymlink(t, "/tmp", f.cfg)
			return ""
		},
		"settings file is a link into /tmp": func(t *testing.T, f fixture) string {
			mustRemoveAll(t, f.settings)
			mustSymlink(t, "/tmp/secruna-t290-settings.json", f.settings)
			return ""
		},
		"configuration directory is a link to a sibling in the home": func(t *testing.T, f fixture) string {
			moved := filepath.Join(f.dir, "user", "dotfiles", "claude")
			mustMkdir(t, filepath.Dir(moved))
			if err := os.Rename(f.cfg, moved); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, moved, f.cfg)
			return filepath.Join(moved, "settings.json")
		},
		"settings file is a link to a file outside the root": func(t *testing.T, f fixture) string {
			outside := filepath.Join(f.dir, "elsewhere", "settings.json")
			mustMkdir(t, filepath.Dir(outside))
			if err := os.Rename(f.settings, outside); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, outside, f.settings)
			return outside
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			plan := f.claudePlan(t, "enforce", "2.1.327")
			watched := setup(t, f)
			var before []byte
			if watched != "" {
				before = readFile(t, watched)
			}
			_, err := Apply(context.Background(), f.options(), []InstallPlan{plan})
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "Guard does not write through it") {
				t.Fatalf("Apply error = %v, want the symbolic-link refusal", err)
			}
			if watched != "" && !bytes.Equal(readFile(t, watched), before) {
				t.Errorf("a refused apply changed %s", watched)
			}
			f.noState(t)
		})
	}
}

// TestApplyLinkTargetOwner: §11.1 step 7.1. A link inside the root is written through only when its target
// belongs to the invoking user; a target of another owner refuses.
func TestApplyLinkTargetOwner(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(map[bool]string{false: "own", true: "foreign"}[foreign], func(t *testing.T) {
			f := newFixture(t)
			target := filepath.Join(f.cfg, "dotfiles", "settings.json")
			mustMkdir(t, filepath.Dir(target))
			if err := os.Rename(f.settings, target); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, target, f.settings)
			before := readFile(t, target)
			opt := f.options()
			opt.owner = func(info fs.FileInfo) (int, bool) {
				uid, ok := fileOwner(info)
				if foreign && !info.IsDir() {
					return uid + 1, ok
				}
				return uid, ok
			}
			_, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, "enforce", "2.1.327")})
			if !foreign {
				if err != nil || bytes.Equal(readFile(t, target), before) {
					t.Fatalf("own target: err = %v, written %v", err, !bytes.Equal(readFile(t, target), before))
				}
				return
			}
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "owned by") {
				t.Fatalf("foreign target: err = %v, want an owner refusal", err)
			}
			if !bytes.Equal(readFile(t, target), before) {
				t.Error("a refused apply changed the target")
			}
			f.noState(t)
		})
	}
}

// TestApplyParentLinkOwner: §11.1 step 7.1. A link in a parent of the configuration root (CLAUDE_CONFIG_DIR below
// a linked directory) is followed only when its target belongs to the invoking user or to root; a target of
// another owner, or of an owner that cannot be read, refuses and writes nothing.
func TestApplyParentLinkOwner(t *testing.T) {
	for _, tc := range []struct {
		name string
		uid  func(own int) (int, bool)
	}{
		{"own", func(own int) (int, bool) { return own, true }},
		{"root", func(int) (int, bool) { return 0, true }},
		{"foreign", func(int) (int, bool) { return os.Geteuid() + 1, true }},
		{"unknown", func(int) (int, bool) { return 0, false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			plan := f.claudePlan(t, "enforce", "2.1.327")
			moved := filepath.Join(f.dir, "linked-parent")
			if err := os.Rename(filepath.Join(f.dir, "user"), moved); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, moved, filepath.Join(f.dir, "user"))
			target := filepath.Join(moved, ".claude", "settings.json")
			before := readFile(t, target)
			opt := f.options()
			opt.owner = func(info fs.FileInfo) (int, bool) {
				uid, ok := fileOwner(info)
				if info.Name() == filepath.Base(moved) {
					return tc.uid(uid)
				}
				return uid, ok
			}
			_, err := Apply(context.Background(), opt, []InstallPlan{plan})
			if tc.name == "own" || tc.name == "root" {
				if err != nil || bytes.Equal(readFile(t, target), before) {
					t.Fatalf("%s parent link: err = %v, written %v", tc.name, err, !bytes.Equal(readFile(t, target), before))
				}
				return
			}
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "Guard does not write through it") {
				t.Fatalf("%s parent link: err = %v, want a symbolic-link refusal", tc.name, err)
			}
			if !bytes.Equal(readFile(t, target), before) {
				t.Error("a refused apply changed the file behind the parent link")
			}
			f.noState(t)
		})
	}
}

// TestSystemScopeUnsafeRootParent: SEC-33 hardening. At system scope the parent of the managed root must be safe
// as well: when group or others may write it, the root could be renamed and replaced between runs.
func TestSystemScopeUnsafeRootParent(t *testing.T) {
	s := newSysFixture(t)
	plan := s.systemPlan(t)
	parent := filepath.Dir(plan.Files[0].Root)
	mustMkdir(t, plan.Files[0].Root)
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	sys, opt := s.options(t, 0, nil)
	_, err := System(context.Background(), sys, opt, []InstallPlan{plan})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), parent) {
		t.Fatalf("System error = %v, want a refusal naming %s", err, parent)
	}
	if got := entries(t, plan.Files[0].Root); len(got) != 0 {
		t.Errorf("a refused apply wrote %v", got)
	}
}

// TestSystemScopeUnsafeDirectory: acceptance 2 (SEC-33, §11.1 step 7.1). At system scope a directory between the
// managed root and the file that is writable by group or others, or not owned by root, refuses the apply and writes
// nothing. The world-writable row uses the real owner and mode: run as root in a container it is the acceptance
// test as written; run as a user, the directory is the caller's own and the mode alone refuses.
func TestSystemScopeUnsafeDirectory(t *testing.T) {
	t.Logf("real effective uid=%d; root-owned directory fixtures=%t", os.Geteuid(), os.Geteuid() == 0)
	cases := []struct {
		name  string
		mode  fs.FileMode
		owner func(fs.FileInfo) (int, bool)
	}{
		{name: "world-writable, real owner", mode: 0o777},
		{name: "group-writable, real owner", mode: 0o775},
		{name: "world-writable, owned by root", mode: 0o757, owner: func(fs.FileInfo) (int, bool) { return 0, true }},
		{name: "not owned by root", mode: 0o755, owner: func(fs.FileInfo) (int, bool) { return os.Geteuid() + 1, true }},
		{name: "owner unknown", mode: 0o755, owner: func(fs.FileInfo) (int, bool) { return 0, false }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSysFixture(t)
			plan := s.systemPlan(t)
			dir := filepath.Dir(plan.Files[0].Path)
			mustMkdir(t, dir)
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != tc.mode {
				t.Fatalf("directory mode = %04o; want %04o", info.Mode().Perm(), tc.mode)
			}
			if tc.owner == nil {
				uid, ok := fileOwner(info)
				if !ok || uid != os.Geteuid() {
					t.Fatalf("directory owner = %d, known = %t; want effective uid %d", uid, ok, os.Geteuid())
				}
				t.Logf("real directory owner=%d mode=%04o", uid, info.Mode().Perm())
			}
			sys, opt := s.options(t, 0, nil)
			opt.owner = tc.owner
			_, err = System(context.Background(), sys, opt, []InstallPlan{plan})
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), dir) {
				t.Fatalf("System error = %v, want a refusal naming %s", err, dir)
			}
			if got := entries(t, dir); len(got) != 0 {
				t.Errorf("a refused apply wrote %v", got)
			}
			if _, err := os.Lstat(filepath.Join(s.root, "etc", "secruna", "applied.json")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a refused apply wrote the system manifest (%v)", err)
			}
		})
	}
}

// TestSafetyRecheckBeforeRename: fault injection (§11.1 steps 7.1 and 7.6). A directory that becomes unsafe after
// the plan was checked — swapped for a link out of the root, or made world-writable at system scope — is caught by
// the re-check before the rename: the apply rolls back, the file outside is untouched, no temporary file is left.
func TestSafetyRecheckBeforeRename(t *testing.T) {
	t.Run("user scope, directory swapped for a link", func(t *testing.T) {
		f := newFixture(t)
		plan := f.claudePlan(t, "enforce", "2.1.327")
		moved := filepath.Join(f.dir, "elsewhere", ".claude")
		opt := f.options()
		opt.fault = func(step, path string) error {
			if step == stepRename && path == f.settings {
				mustMkdir(t, filepath.Dir(moved))
				if err := os.Rename(f.cfg, moved); err != nil {
					return err
				}
				return os.Symlink(moved, f.cfg)
			}
			return nil
		}
		original := readFile(t, f.settings)
		_, err := Apply(context.Background(), opt, []InstallPlan{plan})
		if !errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), "Guard does not write through it") {
			t.Fatalf("Apply error = %v, want a rolled-back symbolic-link refusal", err)
		}
		if !bytes.Equal(readFile(t, filepath.Join(moved, "settings.json")), original) {
			t.Error("the file behind the swapped link was written")
		}
		if got := entries(t, moved); len(got) != 1 {
			t.Errorf("files left in the swapped directory: %v", got)
		}
		if _, err := os.Lstat(f.manifestPath()); !errors.Is(err, fs.ErrNotExist) {
			t.Error("manifest written after a refused re-check")
		}
	})
	t.Run("system scope, directory made world-writable", func(t *testing.T) {
		s := newSysFixture(t)
		plan := s.systemPlan(t)
		dir := filepath.Dir(plan.Files[0].Path)
		sys, opt := s.options(t, 0, nil)
		opt.fault = func(step, path string) error {
			if step == stepRename && path == plan.Files[0].Path {
				return os.Chmod(dir, 0o777)
			}
			return nil
		}
		_, err := System(context.Background(), sys, opt, []InstallPlan{plan})
		if !errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("System error = %v, want a rolled-back directory refusal", err)
		}
		if _, err := os.Lstat(plan.Files[0].Path); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the drop-in was written into an unsafe directory")
		}
		if got := entries(t, dir); len(got) != 0 {
			t.Errorf("files left in the unsafe directory: %v", got)
		}
	})
}

// TestSafetyRefusesIncompleteRoot: fail closed. A file plan without an absolute configuration root is refused.
func TestSafetyRefusesIncompleteRoot(t *testing.T) {
	for _, root := range []string{"", "relative/.claude"} {
		f := newFixture(t)
		plan := f.claudePlan(t, "enforce", "2.1.327")
		plan.Files[0].Root = root
		if _, err := Apply(context.Background(), f.options(), []InstallPlan{plan}); !errors.Is(err, ErrRefused) {
			t.Errorf("root %q: err = %v, want ErrRefused", root, err)
		}
		f.noState(t)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustRemoveAll(t *testing.T, p string) {
	t.Helper()
	if err := os.RemoveAll(p); err != nil {
		t.Fatal(err)
	}
}
