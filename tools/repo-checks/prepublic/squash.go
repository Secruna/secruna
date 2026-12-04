// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// squashMessage is the message of the one commit of the squashed repository.
const squashMessage = "chore: start the public history from a squashed tree"

// worktrees returns the top directories of every work tree of the
// repository at top, top first. Outside a repository it is top alone.
func worktrees(ctx context.Context, g git, top string) []string {
	tops := []string{top}
	list, err := g.line(ctx, "worktree", "list", "--porcelain")
	if err != nil {
		return tops
	}
	for _, line := range strings.Split(list, "\n") {
		if dir, ok := strings.CutPrefix(line, "worktree "); ok {
			tops = append(tops, dir)
		}
	}
	return tops
}

// inside reports whether target is one of the directories tops or lies below
// one. Directories are compared by file identity, so that a link or another
// spelling of the same directory (letter case on a case-insensitive volume)
// is found. The directory of a target that does not exist yet must exist:
// otherwise it is an error, and the caller refuses the place.
func inside(tops []string, target string) (bool, error) {
	var ids []os.FileInfo
	for _, top := range tops {
		if info, err := os.Stat(top); err == nil {
			ids = append(ids, info)
		}
	}
	if len(ids) == 0 {
		return false, errors.New("resolve the repository: no work tree found")
	}
	target, err := filepath.Abs(target)
	if err != nil {
		return false, fmt.Errorf("resolve the path: %w", err)
	}
	// Links resolved first, so that walking up follows the real directories.
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		parent, err := filepath.EvalSymlinks(filepath.Dir(target))
		if err != nil {
			return false, fmt.Errorf("resolve the directory: %w", err)
		}
		resolved = filepath.Join(parent, filepath.Base(target))
	}
	// The target itself when it exists, then each directory above it.
	for dir := resolved; ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(dir); err == nil {
			for _, id := range ids {
				if os.SameFile(info, id) {
					return true, nil
				}
			}
		}
		if filepath.Dir(dir) == dir {
			return false, nil
		}
	}
}

// squash writes the tree of HEAD of the repository g into dir as a new
// repository with one commit, and fails unless the two trees are equal. The
// new repository shares no object and no history with g.
func squash(ctx context.Context, g git, dir string) error {
	scratch, err := os.MkdirTemp("", "prepublic-index-")
	if err == nil {
		defer func() { _ = os.RemoveAll(scratch) }()
		err = os.MkdirAll(dir, 0o750)
	}
	if err != nil {
		return fmt.Errorf("create a directory: %w", err)
	}
	// A scratch index, so that the index of the repository is not touched.
	export := git{root: g.root, env: append([]string{"GIT_INDEX_FILE=" + filepath.Join(scratch, "index")}, g.env...)}
	fresh := git{root: dir, env: g.env}
	for _, step := range []struct {
		in   git
		args []string
	}{
		{export, []string{"read-tree", "HEAD"}},
		{export, []string{"checkout-index", "--all", "--prefix=" + dir + string(filepath.Separator)}},
		{fresh, []string{"init", "-q", "-b", "main"}},
		{fresh, []string{"add", "--all", "--force"}},
		{fresh, []string{"commit", "-q", "-m", squashMessage}},
	} {
		if _, err := step.in.line(ctx, step.args...); err != nil {
			return err
		}
	}
	want, err := g.line(ctx, "rev-parse", "HEAD^{tree}")
	if err != nil {
		return err
	}
	if got, err := fresh.line(ctx, "rev-parse", "HEAD^{tree}"); err != nil || got != want {
		return errors.New("the squashed tree differs from the tree of HEAD")
	}
	return nil
}

// makeCheck runs `make check` in the squashed tree, with the pinned tools
// (required) and any existing Go caches of the source work tree linked into it
// (git ignores all three). A setup failure refuses the check.
func makeCheck(ctx context.Context, source, dir string, out io.Writer) error {
	source, err := filepath.Abs(source)
	if err != nil {
		return fmt.Errorf("resolve source: %w", err)
	}
	for _, linkEntry := range []struct {
		name     string
		required bool
	}{
		{"bin", true},
		{".cache/go-mod", false},
		{".cache/go-build", false},
	} {
		target := filepath.Join(source, filepath.FromSlash(linkEntry.name))
		info, err := os.Stat(target)
		if err != nil {
			if !linkEntry.required && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect %s: %w", linkEntry.name, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("inspect %s: not a directory", linkEntry.name)
		}
		link := filepath.Join(dir, filepath.FromSlash(linkEntry.name))
		if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
			return fmt.Errorf("prepare tool directory: %w", err)
		}
		if err := os.Symlink(target, link); err != nil {
			return fmt.Errorf("link tools or cache: %w", err)
		}
	}
	cmd := exec.CommandContext(ctx, "make", "check")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	cmd.Env = makeCheckEnv()
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("make check: %w", err)
	}
	return nil
}

// makeCheckEnv strips ambient Git, Make and Makefile overrides so `make check`
// runs against the squashed tree and its own pinned tools and caches.
func makeCheckEnv() []string {
	var env []string
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(key, "GIT_") {
			continue
		}
		switch key {
		case "BIN", "DEPS_BASE", "GOLANGCI_LINT_CACHE",
			"MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKELEVEL", "MAKEOVERRIDES":
			continue
		}
		env = append(env, value)
	}
	return env
}
