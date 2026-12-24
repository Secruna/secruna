// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestComputeBindingsGitDiscoveryFailsClosed: when the search for the git directory of a push
// cannot decide (a .git file without a gitdir line, a .git that cannot be examined, a work
// tree deeper than the search reaches, or a git directory chosen by the environment), the
// push gets no bindings and an error, never bindings without git.head.
func TestComputeBindingsGitDiscoveryFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		setup   func(b bindTree) (dir string)
		command string
		env     map[string]string
	}{
		{name: ".git file without gitdir", setup: func(b bindTree) string {
			b.write("sub/.git", "not a gitdir line\n")
			return filepath.Join(b.root, "sub")
		}},
		{name: ".git that cannot be examined", setup: func(b bindTree) string {
			dir := filepath.Join(b.root, "sub")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(".git", filepath.Join(dir, ".git")); err != nil { // a loop: stat fails, and not with "does not exist"
				t.Fatal(err)
			}
			return dir
		}},
		{name: "deeper than the search", setup: func(b bindTree) string {
			dir := filepath.Join(b.root, strings.Repeat("d/", maxRepoLevels+1))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			return filepath.Clean(dir)
		}},
		{name: "GIT_DIR in the environment", env: map[string]string{"GIT_DIR": "/elsewhere/.git"}},
		{name: "GIT_WORK_TREE before the command", command: "GIT_WORK_TREE=/elsewhere git push origin main"},
		{name: "--git-dir", command: "git --git-dir=/elsewhere/.git push origin main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := newBindTree(t)
			if tc.setup != nil {
				b = bindTree{t: t, root: tc.setup(b)}
			}

			command := tc.command
			if command == "" {
				command = "git push origin main"
			}

			got, err := ComputeBindings(b.shell(command), func(name string) string { return tc.env[name] })
			if !errors.Is(err, ErrBindings) || !reflect.DeepEqual(got, Bindings{}) {
				t.Errorf("ComputeBindings = %+v, %v; want no bindings and ErrBindings", got, err)
			}
		})
	}
}

// TestComputeBindingsGitChains: every publishing segment of a command line is bound, in the
// directory git runs in (-C, cd); segments in different work trees or to different remotes
// cannot share one git binding and give an error; the options of push that take a value are
// not read as the remote.
func TestComputeBindingsGitChains(t *testing.T) {
	t.Parallel()

	const (
		originURL = "ssh://git@github.com/acme/app.git"
		backupURL = "https://git.example.com/acme/backup.git"
	)

	b := newBindTree(t)
	other := filepath.ToSlash(filepath.Join(b.root, "other")) // a shell word: a backslash would be an escape
	b.write("other/.git/HEAD", "ref: refs/heads/main\n")
	b.write("other/.git/refs/heads/main", headTwo+"\n")
	b.write("other/.git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n")

	for _, tc := range []struct {
		command      string
		head, remote string // "" and "": ErrBindings
	}{
		{command: "git -C " + other + " push origin main", head: headTwo, remote: originURL},
		{command: "git -C other push origin main", head: headTwo, remote: originURL},
		{command: "git -c push.default=current push", head: headOne, remote: originURL},
		{command: "git push -o ci.skip backup main", head: headOne, remote: backupURL},
		{command: "git push --push-option ci.skip backup main", head: headOne, remote: backupURL},
		{command: "git push --repo backup", head: headOne, remote: backupURL},
		{command: "git push --repo=backup", head: headOne, remote: backupURL},
		{command: "git push origin main && git push origin feature", head: headOne, remote: originURL},
		{command: "git push origin main && git push backup main"},
		{command: "git push origin main && cd " + other + " && git push origin main"},
		{command: "git push origin main && git -C " + other + " push origin main"},
		{command: "(cd " + other + " && git push origin main)"},
		{command: "git -C '$HOME/app' push origin main"},
	} {
		got, err := ComputeBindings(b.shell(tc.command), func(string) string { return "" })
		if tc.head == "" {
			if !errors.Is(err, ErrBindings) || !reflect.DeepEqual(got, Bindings{}) {
				t.Errorf("%s: ComputeBindings = %+v, %v; want no bindings and ErrBindings", tc.command, got, err)
			}

			continue
		}

		if err != nil || got.GitHead != tc.head || got.GitRemoteURL != tc.remote {
			t.Errorf("%s: ComputeBindings = %+v, %v; want head %s and remote %s", tc.command, got, err, tc.head, tc.remote)
		}
	}
}
