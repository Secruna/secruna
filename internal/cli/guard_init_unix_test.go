// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
)

// TestGuardInitUnwritableDirectory: a policy directory that cannot be written or created exits 3,
// writes nothing and says so. Mode 0500 does not bind root, for whom the write succeeds.
func TestGuardInitUnwritableDirectory(t *testing.T) {
	t.Run("read-only", func(t *testing.T) {
		f := newInitFixture(t)
		if err := os.Chmod(f.state, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(f.state, 0o700) })
		want, files := cli.ExitInternal, 0
		if os.Geteuid() == 0 {
			want, files = cli.ExitOK, 1
		}
		code, _, errs := f.run(t, cli.GuardInitOptions{Template: "baseline", Scope: "user"})
		if code != want || want == cli.ExitInternal && !strings.Contains(errs, "cannot be written") {
			t.Fatalf("exit %d, stderr %q; want %d", code, errs, want)
		}
		if got := names(t, f.state); len(got) != files {
			t.Fatalf("files %v, want %d", got, files)
		}
	})
	t.Run("dangling link", func(t *testing.T) {
		f := newInitFixture(t)
		target := filepath.Join(f.repo, "elsewhere")
		if err := os.Symlink(target, filepath.Join(f.repo, ".secruna")); err != nil {
			t.Fatal(err)
		}
		code, out, errs := f.run(t, cli.GuardInitOptions{Template: "baseline", Scope: "project"})
		if code != cli.ExitInternal || out != "" || !strings.Contains(errs, "cannot be written") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want 3", code, out, errs)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("the link target was created: %v", err)
		}
	})
}

// TestGuardInitForceLink: --force on a policy that is a symbolic link replaces the link, keeps the
// content behind it as the backup and never writes to the target; a link that leads to no regular
// file is left as it is (exit 3).
func TestGuardInitForceLink(t *testing.T) {
	const old = "version: 1\nname: acme-shared\nmode: observe\n"
	for name, tc := range map[string]struct {
		target func(t *testing.T, path string)
		code   int
	}{
		"to a file": {func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
		}, cli.ExitOK},
		"dangling": {func(t *testing.T, _ string) { t.Helper() }, cli.ExitInternal},
		"to a directory": {func(t *testing.T, path string) {
			t.Helper()
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, cli.ExitInternal},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			path, target := f.target("user"), filepath.Join(f.repo, "shared.yaml")
			tc.target(t, target)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			before := tree(t, f.repo)
			code, _, errs := f.run(t, cli.GuardInitOptions{Template: "strict", Scope: "user", Force: true, Caller: person("")})
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.code, errs)
			}
			if diff := cmp.Diff(before, tree(t, f.repo)); diff != "" {
				t.Errorf("the target changed (-before +after):\n%s", diff)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.code != cli.ExitOK {
				if got := names(t, f.state); info.Mode()&os.ModeSymlink == 0 || len(got) != 1 {
					t.Errorf("mode %v, files %v; want the link alone", info.Mode(), got)
				}
				return
			}
			backup := path + ".bak-20261128T101500Z"
			kept, err := os.ReadFile(backup)
			if binfo, serr := os.Lstat(backup); err != nil || serr != nil || !binfo.Mode().IsRegular() || string(kept) != old {
				t.Errorf("backup %q (%v, %v), want a regular file with the old content", kept, err, serr)
			}
			if got, err := os.ReadFile(path); err != nil || !info.Mode().IsRegular() || string(got) == old {
				t.Errorf("mode %v (%v), want a regular file with the template", info.Mode(), err)
			}
		})
	}
}
