// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
