// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package discover

import (
	"context"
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
