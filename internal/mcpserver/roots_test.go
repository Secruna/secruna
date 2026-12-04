// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestConfinement(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inside, outside := filepath.Join(base, "inside"), filepath.Join(base, "inside-sibling")
	mkdir(t, inside)
	mkdir(t, filepath.Join(outside, "child"))
	r, err := openRoots(t.Context(), []string{inside})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	opened := 0
	r.open = func(root *os.Root, rel string) (*os.Root, error) {
		p, err := filepath.EvalSymlinks(filepath.Join(root.Name(), rel))
		if err != nil {
			return nil, err
		}
		if !within(inside, p) {
			t.Fatal("outside open")
		}
		opened++
		return root.OpenRoot(rel)
	}
	// Generate chains of links, including an escaping final edge and suffixes.
	paths := []string{"..", "../../etc", outside}
	for i := range 32 {
		name := fmt.Sprintf("link%d", i)
		target := outside
		if i > 0 {
			target = fmt.Sprintf("link%d", i-1)
		}
		if err := os.Symlink(target, filepath.Join(inside, name)); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, name, name+"/child")
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			if _, err := r.resolve(t.Context(), p); err == nil || err.Error() != "path_outside_roots" {
				t.Fatalf("got %v", err)
			}
		})
	}
	if opened != 0 {
		t.Fatalf("rejected paths opened %d directories", opened)
	}
	t.Logf("path_outside_roots: %d escaping paths refused; outside opens: 0", len(paths))
	f, err := r.resolve(t.Context(), ".")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if opened != 1 {
		t.Fatal("instrumentation did not see positive control")
	}
	// Inject a link replacement between resolution and the confined open.
	safe := filepath.Join(inside, "safe")
	mkdir(t, safe)
	r.open = func(root *os.Root, rel string) (*os.Root, error) {
		if err := os.Remove(safe); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, safe); err != nil {
			t.Fatal(err)
		}
		return root.OpenRoot(rel)
	}
	if root, err := r.resolve(t.Context(), "safe"); err == nil {
		_ = root.Close()
		t.Fatal("replacement link escaped the pinned root")
	}
}

func TestRootsMultipleAndErrors(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	r, err := openRoots(t.Context(), []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	f, err := r.resolve(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	for _, p := range []string{"", "missing", string([]byte{0})} {
		if _, err := r.resolve(t.Context(), p); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
}

func TestRepositoryBoundary(t *testing.T) {
	for _, unsafe := range []string{"missing", "gitfile", "commondir", "config"} {
		t.Run(unsafe, func(t *testing.T) {
			dir := t.TempDir()
			if unsafe != "missing" && unsafe != "gitfile" {
				mkdir(t, filepath.Join(dir, ".git"))
			}
			name := filepath.Join(dir, ".git", unsafe)
			if unsafe == "gitfile" {
				name = filepath.Join(dir, ".git")
			}
			if unsafe != "missing" {
				if err := os.Symlink(t.TempDir(), name); err != nil {
					t.Fatal(err)
				}
			}
			r, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			if repository(t.Context(), r) {
				t.Fatal("unsafe Git metadata accepted")
			}
		})
	}
}
