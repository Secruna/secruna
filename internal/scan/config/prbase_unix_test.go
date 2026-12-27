// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestPRBaseOpenSwapped: a FIFO, a directory or an escaping link put in place
// of a copy after its type was checked is refused by the open itself. A
// blocking open of the FIFO hangs here until the test binary's timeout.
func TestPRBaseOpenSwapped(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	prWrite(t, outside, "x", "outside")
	if err := os.Symlink(filepath.Join(outside, "x"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	prWrite(t, dir, "file", "x")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for name, ok := range map[string]bool{"fifo": false, "dir": false, "link": false, "file": true} {
		f, err := prOpen(root, name, false)
		if (err == nil) != ok {
			t.Errorf("%s: error %v", name, err)
		}
		if err == nil {
			_ = f.Close()
		}
	}
	if f, err := prOpen(root, "fifo", true); err == nil {
		_ = f.Close()
		t.Error("a FIFO opened as a directory")
	}
}

// TestPRBaseFIFO: a FIFO as the manifest, as a head rule file or as the head
// rules directory stops the run with an error and does not hang it.
func TestPRBaseFIFO(t *testing.T) {
	mkfifo := func(dir, name string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bad := t.TempDir()
	mkfifo(bad, prManifestPath)
	if _, err := LoadPRBase(t.Context(), bad); err == nil || !strings.Contains(err.Error(), "manifest is unreadable") {
		t.Fatalf("manifest: error %v", err)
	}
	good := t.TempDir()
	prWrite(t, good, prManifestPath, manifestText("", presence(RepoConfigPath, false)))
	base, err := LoadPRBase(t.Context(), good)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{prRulesPath + "/a.yaml", prRulesPath} {
		head := t.TempDir()
		mkfifo(head, name)
		if changed, err := base.Changed(t.Context(), head); err == nil || changed != nil {
			t.Errorf("head %s: changed %v, error %v", name, changed, err)
		}
	}
}
