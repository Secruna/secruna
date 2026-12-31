// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package enginetest_test

import (
	"errors"
	"io"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
)

var _ discover.UserFS = enginetest.DriveFS{}

// TestDriveFSReadDir: a listing honours the bound the walker passes, on
// Windows and POSIX paths, and a missing directory or a file is an error.
func TestDriveFSReadDir(t *testing.T) {
	t.Parallel()

	d := enginetest.DriveFS{FS: fstest.MapFS{
		"C/Profiles/alice/a.json": {}, "C/Profiles/alice/b.json": {}, "C/Profiles/alice/c.json": {},
		"home/alice/a.json": {},
	}}
	for _, tc := range []struct {
		dir     string
		n, want int
	}{
		{`C:\Profiles\alice`, -1, 3},
		{`C:\Profiles\alice`, 0, 3},
		{`C:\Profiles\alice`, 2, 2},
		{`C:\Profiles\alice`, 4, 3},
		{"/home/alice", 1, 1},
	} {
		if ents, err := d.ReadDir(tc.dir, tc.n); err != nil || len(ents) != tc.want {
			t.Errorf("ReadDir(%q, %d) = %d entries, %v; want %d", tc.dir, tc.n, len(ents), err, tc.want)
		}
	}
	if _, err := d.ReadDir(`C:\Profiles\bob`, 1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing directory: %v, want fs.ErrNotExist", err)
	}
	if _, err := d.ReadDir(`C:\Profiles\alice\a.json`, 1); err == nil {
		t.Error("a file was listed as a directory")
	}
}

// TestDriveFSFiles: files are read and directories told apart by the
// absolute path of the scanned system.
func TestDriveFSFiles(t *testing.T) {
	t.Parallel()

	d := enginetest.DriveFS{FS: fstest.MapFS{"C/Profiles/alice/a.json": {Data: []byte("{}")}}}
	f, err := d.Open(`C:\Profiles\alice\a.json`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if data, err := io.ReadAll(f); err != nil || string(data) != "{}" {
		t.Errorf("content = %q, %v", data, err)
	}
	if !d.IsDir(`C:\Profiles\alice`) || d.IsDir(`C:\Profiles\alice\a.json`) || d.IsDir(`C:\Profiles\bob`) {
		t.Error("IsDir must hold for the directory only")
	}
}

// TestDriveFSEvalSymlinks: a path is returned with its links resolved, in the
// form it was given in; a missing target, a loop, an absolute target and a
// file system without links are errors, never an unresolved path.
func TestDriveFSEvalSymlinks(t *testing.T) {
	t.Parallel()

	link := func(target string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
	}
	d := enginetest.DriveFS{FS: fstest.MapFS{
		"C/Profiles/alice/a.json": {},
		"C/Profiles/alice/b.json": link("a.json"),
		"C/Profiles/alice/twice":  link("b.json"),
		"C/Profiles/dir":          link("alice"),
		"C/Profiles/gone":         link("missing"),
		"C/Profiles/loop":         link("loop"),
		"C/Profiles/abs":          link("/C/Profiles/alice"),
		"C/Profiles/above":        link("../../../x"),
		"home/bob":                link("alice"),
		"home/alice/a.json":       {},
	}}
	for name, want := range map[string]string{
		`C:\`:                      `C:\`,
		`C:\Profiles\alice\a.json`: `C:\Profiles\alice\a.json`,
		`C:\Profiles\alice\twice`:  `C:\Profiles\alice\a.json`,
		`C:\Profiles\dir\b.json`:   `C:\Profiles\alice\a.json`,
		"/":                        "/",
		"/home/bob/a.json":         "/home/alice/a.json",
	} {
		if got, err := d.EvalSymlinks(name); err != nil || got != want {
			t.Errorf("EvalSymlinks(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{`C:\Profiles\nobody`, `C:\Profiles\gone`, `C:\Profiles\loop`, `C:\Profiles\abs`, `C:\Profiles\above`} {
		if got, err := d.EvalSymlinks(name); err == nil {
			t.Errorf("EvalSymlinks(%q) = %q without an error", name, got)
		}
	}
	noLinks := enginetest.DriveFS{FS: struct{ fs.FS }{d.FS}}
	if got, err := noLinks.EvalSymlinks(`C:\Profiles\alice\a.json`); err == nil {
		t.Errorf("a file system without links resolved %q", got)
	}
}
