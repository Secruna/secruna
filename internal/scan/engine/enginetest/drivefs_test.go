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
