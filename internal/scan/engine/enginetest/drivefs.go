// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package enginetest

import (
	"errors"
	"io"
	"io/fs"
	"strings"
)

var errNotDirectory = errors.New("not a directory")

// DriveFS serves the absolute paths of a scanned operating system from an
// fs.FS: `C:\Profiles\alice` is "C/Profiles/alice", "/home/alice" is
// "home/alice". It is read-only and implements discover.UserFS.
type DriveFS struct{ FS fs.FS }

func (d DriveFS) key(name string) string {
	return strings.TrimPrefix(strings.ReplaceAll(strings.Replace(name, ":", "", 1), `\`, "/"), "/")
}

// ReadDir returns at most n entries of a directory, or all of them when n is
// not positive, as os.File.ReadDir does.
func (d DriveFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	f, err := d.FS.Open(d.key(name))
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}
	defer func() { _ = f.Close() }()
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDirectory}
	}
	return dir.ReadDir(n) //nolint:wrapcheck // the walker classifies fs errors
}

// Lstat reports what name resolves to.
func (d DriveFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Stat(d.FS, d.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

// Open opens a file for reading.
func (d DriveFS) Open(name string) (io.ReadCloser, error) {
	return d.FS.Open(d.key(name)) //nolint:wrapcheck // the walker classifies fs errors
}

// IsDir reports whether name is an existing directory (paths.Env.Exists).
func (d DriveFS) IsDir(name string) bool {
	fi, err := d.Lstat(name)
	return err == nil && fi.IsDir()
}
