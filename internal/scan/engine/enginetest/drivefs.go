// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package enginetest

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
)

var (
	errNotDirectory = errors.New("not a directory")
	errLinks        = errors.New("too many links")
)

// maxLinks bounds the links followed on one path, so that a loop ends.
const maxLinks = 64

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

// EvalSymlinks returns name with the links on it resolved, in the form name
// has. The target of a link is relative to its directory; an absolute one does
// not resolve, as for an fs.FS.
func (d DriveFS) EvalSymlinks(name string) (string, error) {
	fsys, ok := d.FS.(fs.ReadLinkFS)
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: errors.ErrUnsupported}
	}
	done, rest := ".", path.Clean(d.key(name))
	for links := 0; rest != "" && rest != "."; {
		var elem string
		elem, rest, _ = strings.Cut(rest, "/")
		next := path.Join(done, elem)
		fi, err := fsys.Lstat(next)
		if err != nil {
			return "", err //nolint:wrapcheck // a test helper passes fs errors on
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			done = next
			continue
		}
		if links++; links > maxLinks {
			return "", &fs.PathError{Op: "readlink", Path: name, Err: errLinks}
		}
		target, err := fsys.ReadLink(next)
		if err != nil {
			return "", err //nolint:wrapcheck // a test helper passes fs errors on
		}
		if path.IsAbs(target) {
			return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
		}
		done, rest = ".", path.Join(done, target, rest)
	}
	if !strings.Contains(name, ":") {
		return path.Join("/", done), nil
	}
	drive, below, _ := strings.Cut(done, "/")
	return drive + `:\` + strings.ReplaceAll(below, "/", `\`), nil
}

// IsDir reports whether name is an existing directory (paths.Env.Exists).
func (d DriveFS) IsDir(name string) bool {
	fi, err := d.Lstat(name)
	return err == nil && fi.IsDir()
}
