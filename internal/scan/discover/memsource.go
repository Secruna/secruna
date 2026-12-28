// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// ErrMemPath means that a file of an in-memory tree has a path that is not a
// clean relative path, or that two files collide. Its text carries no path.
var ErrMemPath = errors.New("discover: a file of an in-memory tree has an unusable path")

// MemFile is one file of an in-memory tree. Content is nil while only the
// name and the size are known: such a file is listed, and reading it fails.
type MemFile struct {
	Path    string      // unit-relative, / separated (UsableMemPath)
	Size    int64       // used while Content is nil, else the length of Content
	Mode    fs.FileMode // permission bits; 0 is 0644
	Content []byte      // nil: not fetched; empty and not nil: an empty file
}

// MemSource is the tree of a repository held in memory: the files of
// organisation mode, fetched and never written to disk. It gives the walk
// the access of a directory, so the candidate rules, the size limit and the
// diagnostics are those of a work tree. Regular files only; never changed.
type MemSource struct {
	files map[string]MemFile       // by path
	dirs  map[string][]fs.DirEntry // the direct entries by directory; "." is the root
}

// memInfo is a file or directory of a MemSource: its entry and information.
type memInfo struct {
	name string      // the last element of the path
	size int64       // 0 for a directory
	mode fs.FileMode // the permission bits, with fs.ModeDir for a directory
}

func (i memInfo) Name() string               { return i.name }
func (i memInfo) Size() int64                { return i.size }
func (i memInfo) Mode() fs.FileMode          { return i.mode }
func (i memInfo) ModTime() time.Time         { return time.Time{} }
func (i memInfo) IsDir() bool                { return i.mode.IsDir() }
func (i memInfo) Sys() any                   { return nil }
func (i memInfo) Type() fs.FileMode          { return i.mode.Type() }
func (i memInfo) Info() (fs.FileInfo, error) { return i, nil }

// memFile is an opened file of a MemSource.
type memFile struct {
	*bytes.Reader // the content

	info memInfo // what Stat returns
}

func (f memFile) Close() error               { return nil }
func (f memFile) Stat() (fs.FileInfo, error) { return f.info, nil }

// UsableMemPath reports whether a file of an in-memory tree may be at p: a
// clean relative path (fs.ValidPath) without a backslash.
func UsableMemPath(p string) bool {
	return fs.ValidPath(p) && p != "." && !strings.Contains(p, `\`)
}

// NewMemSource builds the tree of files. A path that is not usable
// (UsableMemPath), a path given twice and a file that is also a directory of
// another file are refused.
func NewMemSource(files []MemFile) (*MemSource, error) {
	m := &MemSource{files: make(map[string]MemFile, len(files)), dirs: map[string][]fs.DirEntry{".": nil}}
	for _, f := range files {
		if !UsableMemPath(f.Path) {
			return nil, ErrMemPath
		}
		_, isFile := m.files[f.Path]
		if _, isDir := m.dirs[f.Path]; isFile || isDir {
			return nil, ErrMemPath
		}
		if f.Content != nil {
			f.Size = int64(len(f.Content))
		}
		if f.Mode = f.Mode.Perm(); f.Mode == 0 {
			f.Mode = 0o644
		}
		m.files[f.Path] = f
		// List the file in its directory and each new directory in its parent.
		var entry fs.DirEntry = m.info(f)
		for p := f.Path; ; {
			dir := path.Dir(p)
			if _, isFile := m.files[dir]; isFile {
				return nil, ErrMemPath
			}
			_, known := m.dirs[dir]
			m.dirs[dir] = append(m.dirs[dir], entry)
			if known {
				break
			}
			entry, p = memInfo{name: path.Base(dir), mode: fs.ModeDir | 0o755}, dir
		}
	}
	return m, nil
}

func (m *MemSource) info(f MemFile) memInfo {
	return memInfo{name: path.Base(f.Path), size: f.Size, mode: f.Mode}
}

// ReadDir lists a directory; n > 0 cuts the listing at n entries.
func (m *MemSource) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	ents, ok := m.dirs[name]
	if !ok {
		return nil, fmt.Errorf("discover: in-memory directory: %w", fs.ErrNotExist)
	}
	if n > 0 && len(ents) > n {
		ents = ents[:n]
	}
	return slices.Clone(ents), nil
}

// Lstat describes a file or a directory of the tree.
func (m *MemSource) Lstat(name string) (fs.FileInfo, error) {
	if f, ok := m.files[name]; ok {
		return m.info(f), nil
	}
	if _, ok := m.dirs[name]; ok {
		return memInfo{name: path.Base(name), mode: fs.ModeDir | 0o755}, nil
	}
	return nil, fmt.Errorf("discover: in-memory file: %w", fs.ErrNotExist)
}

// Open opens a file whose content is held. A file that is only listed does
// not exist for a reader: its content is unknown, not empty.
func (m *MemSource) Open(name string) (io.ReadCloser, error) {
	f, ok := m.files[name]
	if !ok || f.Content == nil {
		return nil, fmt.Errorf("discover: in-memory file: %w", fs.ErrNotExist)
	}
	return memFile{Reader: bytes.NewReader(f.Content), info: m.info(f)}, nil
}

// ReadFile returns at most limit+1 bytes of a file whose content is held: the
// read by name that the command and step producers follow local files with.
func (m *MemSource) ReadFile(name string, limit int64) ([]byte, error) {
	f, err := m.Open(name)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, limit+1)) //nolint:wrapcheck // a bytes.Reader does not fail
}

// AllTracked reports every path as tracked: a file that the API lists in
// the tree of a commit is tracked by definition (git_tracked: true).
func AllTracked(string) gitindex.Tracked { return gitindex.TrackedTrue }

// WalkSource is WalkWithLinks over an in-memory tree, which holds no link.
func (w *Walker) WalkSource(ctx context.Context, src *MemSource) (WalkResult, error) {
	return w.walk(ctx, src, Unit{})
}

// planFS records the files a walk opens and shows each as binary, not as
// empty: a workflow without content would reference no local action.
type planFS struct {
	*MemSource

	opened []string // in the order of the walk
}

func (p *planFS) Open(name string) (io.ReadCloser, error) {
	f, ok := p.files[name]
	if !ok {
		return nil, fmt.Errorf("discover: in-memory file: %w", fs.ErrNotExist)
	}
	p.opened = append(p.opened, name)
	return memFile{Reader: bytes.NewReader([]byte{0}), info: p.info(f)}, nil
}

// Looks reports whether a walk of src looks for configuration at p, a symbolic
// link or a submodule that src cannot hold: p is a candidate or may be a
// directory that a pattern names candidates below, and it is not excluded and
// not below a directory the walk skips. A pattern that starts with a wildcard
// has candidates below any directory; that alone makes no directory a place.
func (w *Walker) Looks(src *MemSource, p string) bool {
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if w.skipDir(src, dir, path.Base(dir)) {
			return false
		}
	}
	return !w.excluded(p) && (w.matchIndex(p) >= 0 || slices.ContainsFunc(w.globs, func(g glob) bool { return g.leadsInto(p) }))
}

// leadsInto reports whether the leading segments of the pattern, at least one
// of them without a wildcard, match the directory p and the pattern goes on below it.
func (g glob) leadsInto(p string) bool {
	segs := strings.Split(p, "/")
	for _, pat := range g.alts {
		named := false
		for i, ok := range prefixMatches(pat, segs)[:len(pat)] {
			named = named || (i > 0 && !strings.ContainsAny(pat[i-1], `*?[\`))
			if ok && named {
				return true
			}
		}
	}
	return false
}

// Wanted returns, in walk order, the paths whose content a walk of src may
// read (candidates within the size limit, not name-only): what organisation
// mode fetches. It holds the local actions whenever there is a workflow,
// because what a workflow references is known only from its content.
func (w *Walker) Wanted(ctx context.Context, src *MemSource) ([]string, error) {
	p := &planFS{MemSource: src}
	if _, err := w.walk(ctx, p, Unit{}); err != nil {
		return nil, err
	}
	// The walk opens the local actions last.
	sort.SliceStable(p.opened, func(i, j int) bool { return walkBefore(p.opened[i], p.opened[j]) })
	return p.opened, nil
}
