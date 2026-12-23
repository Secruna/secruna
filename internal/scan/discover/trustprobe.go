// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// MaxTrustProbeEntries is the number of directory entries one probe of a
// trusted path visits at most (scan-engine §4.9). Entry 2,001 is never read,
// so a tree of exactly this many entries cannot be told from a larger one
// and is Unknown as well: a complete count covers at most 1,999 entries.
const MaxTrustProbeEntries = 2000

// The Unknown reasons of a probe, both not_assessed reasons of §4.5.
const (
	// ReasonScopeNotScanned: the run has no user scope, so nothing was probed.
	ReasonScopeNotScanned = "scope_not_scanned"
	// ReasonTreeTruncated: the tree was not listed whole. The entry limit cut
	// it short, or a part of it could not be listed: a trusted path that is a
	// link or not absolute, a directory that could not be read, a cancelled
	// run. The report schema has no closer reason for the latter.
	ReasonTreeTruncated = "tree_truncated"
)

// TrustProbe is the result of the probe of one trusted path.
type TrustProbe struct {
	// WorkTrees is the number of directories holding a .git entry: the path
	// itself and its direct subdirectories.
	WorkTrees int
	// Self is true when the path itself holds a .git entry.
	Self bool
	// Unknown is the reason when the count was not determined; WorkTrees and
	// Self are then zero and mean nothing.
	Unknown string
}

// ProbeTrustPath is the only directory listing outside a unit
// (scan-engine §2.2.6, §4.9, SCN-304): it lists the trusted directory
// path and its direct subdirectories, that is to depth 2, looking for .git
// entries. It reads no file content, enters no symbolic link, visits at most
// MaxTrustProbeEntries directory entries and does nothing unless scope
// includes the user scope. A path that does not exist, or is a file, holds
// no work tree; anything that keeps the count from being complete gives
// Unknown.
func ProbeTrustPath(ctx context.Context, scope Scope, path string) TrustProbe {
	return probeTrustPath(ctx, scope, path, openTrustRoot)
}

// openTrustRoot opens the directory path for listing. A link is fs.ErrInvalid;
// a non-directory is fs.ErrNotExist, like a missing path.
func openTrustRoot(path string) (walkFS, func(), error) {
	return openCheckedRoot(path, func() {})
}

// openCheckedRoot is openTrustRoot with a hook between the type check and
// the open. os.OpenRoot resolves a link, so the opened directory must be the
// one that was checked: a path replaced by a link in between is fs.ErrInvalid.
func openCheckedRoot(path string, between func()) (walkFS, func(), error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // classified by the caller, never reported
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, nil, fs.ErrInvalid
	}
	if !fi.IsDir() {
		return nil, nil, fs.ErrNotExist
	}
	between()
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // classified by the caller, never reported
	}
	if opened, err := root.Stat("."); err != nil || !os.SameFile(fi, opened) {
		_ = root.Close()
		return nil, nil, fs.ErrInvalid
	}
	return rootFS{root}, func() { _ = root.Close() }, nil
}

func probeTrustPath(ctx context.Context, scope Scope, path string, open func(string) (walkFS, func(), error)) TrustProbe {
	if scope != ScopeUser && scope != ScopeAll {
		return TrustProbe{Unknown: ReasonScopeNotScanned}
	}
	truncated := TrustProbe{Unknown: ReasonTreeTruncated}
	if !filepath.IsAbs(path) || ctx.Err() != nil {
		return truncated
	}
	fsys, done, err := open(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return TrustProbe{}
	case err != nil:
		return truncated
	}
	defer done()

	budget := MaxTrustProbeEntries
	// list returns the entries of a directory by name, and false when it
	// could not be listed whole within the budget. Reaching the budget counts
	// as exceeding it: one entry more is never read.
	list := func(name string) ([]fs.DirEntry, bool) {
		ents, err := fsys.ReadDir(name, budget)
		budget -= len(ents)
		if err != nil && !errors.Is(err, io.EOF) || budget <= 0 {
			return nil, false
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		return ents, true
	}
	hasGit := func(ents []fs.DirEntry) bool {
		i := sort.Search(len(ents), func(i int) bool { return ents[i].Name() >= ".git" })
		return i < len(ents) && ents[i].Name() == ".git"
	}
	top, ok := list(".")
	if !ok {
		return truncated
	}
	self := hasGit(top)
	found := 0
	if self {
		found++
	}
	for _, e := range top {
		if e.Name() == ".git" || !e.Type().IsDir() { // skip git metadata, files and links
			continue
		}
		if ctx.Err() != nil {
			return truncated
		}
		sub, ok := list(e.Name())
		if !ok {
			return truncated
		}
		if hasGit(sub) {
			found++
		}
	}
	return TrustProbe{WorkTrees: found, Self: self}
}
