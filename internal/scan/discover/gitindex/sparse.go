// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"slices"
	"strings"
)

// sparseDir reports whether a directory entry is a sparse-index directory
// (scan-engine §2.7 step 5): its path ends in / and skip-worktree is set.
// Any other directory entry is malformed.
func sparseDir(path string, skipWorktree bool) bool {
	return skipWorktree && len(path) > 1 && strings.HasSuffix(path, "/") && !strings.HasPrefix(path, "/")
}

// splitSparse separates the sparse directory entries (mode 040000) from the
// file entries and returns the directory paths sorted and de-duplicated.
func splitSparse(entries []Entry) ([]Entry, []string) {
	var dirs []string
	files := slices.DeleteFunc(entries, func(e Entry) bool {
		if e.Mode&modeTypeMask != modeTypeDir {
			return false
		}
		dirs = append(dirs, e.Path)
		return true
	})
	slices.Sort(dirs)
	return files, slices.Compact(dirs)
}

// underSparseDir reports whether path lies below a sparse directory entry:
// every path under that directory is tracked.
func (ix Index) underSparseDir(path string) bool {
	if len(ix.SparseDirs) == 0 {
		return false
	}
	for i := range len(path) {
		if path[i] != '/' {
			continue
		}
		if _, ok := slices.BinarySearch(ix.SparseDirs, path[:i+1]); ok {
			return true
		}
	}
	return false
}
