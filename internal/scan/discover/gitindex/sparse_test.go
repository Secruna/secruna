// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestSparseDirectoryMarksPathsTracked (scan-engine §2.7 step 5): a sparse-index directory entry marks every
// path below it as tracked, through Load and Parse, in versions 3 and 4.
func TestSparseDirectoryMarksPathsTracked(t *testing.T) {
	t.Parallel()
	for _, format := range formats {
		for _, version := range []uint32{3, 4} {
			files, err := Synthesize(Spec{Tracked: []string{".mcp.json", "dir2/x"}, SparseDirs: []string{"dir"}, Version: version, ObjectFormat: format})
			if err != nil {
				t.Fatal(err)
			}
			ix := Load(context.Background(), writeRepo(t, files))
			if ix.State != StateRead {
				t.Fatalf("%s v%d: state %q reason %q", format, version, ix.State, ix.Reason)
			}
			if diff := cmp.Diff([]string{"dir/"}, ix.SparseDirs); diff != "" {
				t.Errorf("%s v%d: sparse dirs (-want +got):\n%s", format, version, diff)
			}
			if diff := cmp.Diff([]string{".mcp.json", "dir2/x"}, paths(ix)); diff != "" {
				t.Errorf("%s v%d: entries (-want +got):\n%s", format, version, diff)
			}
			for p, want := range map[string]Tracked{
				"dir/a/b.json": TrackedTrue, "dir/x": TrackedTrue, ".mcp.json": TrackedTrue,
				"dirx/a.json": TrackedFalse, "di": TrackedFalse, "dir2/y": TrackedFalse, "dir": TrackedFalse,
			} {
				if got := ix.Tracked(p); got != want {
					t.Errorf("%s v%d: Tracked(%q) = %s, want %s", format, version, p, got, want)
				}
			}
		}
	}
}

// A directory entry that is not a sparse directory (no trailing slash, or
// skip-worktree not set) is malformed and fails closed.
func TestSparseDirectoryMalformed(t *testing.T) {
	t.Parallel()
	for name, e := range map[string]synthEntry{
		"no trailing slash":   {path: "dir", dir: true, skipWorktree: true},
		"skip-worktree clear": {path: "dir/", dir: true},
	} {
		data := encode(3, SHA1, []synthEntry{e}, [][]byte{extension("sdir", nil)})
		ix := Parse(context.Background(), data, SHA1)
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Tracked("dir/a") != TrackedUnknown {
			t.Errorf("%s: state %q code %q", name, ix.State, ix.Code)
		}
	}
}
