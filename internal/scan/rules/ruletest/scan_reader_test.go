// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"os"
	"path/filepath"
	"testing"
)

// TestGitLabIncludeReaderLimit: the reader given to the GitLab parser returns
// at most limit bytes, as cigitlab.Input.ReadFile requires, although readUnder
// reads one byte more; a path outside the root is refused.
func TestGitLabIncludeReaderLimit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ci.yml"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := gitlabIncludes(readUnder(root))
	for _, tc := range []struct {
		limit int64
		want  string
	}{{0, ""}, {1, "0"}, {9, "012345678"}, {10, "0123456789"}, {11, "0123456789"}} {
		data, err := read(t.Context(), "ci.yml", tc.limit)
		if err != nil || string(data) != tc.want {
			t.Errorf("limit %d: got %q, %v; want %q", tc.limit, data, err, tc.want)
		}
	}
	if _, err := read(t.Context(), "../ci.yml", 10); err == nil {
		t.Error("a path outside the root was read")
	}
	if gitlabIncludes(nil) != nil {
		t.Error("no reader must stay no reader: the includes are then unresolved")
	}
}
