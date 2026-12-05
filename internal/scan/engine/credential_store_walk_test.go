// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// TestRepoPatternsCredentialStoresNameOnly: the pattern set that scanUnit
// walks a repository with lists every agent credential store by name only.
// A name-only candidate returns from the walk before any open (the discover
// tests count the opens of name-only rows on a counting file system), so
// with the production set a tracked store is listed Unread, with no content
// and no refusal, and its content is never opened by a scan.
func TestRepoPatternsCredentialStoresNameOnly(t *testing.T) {
	t.Parallel()
	stores := []string{
		".claude.json",
		".claude/.credentials.json",
		".codex/auth.json",
		".cursor/cli-config.json",
		"tools/desktop/claude_desktop_config.json",
	}
	root := t.TempDir()
	for _, s := range stores {
		p := filepath.Join(root, filepath.FromSlash(s))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	patterns, rowOf := repoPatterns()
	w, err := discover.NewWalker(discover.WalkConfig{
		Patterns: patterns,
		Tracked:  func(string) gitindex.Tracked { return gitindex.TrackedTrue },
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.WalkWithLinks(t.Context(), discover.Unit{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stores {
		j := slices.IndexFunc(res.Files, func(f discover.File) bool { return f.Path == s })
		if j < 0 {
			t.Errorf("%s is no candidate of the production walk", s)
			continue
		}
		f := res.Files[j]
		if !f.Pattern.NameOnly || !f.Unread || f.Content != nil || f.Refused != "" {
			t.Errorf("%s: name-only %t, unread %t, content %d bytes, refused %q; want a name-only, unread candidate",
				s, f.Pattern.NameOnly, f.Unread, len(f.Content), f.Refused)
		}
		if _, ok := rowOf[f.Pattern.Client+"\x00"+f.Pattern.Path]; !ok {
			t.Errorf("%s: matched pattern has no discovery row", s)
		}
	}
}
