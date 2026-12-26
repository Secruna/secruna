// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// memTree is a small repository: candidates of several rows, a nested
// instruction file and files that are no candidates.
func memTree() []MemFile {
	return []MemFile{
		{Path: ".mcp.json", Content: []byte(`{"mcpServers":{}}` + "\n")},
		{Path: ".claude/settings.json", Content: []byte(`{"permissions":{}}` + "\n")},
		{Path: ".github/workflows/ci.yml", Content: []byte("on: push\n")},
		{Path: "docs/guide/AGENTS.md", Content: []byte("# Agents\n")},
		{Path: "AGENTS.md", Content: []byte("\xef\xbb\xbf# Root\n")},
		{Path: ".cursor/mcp.json", Content: []byte{0x7b, 0, 0x7d}},
		{Path: "README.md", Content: []byte("# readme\n")},
		{Path: "src/main.go", Content: []byte("package main\n")},
	}
}

func repoWalker(t *testing.T) *Walker {
	t.Helper()

	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), Tracked: AllTracked})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}

	return w
}

// TestMemSourceWalkEqualsDiskWalk: the walk of an in-memory tree returns
// what the walk of the same files in a directory returns: the same
// candidates with the same rows, sizes, modes and content, the same
// diagnostics and the same count of examined files.
func TestMemSourceWalkEqualsDiskWalk(t *testing.T) {
	t.Parallel()

	files, dir := memTree(), t.TempDir()
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, f.Content, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	src, err := NewMemSource(files)
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}

	w := repoWalker(t)

	disk, err := w.WalkWithLinks(t.Context(), Unit{Root: dir})
	if err != nil {
		t.Fatalf("walk of the directory: %v", err)
	}

	mem, err := w.WalkSource(t.Context(), src)
	if err != nil {
		t.Fatalf("walk of the in-memory tree: %v", err)
	}

	if len(mem.Files) < 5 || len(mem.Diagnostics) == 0 {
		t.Fatalf("the tree exercises too little: %d files, %d diagnostics", len(mem.Files), len(mem.Diagnostics))
	}

	var opts []cmp.Option
	if runtime.GOOS == "windows" {
		// NTFS keeps no permission bits: every file on disk reports 0666.
		opts = append(opts, cmpopts.IgnoreFields(Candidate{}, "Mode"))
	}
	if diff := cmp.Diff(disk, mem, opts...); diff != "" {
		t.Errorf("walk results differ (-directory +memory):\n%s", diff)
	}
}

// TestWantedNamesWhatAWalkReads: Wanted lists exactly the candidates whose
// content the walk reads. A file over the size limit, a file that is no
// candidate and a name-only candidate are not asked for, so they are never
// fetched; the later walk reports the large file as file_too_large.
func TestWantedNamesWhatAWalkReads(t *testing.T) {
	t.Parallel()

	src, err := NewMemSource([]MemFile{
		{Path: ".mcp.json", Size: 20},
		{Path: ".claude/settings.json", Size: MaxCandidateBytes + 1},
		{Path: "docs/AGENTS.md", Size: 9},
		{Path: "README.md", Size: 9},
		{Path: "a/b/c/d/e/f/g/AGENTS.md", Size: 9}, // deeper than the row's bound
	})
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}

	w := repoWalker(t)

	got, err := w.Wanted(t.Context(), src)
	if err != nil {
		t.Fatalf("Wanted: %v", err)
	}

	if diff := cmp.Diff([]string{".mcp.json", "docs/AGENTS.md"}, got); diff != "" {
		t.Errorf("wanted paths (-want +got):\n%s", diff)
	}

	// Fail closed: a wanted file whose content never arrived fails the walk;
	// it is not an empty file and not an absent one.
	if _, err := w.WalkSource(t.Context(), src); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("walk with unfetched candidates: got %v, want an error wrapping fs.ErrNotExist", err)
	}

	full, err := NewMemSource([]MemFile{
		{Path: ".mcp.json", Content: []byte("{}")},
		{Path: ".claude/settings.json", Size: MaxCandidateBytes + 1},
		{Path: "docs/AGENTS.md", Content: []byte("# a\n")},
	})
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}

	res, err := w.WalkSource(t.Context(), full)
	if err != nil {
		t.Fatalf("WalkSource: %v", err)
	}

	want := []WalkDiagnostic{{Code: DiagFileTooLarge, Path: ".claude/settings.json"}}
	if diff := cmp.Diff(want, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestLooksNamesThePlacesOfConfiguration: a link or submodule counts where the
// walk of a directory would look for configuration: at a candidate path or a
// directory of a discovery location, not below a skipped or excluded one.
func TestLooksNamesThePlacesOfConfiguration(t *testing.T) {
	t.Parallel()

	src, err := NewMemSource([]MemFile{{Path: "env/pyvenv.cfg", Size: 1}, {Path: "README.md", Size: 9}})
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}

	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), ExcludePaths: []string{"old", "drafts/AGENTS.md"}, Tracked: AllTracked})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}

	for p, want := range map[string]bool{
		"CLAUDE.md":                  true,
		"docs/AGENTS.md":             true,
		".claude":                    true,
		".claude/skills":             true,
		".github/workflows":          true,
		"docs":                       true, // docs/CODEOWNERS
		".claude/skills/shared":      true,
		"services":                   false,
		"docs/logo.png":              false,
		"node_modules":               false,
		"node_modules/dep/AGENTS.md": false,
		"env/AGENTS.md":              false,
		"old/AGENTS.md":              false,
		"drafts/AGENTS.md":           false,
	} {
		if got := w.Looks(src, p); got != want {
			t.Errorf("Looks(%s) = %v, want %v", p, got, want)
		}
	}
}

// TestNewMemSourceRefusesUnusablePaths: a path that is not a clean relative
// path, a duplicate, and a file that is also a directory are refused, so
// that no entry of a listing can name something outside the tree.
func TestNewMemSourceRefusesUnusablePaths(t *testing.T) {
	t.Parallel()

	for name, files := range map[string][]MemFile{
		"parent":      {{Path: "../x"}},
		"absolute":    {{Path: "/etc/passwd"}},
		"empty":       {{Path: ""}},
		"dot":         {{Path: "."}},
		"unclean":     {{Path: "a//b"}},
		"backslash":   {{Path: `a\b`}},
		"duplicate":   {{Path: "a"}, {Path: "a"}},
		"file as dir": {{Path: "a"}, {Path: "a/b"}},
	} {
		if _, err := NewMemSource(files); !errors.Is(err, ErrMemPath) {
			t.Errorf("%s: got %v, want ErrMemPath", name, err)
		}
	}
}

// TestUsableMemPath: the check a caller makes before it builds a tree
// accepts the path of a file that NewMemSource accepts, and no other.
func TestUsableMemPath(t *testing.T) {
	t.Parallel()

	for p, want := range map[string]bool{
		"a": true, ".claude/settings.json": true, "docs/a b\"c.md": true,
		"": false, ".": false, "../x": false, "/a": false, "a//b": false, "a/": false, `a\b`: false, "a\xff": false,
	} {
		_, err := NewMemSource([]MemFile{{Path: p}})
		if got := UsableMemPath(p); got != want || (err == nil) != want {
			t.Errorf("%q: usable %v, NewMemSource error %v; want usable %v", p, got, err, want)
		}
	}
}

// TestMemSourceTrackedAndRead: every file of the tree is tracked, and the
// read by name returns at most limit+1 bytes of a fetched file only.
func TestMemSourceTrackedAndRead(t *testing.T) {
	t.Parallel()

	if got := AllTracked("any/path"); got != gitindex.TrackedTrue {
		t.Errorf("AllTracked = %v, want tracked", got)
	}

	src, err := NewMemSource([]MemFile{{Path: "scripts/run.sh", Content: []byte("0123456789")}, {Path: "big.bin", Size: 99}})
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}

	if got, err := src.ReadFile("scripts/run.sh", 4); err != nil || string(got) != "01234" {
		t.Errorf("ReadFile with limit 4 = %q, %v; want the first 5 bytes", got, err)
	}

	for _, name := range []string{"big.bin", "scripts", "absent", "../x"} {
		if _, err := src.ReadFile(name, 100); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ReadFile(%q): got %v, want fs.ErrNotExist", name, err)
		}
	}
}

// FuzzNewMemSource: paths of a tree come from the network. Whatever they
// are, building and walking the tree does not panic; an accepted file is a
// clean relative path that the tree lists, and the walk asks for no path
// that was not given.
func FuzzNewMemSource(f *testing.F) {
	f.Add(".mcp.json", "docs/AGENTS.md", ".claude/settings.json")
	f.Add("a", "a/b", "../c")
	f.Add("/abs", "a//b", `a\b`)
	f.Add("", ".", "..")
	f.Add("AGENTS.md", "AGENTS.md/x", "x/AGENTS.md")

	w, err := NewWalker(WalkConfig{Patterns: RepoPatterns(Table()), Tracked: AllTracked})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, a, b, c string) {
		given := map[string]bool{a: true, b: true, c: true}

		src, err := NewMemSource([]MemFile{{Path: a, Content: []byte("{}")}, {Path: b, Content: []byte("# b\n")}, {Path: c, Size: 3}})
		if err != nil {
			if !errors.Is(err, ErrMemPath) {
				t.Fatalf("NewMemSource: %v", err)
			}

			return
		}

		for p := range given {
			if fi, err := src.Lstat(p); err != nil || !fi.Mode().IsRegular() || !fs.ValidPath(p) || p == "." {
				t.Fatalf("accepted path %q: %v", p, err)
			}
		}

		wanted, err := w.Wanted(t.Context(), src)
		if err != nil {
			t.Fatalf("Wanted: %v", err)
		}

		for _, p := range wanted {
			if !given[p] {
				t.Fatalf("the walk wants %q, which is not in the tree", p)
			}
		}
	})
}
