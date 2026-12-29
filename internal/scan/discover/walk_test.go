// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// countingFS wraps the os.Root access of the walk, records every call by
// unit-relative path and injects permission errors for the listed paths.
type countingFS struct {
	inner  walkFS
	mu     sync.Mutex
	calls  []string // "readdir x", "lstat x", "open x"
	denied map[string]bool
	// swapLstat and swapOpen redirect one path to another, to simulate a
	// file replaced between ReadDir, Lstat and Open.
	swapLstat, swapOpen map[string]string
	// fifo lists paths whose opened file reports a named pipe.
	fifo     map[string]bool
	fifoRead bool
}

// fifoFile is an opened file that reports a named pipe and records whether
// it was read: a read of a real FIFO without a writer would block.
type fifoFile struct {
	io.ReadCloser
	read *bool
}

type fifoInfo struct{ fs.FileInfo }

func (fifoInfo) Mode() fs.FileMode { return fs.ModeNamedPipe | 0o600 }

func (f fifoFile) Stat() (fs.FileInfo, error) {
	fi, err := f.ReadCloser.(fs.File).Stat()
	return fifoInfo{fi}, err
}

func (f fifoFile) Read(b []byte) (int, error) {
	*f.read = true
	return f.ReadCloser.Read(b)
}

func swapped(m map[string]string, name string) string {
	if s, ok := m[filepath.ToSlash(name)]; ok {
		return s
	}
	return name
}

func (c *countingFS) record(op, name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := filepath.ToSlash(name)
	c.calls = append(c.calls, op+" "+p)
	if c.denied[p] {
		return &fs.PathError{Op: op, Path: p, Err: fs.ErrPermission}
	}
	return nil
}

func (c *countingFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	if err := c.record("readdir", name); err != nil {
		return nil, err
	}
	return c.inner.ReadDir(name, n)
}

func (c *countingFS) Lstat(name string) (fs.FileInfo, error) {
	if err := c.record("lstat", name); err != nil {
		return nil, err
	}
	return c.inner.Lstat(swapped(c.swapLstat, name))
}

func (c *countingFS) Open(name string) (io.ReadCloser, error) {
	if err := c.record("open", name); err != nil {
		return nil, err
	}
	rc, err := c.inner.Open(swapped(c.swapOpen, name))
	if err == nil && c.fifo[filepath.ToSlash(name)] {
		rc = fifoFile{ReadCloser: rc, read: &c.fifoRead}
	}
	return rc, err
}

func (c *countingFS) ops(op string) []string {
	var out []string
	for _, s := range c.calls {
		if p, ok := strings.CutPrefix(s, op+" "); ok {
			out = append(out, p)
		}
	}
	return out
}

// walkCounted walks dir as a unit through a countingFS.
func walkCounted(t *testing.T, cfg WalkConfig, dir string, denied ...string) (WalkResult, *countingFS) {
	t.Helper()
	res, c, err := walkFaulty(t, cfg, dir, func(c *countingFS) {
		for _, d := range denied {
			c.denied[d] = true
		}
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return res, c
}

// walkFaulty walks dir through a countingFS that setup configures and
// returns the walk's error.
func walkFaulty(t *testing.T, cfg WalkConfig, dir string, setup func(*countingFS)) (WalkResult, *countingFS, error) {
	t.Helper()
	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	c := &countingFS{inner: rootFS{root}, denied: map[string]bool{}}
	setup(c)
	res, err := w.walk(context.Background(), c, Unit{ID: "local/test", Root: dir})
	return res, c, err
}

func filePaths(r WalkResult) []string {
	out := []string{}
	for _, f := range r.Files {
		out = append(out, f.Path)
	}
	return out
}

func fileByPath(t *testing.T, r WalkResult, p string) File {
	t.Helper()
	for _, f := range r.Files {
		if f.Path == p {
			return f
		}
	}
	t.Fatalf("no candidate %s in %v", p, filePaths(r))
	return File{}
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got  %#v\n want %#v", what, got, want)
	}
}

// testPatterns is a candidate table with glob rows, so that skipped
// directories would yield candidates if they were entered.
func testPatterns() []Pattern {
	return []Pattern{
		{Path: ".mcp.json", Client: "claude-code", Scope: FindingProject, Format: "json"},
		{Path: "**/.mcp.json", Client: "test", Scope: FindingProject, Format: "json"},
		{Path: ".github/workflows/**/*.yml", Client: "github-actions", Scope: FindingProject, Format: "yaml"},
	}
}

// Criterion 1: only candidates are opened and skipped directories are never
// entered, on a tree with 20,000 files in node_modules. The tree is held in
// memory, because writing it takes seconds; the skips on a real directory
// are those of TestWalkSkipsEveryNamedDirectory.
func TestWalkOpensOnlyCandidatesAndSkipsDirectories(t *testing.T) {
	t.Parallel()
	files := []MemFile{
		{Path: "node_modules/pkg/.mcp.json", Content: []byte("{}")},
		{Path: "vendor/x/.mcp.json", Content: []byte("{}")},
		{Path: "src/main.go", Content: []byte("package main\n")},
		{Path: "src/.mcp.json", Content: []byte("{}")},
		{Path: ".mcp.json", Content: []byte("{}")},
		{Path: ".github/workflows/ci.yml", Content: []byte("on: push\n")},
	}
	for i := range 20_000 {
		files = append(files, MemFile{Path: fmt.Sprintf("node_modules/p%03d/f%03d.js", i/100, i%100), Content: []byte("x")})
	}
	src, err := NewMemSource(files)
	if err != nil {
		t.Fatalf("NewMemSource: %v", err)
	}
	w, err := NewWalker(WalkConfig{Patterns: testPatterns()})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	c := &countingFS{inner: src}
	res, err := w.walk(context.Background(), c, Unit{})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	want := []string{".github/workflows/ci.yml", ".mcp.json", "src/.mcp.json"}
	eq(t, "candidates", filePaths(res), want)
	eq(t, "opened files", c.ops("open"), want)
	for _, call := range c.calls {
		op, p, _ := strings.Cut(call, " ")
		if strings.HasPrefix(p, "node_modules/") || strings.HasPrefix(p, "vendor/") {
			t.Errorf("walk touched a skipped directory: %s %s", op, p)
		}
	}
	if res.FilesExamined != 4 {
		t.Errorf("FilesExamined = %d, want 4", res.FilesExamined)
	}
	if !res.Complete || len(res.Diagnostics) != 0 {
		t.Errorf("Complete = %v, diagnostics %v; want complete and none", res.Complete, res.Diagnostics)
	}
}

// Criterion 2: a skipped name inside a discovery location is still walked.
func TestWalkEntersSkippedNamesInsideDiscoveryLocations(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".github", "workflows", "build", "x.yml"), "on: push\n")
	writeFile(t, filepath.Join(dir, "build", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "src", "build", ".mcp.json"), "{}")

	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	eq(t, "candidates", filePaths(res), []string{".github/workflows/build/x.yml"})
}

func TestWalkSkipsEveryNamedDirectory(t *testing.T) {
	t.Parallel()
	names := []string{
		".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "vendor",
		"third_party", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache",
		".pytest_cache", ".ruff_cache", "dist", "build", "target", "out", ".next", ".nuxt",
		".svelte-kit", ".gradle", ".terraform", ".serverless", ".cache", "coverage", "Pods",
		"DerivedData", ".idea",
	}
	dir := tempRoot(t)
	for _, n := range names {
		writeFile(t, filepath.Join(dir, "a", n, ".mcp.json"), "{}")
	}
	// env is skipped only when it holds pyvenv.cfg.
	writeFile(t, filepath.Join(dir, "py", "env", "pyvenv.cfg"), "home = /usr\n")
	writeFile(t, filepath.Join(dir, "py", "env", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "sh", "env", ".mcp.json"), "{}")
	// walk.exclude_paths
	writeFile(t, filepath.Join(dir, "examples", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "x", "fixtures", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "x", "skip.mcp", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "kept", ".mcp.json"), "{}")
	// walk.exclude_paths naming files, not directories
	writeFile(t, filepath.Join(dir, "files", "one", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "files", "two", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "files", "three", ".mcp.json"), "{}")

	cfg := WalkConfig{Patterns: testPatterns(), ExcludePaths: []string{
		"examples", "**/fixtures", "x/skip.*", "files/one/.mcp.json", "files/t[!h]*/.mcp.json",
	}}
	res, c := walkCounted(t, cfg, dir)
	eq(t, "candidates", filePaths(res), []string{"files/three/.mcp.json", "kept/.mcp.json", "sh/env/.mcp.json"})
	eq(t, "excluded files are not examined", res.FilesExamined, 3)
	for _, op := range c.ops("readdir") {
		if op == "files/one" {
			return
		}
	}
	t.Error("a file exclusion skipped its directory")
}

func TestWalkSkipsNestedWorkTreesAndSubmodules(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	makeRepo(t, dir, "")
	makeRepo(t, filepath.Join(dir, "nested"), "")
	writeFile(t, filepath.Join(dir, "nested", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "sub", ".git"), "gitdir: ../.git/modules/sub\n")
	writeFile(t, filepath.Join(dir, "sub", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, ".git", "x", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")

	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	eq(t, "candidates", filePaths(res), []string{".mcp.json"})
}

// Criterion 3, size: a candidate above the limit is refused and not opened.
func TestWalkRefusesLargeCandidatesUnread(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	sparse := func(p string, size int64) {
		writeFile(t, filepath.Join(dir, p), "")
		if err := os.Truncate(filepath.Join(dir, p), size); err != nil {
			t.Fatalf("Truncate: %v", err)
		}
	}
	sparse("big/.mcp.json", MaxCandidateBytes+1)
	sparse("max/.mcp.json", MaxCandidateBytes) // read; all NUL, so binary

	res, c := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	eq(t, "opened", c.ops("open"), []string{"max/.mcp.json"})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagFileTooLarge, Path: "big/.mcp.json"},
		{Code: DiagBinaryFile, Path: "max/.mcp.json"},
	})
	big := fileByPath(t, res, "big/.mcp.json")
	if big.Refused != DiagFileTooLarge || big.Content != nil || big.Size != MaxCandidateBytes+1 {
		t.Errorf("big = refused %q, content %d bytes, size %d", big.Refused, len(big.Content), big.Size)
	}
}

func TestWalkMaxFileBytesLowersButNeverRaises(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".mcp.json"), "{\"a\":1}\n") // 8 bytes
	low, _ := walkCounted(t, WalkConfig{Patterns: testPatterns(), MaxFileBytes: 7}, dir)
	eq(t, "lowered", low.Diagnostics, []WalkDiagnostic{{Code: DiagFileTooLarge, Path: ".mcp.json"}})

	w, err := NewWalker(WalkConfig{MaxFileBytes: MaxCandidateBytes * 2})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	if w.maxFile != MaxCandidateBytes {
		t.Errorf("maxFile = %d, want the 5 MiB ceiling", w.maxFile)
	}
}

// Criterion 3, binary; and UTF-8 and BOM handling.
func TestWalkContentChecks(t *testing.T) {
	t.Parallel()
	nulAt := func(i int) string {
		b := []byte(strings.Repeat("a", BinarySniffBytes+10))
		b[i] = 0
		return string(b)
	}
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "a", ".mcp.json"), nulAt(BinarySniffBytes-1))
	writeFile(t, filepath.Join(dir, "b", ".mcp.json"), nulAt(BinarySniffBytes))
	writeFile(t, filepath.Join(dir, "c", ".mcp.json"), "{\"k\":\"\xff\"}")
	writeFile(t, filepath.Join(dir, "d", ".mcp.json"), "\xef\xbb\xbf{}")
	writeFile(t, filepath.Join(dir, "e", ".mcp.json"), "")

	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagBinaryFile, Path: "a/.mcp.json"},
		{Code: DiagInvalidUTF8, Path: "c/.mcp.json"},
	})
	eq(t, "refused a", fileByPath(t, res, "a/.mcp.json").Refused, DiagBinaryFile)
	eq(t, "content a", fileByPath(t, res, "a/.mcp.json").Content, []byte(nil))
	eq(t, "content b", len(fileByPath(t, res, "b/.mcp.json").Content), BinarySniffBytes+10)
	eq(t, "refused c", fileByPath(t, res, "c/.mcp.json").Refused, DiagInvalidUTF8)
	eq(t, "content d (BOM removed)", string(fileByPath(t, res, "d/.mcp.json").Content), "{}")
	e := fileByPath(t, res, "e/.mcp.json")
	if e.Refused != "" || e.Content == nil {
		t.Errorf("empty file: refused %q, content nil %v; want read with empty content", e.Refused, e.Content == nil)
	}
}

// Criterion 4: a tree deeper than 32 levels truncates the walk.
func TestWalkDepthLimit(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	deep := dir
	for i := range MaxWalkDepth {
		deep = filepath.Join(deep, fmt.Sprintf("d%02d", i))
	}
	writeFile(t, filepath.Join(deep, ".mcp.json"), "{}") // in a directory at depth 32: allowed
	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	if !res.Complete || len(res.Files) != 1 {
		t.Fatalf("depth 32: complete %v, files %v; want complete with one file", res.Complete, filePaths(res))
	}

	writeFile(t, filepath.Join(deep, "d32", ".mcp.json"), "{}") // depth 33
	res, _ = walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	if res.Complete || res.IncompleteReason != IncompleteWalkLimit || res.NotAssessed != NotAssessedTreeTruncated {
		t.Errorf("depth 33: complete %v, reason %q, not assessed %q", res.Complete, res.IncompleteReason, res.NotAssessed)
	}
	if len(res.Diagnostics) != 1 || res.Diagnostics[0].Code != DiagWalkLimitReached || res.Diagnostics[0].Detail != "depth" {
		t.Errorf("diagnostics = %v, want one walk_limit_reached (depth)", res.Diagnostics)
	}

	// The limit stops the whole walk: nothing after the too-deep directory is
	// visited, neither a later sibling in its directory nor a later directory
	// of the root.
	writeFile(t, filepath.Join(deep, "e", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "z", ".mcp.json"), "{}")
	res, c := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	rel, err := filepath.Rel(dir, deep)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "files after the limit", filePaths(res), []string{filepath.ToSlash(rel) + "/.mcp.json"})
	for _, d := range c.ops("readdir") {
		if d == "z" || strings.HasSuffix(d, "/e") {
			t.Errorf("walk read directory %s after the depth limit", d)
		}
	}
	if res.Complete {
		t.Error("walk past the depth limit is complete")
	}
}

func TestWalkEntryLimit(t *testing.T) {
	t.Parallel()
	// Entries: a, b (2), then a/f00..f04 (7); b's 20 entries exceed the
	// remaining 3, so the walk stops at b without visiting any of them.
	dir := tempRoot(t)
	for i := range 5 {
		writeFile(t, filepath.Join(dir, "a", fmt.Sprintf("f%02d", i)), "x")
	}
	for i := range 20 {
		writeFile(t, filepath.Join(dir, "b", fmt.Sprintf("f%02d", i)), "x")
	}
	for range 2 {
		res, c := walkCounted(t, WalkConfig{maxEntries: 10}, dir)
		if res.Complete || res.IncompleteReason != IncompleteWalkLimit || res.NotAssessed != NotAssessedTreeTruncated {
			t.Errorf("complete %v, reason %q, not assessed %q; want truncated", res.Complete, res.IncompleteReason, res.NotAssessed)
		}
		eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagWalkLimitReached, Path: "b", Detail: "entries"}})
		if res.FilesExamined != 5 {
			t.Errorf("FilesExamined = %d, want 5", res.FilesExamined)
		}
		eq(t, "directories read", c.ops("readdir"), []string{".", "a", "b"})
	}
}

// Section 2.5 step 3: the entry budget is cumulative across the unit,
// including directory entries, and exactly the budget remains complete.
func TestWalkEntryLimitCumulativeBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		bFiles   int
		complete bool
	}{
		{"exact_budget", 3, true},
		{"one_over_budget", 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := tempRoot(t)
			// Root contributes three entries; a contributes four; b adds
			// three or four. No single directory exceeds the budget of ten.
			var wantFiles []string
			for _, sub := range []string{"a", "b"} {
				n := 4
				if sub == "b" {
					n = tc.bFiles
				}
				for i := range n {
					p := fmt.Sprintf("%s/f%02d", sub, i)
					writeFile(t, filepath.Join(dir, p), "x")
					if sub == "a" || tc.complete {
						wantFiles = append(wantFiles, p)
					}
				}
			}
			// At the exact budget, entering an empty directory is valid;
			// after truncation, traversal must stop before reaching it.
			if err := os.Mkdir(filepath.Join(dir, "c"), 0o700); err != nil {
				t.Fatal(err)
			}
			cfg := WalkConfig{Patterns: []Pattern{{Path: "**/f*"}}, maxEntries: 10}
			res, c := walkCounted(t, cfg, dir)
			var wantDiagnostics []WalkDiagnostic
			wantReason, wantNotAssessed := "", ""
			wantDirs := []string{".", "a", "b", "c"}
			if !tc.complete {
				wantDiagnostics = []WalkDiagnostic{{Code: DiagWalkLimitReached, Path: "b", Detail: "entries"}}
				wantReason, wantNotAssessed = IncompleteWalkLimit, NotAssessedTreeTruncated
				wantDirs = []string{".", "a", "b"}
			}
			if res.Complete != tc.complete || res.IncompleteReason != wantReason || res.NotAssessed != wantNotAssessed {
				t.Errorf("complete %v, reason %q, not assessed %q; want %v, %q, %q", res.Complete, res.IncompleteReason, res.NotAssessed, tc.complete, wantReason, wantNotAssessed)
			}
			if res.FilesExamined != len(wantFiles) {
				t.Errorf("FilesExamined = %d, want %d", res.FilesExamined, len(wantFiles))
			}
			for _, check := range []struct {
				name      string
				want, got any
			}{
				{"diagnostics", wantDiagnostics, res.Diagnostics},
				{"candidates", wantFiles, filePaths(res)},
				{"opened files", wantFiles, c.ops("open")},
				{"directories read", wantDirs, c.ops("readdir")},
			} {
				if diff := cmp.Diff(check.want, check.got); diff != "" {
					t.Errorf("%s (-want +got):\n%s", check.name, diff)
				}
			}
		})
	}
}

// Criterion 5: two walks return the same candidates in byte order.
func TestWalkOrderIsByteOrderAndStable(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	// No two names differ only in case: the macOS default file system folds case.
	paths := []string{"b/.mcp.json", "C/.mcp.json", "a.d/.mcp.json", "a/.mcp.json", "a/z/.mcp.json", "_/.mcp.json", ".mcp.json"}
	for _, p := range paths {
		writeFile(t, filepath.Join(dir, p), "{}")
	}
	first, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	second, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir)
	want := []string{".mcp.json", "C/.mcp.json", "_/.mcp.json", "a/.mcp.json", "a/z/.mcp.json", "a.d/.mcp.json", "b/.mcp.json"}
	eq(t, "first walk", filePaths(first), want)
	eq(t, "second walk", filePaths(second), filePaths(first))
}

// permission_denied continues the walk, for a directory and for a candidate.
// The candidates below a denied directory are unknown, so the walk is
// incomplete; a denied candidate is listed as refused and leaves it complete.
func TestWalkPermissionDeniedContinues(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "a", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "b", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "c", ".mcp.json"), "{}")
	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir, "a", "b/.mcp.json")
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagPermissionDenied, Path: "a"},
		{Code: DiagPermissionDenied, Path: "b/.mcp.json"},
	})
	eq(t, "candidates", filePaths(res), []string{"b/.mcp.json", "c/.mcp.json"})
	eq(t, "refused b", fileByPath(t, res, "b/.mcp.json").Refused, DiagPermissionDenied)
	eq(t, "denied directory", []any{res.Complete, res.IncompleteReason, res.NotAssessed},
		[]any{false, DiagPermissionDenied, NotAssessedTreeTruncated})

	res, _ = walkCounted(t, WalkConfig{Patterns: testPatterns()}, dir, "b/.mcp.json")
	eq(t, "refused candidate", fileByPath(t, res, "b/.mcp.json").Refused, DiagPermissionDenied)
	eq(t, "denied candidate", []any{res.Complete, res.IncompleteReason, res.NotAssessed}, []any{true, "", ""})

	// A limit reached after a denied directory names the limit.
	res, _ = walkCounted(t, WalkConfig{Patterns: testPatterns(), maxEntries: 3}, dir, "a")
	eq(t, "denied, then limit", []any{res.Complete, res.IncompleteReason, res.NotAssessed},
		[]any{false, IncompleteWalkLimit, NotAssessedTreeTruncated})
}

func TestNewWalkerRejectsBadPatterns(t *testing.T) {
	t.Parallel()
	many := make([]string, MaxExcludePaths+1)
	for i := range many {
		many[i] = fmt.Sprintf("x%d", i)
	}
	if _, err := NewWalker(WalkConfig{ExcludePaths: many}); err == nil {
		t.Errorf("%d exclude patterns accepted", len(many))
	}
	if _, err := NewWalker(WalkConfig{ExcludePaths: many[:MaxExcludePaths]}); err != nil {
		t.Errorf("%d exclude patterns refused: %v", MaxExcludePaths, err)
	}
	long := strings.Repeat("a", MaxGlobBytes+1)
	if _, err := NewWalker(WalkConfig{ExcludePaths: []string{long}}); err == nil {
		t.Error("over-long exclude pattern accepted")
	}
	if _, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: long}}}); err == nil {
		t.Error("over-long candidate pattern accepted")
	}
	if _, err := NewWalker(WalkConfig{ExcludePaths: []string{"a/[b"}}); err == nil {
		t.Error("bad exclude pattern accepted")
	}
	if _, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "[x"}}}); err == nil {
		t.Error("bad candidate pattern accepted")
	}
}

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pat, name string
		want      bool
	}{
		{".mcp.json", ".mcp.json", true},
		{".mcp.json", "a/.mcp.json", false},
		{"**/.mcp.json", ".mcp.json", true},
		{"**/.mcp.json", "a/b/.mcp.json", true},
		{".github/workflows/**/*.yml", ".github/workflows/ci.yml", true},
		{".github/workflows/**/*.yml", ".github/workflows/a/b/ci.yml", true},
		{".github/workflows/**/*.yml", ".github/ci.yml", false},
		{".github/workflows/*.yml", ".github/workflows/a/ci.yml", false},
		{"a/**", "a/b/c", true},
		{"a/?.json", "a/b.json", true},
		{"a/[bc].json", "a/d.json", false},
		// doublestar negates a class with ! as well as ^.
		{"a/[!bc].json", "a/d.json", true},
		{"a/[!bc].json", "a/b.json", false},
		{"a/[!bc].json", "a/!.json", true},
		{"a/[^bc].json", "a/d.json", true},
		{`a/\[!b].json`, "a/[!b].json", true},
		{"a/[[!].json", "a/!.json", true},
		{"**/x/**/x", "x/x", true},
		{"**/x/**/x", "a/x/b/c/x", true},
		{"**/x/**/x", "a/x/b/c", false},
	} {
		g, err := compileGlob(tc.pat)
		if err != nil {
			t.Fatalf("compileGlob(%q): %v", tc.pat, err)
		}
		if got := g.match(tc.name); got != tc.want {
			t.Errorf("%q match %q = %v, want %v", tc.pat, tc.name, got, tc.want)
		}
	}
}

// Many "**" segments cost time linear in pattern and path length, not one
// branch per split point: before, this pattern took about C(45, 12) steps on
// a path of 33 segments and hung the walk.
func TestGlobManyDoubleStarsOnDeepPath(t *testing.T) {
	t.Parallel()
	g, err := compileGlob(strings.Repeat("**/a/", 12) + "b")
	if err != nil {
		t.Fatalf("compileGlob: %v", err)
	}
	deep := strings.Split(strings.Repeat("a/", 33), "/")
	name := strings.Join(deep[:33], "/")
	if g.match(name) {
		t.Error("pattern ending in b matched a path without b")
	}
	if g.namesDir(append(deep[:32:32], "c")) {
		t.Error("pattern named a directory without its literal segment")
	}
	if !g.match(name + "/b") {
		t.Error("pattern did not match its own shape")
	}
	if !g.namesDir(deep[:12]) {
		t.Error("pattern did not name a directory of its literal segment a")
	}
}

// shortDir returns one entry per ReadDir call, as the os.File contract
// allows ("at most n").
type shortDir struct{ ents []fs.DirEntry }

func (d *shortDir) ReadDir(int) ([]fs.DirEntry, error) {
	if len(d.ents) == 0 {
		return nil, io.EOF
	}
	e := d.ents[0]
	d.ents = d.ents[1:]
	return []fs.DirEntry{e}, nil
}

type stuckDir struct{}

func (stuckDir) ReadDir(int) ([]fs.DirEntry, error) { return nil, nil }

func TestReadDirNLoopsUntilFullOrEOF(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	for _, n := range []string{"a", "b", "c", "d"} {
		writeFile(t, filepath.Join(dir, n), "")
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := func(es []fs.DirEntry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.Name())
		}
		return out
	}
	got, err := readDirN(&shortDir{ents: ents}, 3)
	if err != nil {
		t.Fatalf("readDirN: %v", err)
	}
	eq(t, "filled to n", names(got), []string{"a", "b", "c"})
	got, err = readDirN(&shortDir{ents: ents}, 10)
	if err != nil {
		t.Fatalf("readDirN: %v", err)
	}
	eq(t, "read to EOF", names(got), []string{"a", "b", "c", "d"})
	if _, err := readDirN(stuckDir{}, 3); err == nil {
		t.Error("a listing that makes no progress was accepted")
	}
}

// The parser-bomb goldens of testdata/fixtures/parse-bombs: each fixture
// directory holds expected.json with the walk's diagnostics. The 5 MiB + 1
// byte file is generated (sparse) at test time instead of being committed.
// The candidate is named "input" (a one-row table), because the work tree
// refuses writes of files named .mcp.json; the NUL fixture is walked in place.
func TestParseBombGoldens(t *testing.T) {
	t.Parallel()
	const bombs = "../../../testdata/fixtures/parse-bombs"
	table := []Pattern{{Path: "input", Client: "test", Scope: FindingProject, Format: "json"}}
	for _, name := range []string{"file-too-large", "nul-at-7999"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw, err := os.ReadFile(filepath.Join(bombs, name, "expected.json"))
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			var want struct {
				Diagnostics []WalkDiagnostic `json:"diagnostics"`
			}
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatalf("golden: %v", err)
			}
			dir := filepath.Join(bombs, name)
			if name == "file-too-large" {
				dir = tempRoot(t)
				writeFile(t, filepath.Join(dir, "input"), "")
				if err := os.Truncate(filepath.Join(dir, "input"), MaxCandidateBytes+1); err != nil {
					t.Fatalf("Truncate: %v", err)
				}
			} else {
				b, err := os.ReadFile(filepath.Join(dir, "input"))
				if err != nil {
					t.Fatalf("read fixture: %v", err)
				}
				// The whole fixture is pinned: 7,999 spaces, then one NUL.
				if want := strings.Repeat(" ", BinarySniffBytes-1) + "\x00"; string(b) != want {
					t.Fatalf("fixture is not %d spaces followed by one NUL", BinarySniffBytes-1)
				}
			}
			res, _ := walkCounted(t, WalkConfig{Patterns: table}, dir)
			eq(t, "diagnostics", res.Diagnostics, want.Diagnostics)
		})
	}
}

func TestWalkThroughOSRootAndContext(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")
	w, err := NewWalker(WalkConfig{})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	res, err := w.Walk(context.Background(), Unit{Root: dir})
	if err != nil || len(res.Files) != 1 || string(res.Files[0].Content) != "{}" {
		t.Fatalf("Walk = %v, %v", filePaths(res), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := w.Walk(ctx, Unit{Root: dir}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled walk: err = %v, want context.Canceled", err)
	}
	if _, err := w.Walk(context.Background(), Unit{Root: filepath.Join(dir, "missing")}); err == nil {
		t.Error("walk of a missing root succeeded")
	}
	// Only files under Unit.Path are walked.
	writeFile(t, filepath.Join(dir, "sub", ".mcp.json"), "{}")
	w2, _ := NewWalker(WalkConfig{Patterns: testPatterns()})
	res, err = w2.Walk(context.Background(), Unit{Root: dir, Path: "sub"})
	if err != nil {
		t.Fatalf("Walk sub: %v", err)
	}
	got := filePaths(res)
	sort.Strings(got)
	eq(t, "scoped walk", got, []string{"sub/.mcp.json"})
	// Unit.Path is a directory; a file there fails the unit, it is no empty,
	// complete result.
	if res, err := w2.Walk(context.Background(), Unit{Root: dir, Path: "sub/.mcp.json"}); err == nil {
		t.Errorf("walk of a file as Unit.Path succeeded: files %v, complete %v", filePaths(res), res.Complete)
	}
}

// Brace alternatives expand as in doublestar, for candidate rows
// and walk.exclude_paths; an unbalanced brace or an expansion beyond the
// bound is an error, never a pattern that silently matches nothing.
func TestGlobBraces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pat, name string
		want      bool
	}{
		{"{a,b}/x.json", "a/x.json", true},
		{"{a,b}/x.json", "b/x.json", true},
		{"{a,b}/x.json", "c/x.json", false},
		{"**/*.{yml,yaml}", "w/ci.yaml", true},
		{"x/{a,b/{c,d}}/y", "x/b/d/y", true},
		{"x/{a,b/{c,d}}/y", "x/b/y", false},
		{"x/{,a/}y", "x/y", true},
		{`x/\{a,b\}`, "x/{a,b}", true},
	} {
		g, err := compileGlob(tc.pat)
		if err != nil {
			t.Fatalf("compileGlob(%q): %v", tc.pat, err)
		}
		if got := g.match(tc.name); got != tc.want {
			t.Errorf("%q match %q = %v, want %v", tc.pat, tc.name, got, tc.want)
		}
	}
	for _, bad := range []string{"{a,b", "a}", "{a,{b}", strings.Repeat("{a,b}", 7)} {
		if _, err := compileGlob(bad); err == nil {
			t.Errorf("compileGlob(%q) accepted", bad)
		}
	}

	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "a", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "b", ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "c", ".mcp.json"), "{}")
	res, _ := walkCounted(t, WalkConfig{Patterns: testPatterns(), ExcludePaths: []string{"{a,b}"}}, dir)
	eq(t, "excluded by braces", filePaths(res), []string{"c/.mcp.json"})
}

// FuzzCompileGlob: any pattern either fails to compile or matches without
// panicking; a clean pattern without wildcards matches itself.
func FuzzCompileGlob(f *testing.F) {
	for _, s := range []string{"**/.mcp.json", "{a,b}/x", "x/{a,b/{c,d}}/y", "[x", `a\{b`, "a/**", "{,}{,}", "a/b.json"} {
		f.Add(s, "a/x")
	}
	f.Fuzz(func(t *testing.T, pattern, name string) {
		g, err := compileGlob(pattern)
		if err != nil {
			return
		}
		g.match(name)
		g.namesDir(strings.Split(name, "/"))
		literal := !strings.ContainsAny(pattern, `*?[\{},`) && path.Clean(pattern) == pattern
		if literal && pattern != ".." && !strings.HasPrefix(pattern, "../") && !g.match(pattern) {
			t.Errorf("literal %q does not match itself", pattern)
		}
	})
}

// A row that starts with a wildcard still names the skipped
// directory of its literal segment, so that directory is walked.
func TestWalkEntersSkippedNamesOfWildcardRows(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".idea", "mcp.xml"), "x")
	writeFile(t, filepath.Join(dir, "a", ".idea", "mcp.xml"), "x")
	writeFile(t, filepath.Join(dir, "a", ".idea", "node_modules", ".idea", "mcp.xml"), "x")
	writeFile(t, filepath.Join(dir, "a", ".cache", "mcp.xml"), "x")
	writeFile(t, filepath.Join(dir, "a", "b", ".cache", "mcp.xml"), "x")
	table := []Pattern{
		{Path: "**/.idea/mcp.xml", Client: "test", Scope: FindingProject, Format: "xml"},
		{Path: "*/*/.cache/mcp.xml", Client: "test", Scope: FindingProject, Format: "xml"},
	}
	res, _ := walkCounted(t, WalkConfig{Patterns: table}, dir)
	eq(t, "candidates", filePaths(res), []string{".idea/mcp.xml", "a/.idea/mcp.xml", "a/b/.cache/mcp.xml"})
}

// A candidate that ReadDir listed but that is gone,
// or that is no longer a regular file at Lstat or after Open (a FIFO or a
// directory swapped in), fails the unit; it never vanishes from a complete
// result.
func TestWalkCandidateChangedDuringWalkFailsTheUnit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		lstat, open string
		fifo        bool
	}{
		{"removed_before_lstat", "missing", "", false},
		{"directory_at_lstat", "d", "", false},
		{"removed_before_open", "", "missing", false},
		{"directory_after_open", "", "d", false},
		{"fifo_after_open", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := tempRoot(t)
			writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")
			if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
				t.Fatal(err)
			}
			res, c, err := walkFaulty(t, WalkConfig{Patterns: testPatterns()}, dir, func(c *countingFS) {
				if tc.lstat != "" {
					c.swapLstat = map[string]string{".mcp.json": tc.lstat}
				}
				if tc.open != "" {
					c.swapOpen = map[string]string{".mcp.json": tc.open}
				}
				c.fifo = map[string]bool{".mcp.json": tc.fifo}
			})
			if err == nil {
				t.Errorf("walk succeeded with files %v, complete %v; want an error", filePaths(res), res.Complete)
			}
			if c.fifoRead {
				t.Error("the walk read a candidate that reports a named pipe")
			}
		})
	}
}

// A candidate that grew between Lstat and the read is refused as
// too large and its content is not returned.
func TestWalkRefusesCandidateThatGrewAfterLstat(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")
	writeFile(t, filepath.Join(dir, "grown"), `{"a":"bcdefgh"}`)
	res, _, err := walkFaulty(t, WalkConfig{Patterns: testPatterns(), MaxFileBytes: 8}, dir, func(c *countingFS) {
		c.swapOpen = map[string]string{".mcp.json": "grown"}
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{{Code: DiagFileTooLarge, Path: ".mcp.json"}})
	f := fileByPath(t, res, ".mcp.json")
	if f.Refused != DiagFileTooLarge || f.Content != nil {
		t.Errorf("grown candidate: refused %q, content %q", f.Refused, f.Content)
	}
}

// An unreadable unit root is no empty, complete result.
func TestWalkUnreadableUnitRootFailsTheUnit(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")
	res, _, err := walkFaulty(t, WalkConfig{Patterns: testPatterns()}, dir, func(c *countingFS) { c.denied["."] = true })
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("walk of an unreadable root: err %v, complete %v; want a permission error", err, res.Complete)
	}
}

// pathErrFS fails one operation the way the os package does: with the path in
// a *fs.PathError.
type pathErrFS struct {
	*MemSource

	op, name string
}

var errInjected = errors.New("input/output error")

func (f pathErrFS) fail(op, name string) error {
	if op == f.op && name == f.name {
		return &fs.PathError{Op: op, Path: name, Err: errInjected}
	}
	return nil
}

func (f pathErrFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	if err := f.fail("readdir", name); err != nil {
		return nil, err
	}
	return f.MemSource.ReadDir(name, n)
}

func (f pathErrFS) Lstat(name string) (fs.FileInfo, error) {
	if err := f.fail("lstat", name); err != nil {
		return nil, err
	}
	if f.op == "irregular" && name == f.name {
		return f.MemSource.Lstat(path.Dir(name))
	}
	return f.MemSource.Lstat(name)
}

func (f pathErrFS) Open(name string) (io.ReadCloser, error) {
	if err := f.fail("open", name); err != nil {
		return nil, err
	}
	return f.MemSource.Open(name)
}

// An error that fails the unit names the scanned path once and quoted: the
// repository chooses the name, which may hold terminal control sequences.
func TestWalkErrorsQuoteScannedPaths(t *testing.T) {
	t.Parallel()
	const (
		dir  = "a\x1b[31m\n\u202eb"
		file = dir + "/.mcp.json"
	)
	for _, tc := range []struct {
		op, name string
		want     error
	}{
		{"readdir", dir, errInjected},
		{"lstat", file, errInjected},
		{"open", file, errInjected},
		{"irregular", file, errChanged},
	} {
		t.Run(tc.op, func(t *testing.T) {
			t.Parallel()
			src, err := NewMemSource([]MemFile{{Path: file, Content: []byte("{}")}})
			if err != nil {
				t.Fatalf("NewMemSource: %v", err)
			}
			w, err := NewWalker(WalkConfig{Patterns: testPatterns()})
			if err != nil {
				t.Fatalf("NewWalker: %v", err)
			}
			_, err = w.walk(context.Background(), pathErrFS{MemSource: src, op: tc.op, name: tc.name}, Unit{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			text := err.Error()
			if strings.ContainsAny(text, "\x1b\n\u202e") {
				t.Errorf("error holds a raw control character: %q", text)
			}
			if n := strings.Count(text, strconv.Quote(tc.name)); n != 1 {
				t.Errorf("error names the quoted path %d times, want once: %q", n, text)
			}
		})
	}
}
