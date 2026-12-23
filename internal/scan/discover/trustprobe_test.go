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
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestOpenTrustRootErrors(t *testing.T) {
	t.Parallel()
	dir := probeTree(t, "regular")
	linked := filepath.Join(dir, "linked")
	if err := os.Symlink(dir, linked); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"missing", fs.ErrNotExist},
		{"regular", fs.ErrNotExist},
		{"linked", fs.ErrInvalid},
	} {
		fsys, done, err := openTrustRoot(filepath.Join(dir, tc.name))
		if done != nil {
			done()
		}
		if !errors.Is(err, tc.want) || fsys != nil || done != nil {
			t.Errorf("%s: err %v, want %v and no open root", tc.name, err, tc.want)
		}
	}
}

// TestOpenTrustRootSwapped: a trusted directory replaced by a link between
// the type check and the open is not listed, wherever the link points.
func TestOpenTrustRootSwapped(t *testing.T) {
	t.Parallel()
	dir := probeTree(t, "trusted/a/.git/HEAD", "elsewhere/b/.git/HEAD", "elsewhere/c/.git/HEAD")
	trusted := filepath.Join(dir, "trusted")
	swap := func() {
		if err := os.Rename(trusted, filepath.Join(dir, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "elsewhere"), trusted); err != nil {
			t.Fatal(err)
		}
	}
	fsys, done, err := openCheckedRoot(trusted, swap)
	if done != nil {
		done()
	}
	if !errors.Is(err, fs.ErrInvalid) || fsys != nil || done != nil {
		t.Errorf("swapped to a link: err %v, want %v and no open root", err, fs.ErrInvalid)
	}
	fsys, done, err = openCheckedRoot(filepath.Join(dir, "moved"), func() {})
	if err != nil || fsys == nil {
		t.Fatalf("unchanged directory: %v", err)
	}
	done()
}

// entryCountFS is the counting file system of the probe tests: the calls of
// countingFS plus the number of directory entries the probe was handed.
type entryCountFS struct {
	*countingFS
	entries int
}

func (c *entryCountFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	ents, err := c.countingFS.ReadDir(name, n)
	c.entries += len(ents)
	return ents, err
}

// probeTree creates the entries below a new directory and returns it. An
// entry ending in "/" is a directory, any other a file with content.
func probeTree(t *testing.T, entries ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, e := range entries {
		p := filepath.Join(dir, filepath.FromSlash(e))
		if e[len(e)-1] == '/' {
			if err := os.MkdirAll(p, 0o750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte("never read\n"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	return dir
}

// probeCounted probes dir at scope through an entryCountFS and returns the
// result, the file system with its recorded calls and the number of times
// the probe opened a trusted path.
func probeCounted(t *testing.T, scope Scope, dir string, denied ...string) (TrustProbe, *entryCountFS, int) {
	t.Helper()
	c := &entryCountFS{countingFS: &countingFS{denied: map[string]bool{}}}
	for _, d := range denied {
		c.denied[d] = true
	}
	opened := 0
	open := func(p string) (walkFS, func(), error) {
		opened++
		fsys, done, err := openTrustRoot(p)
		if err != nil {
			return nil, nil, err
		}
		c.inner = fsys
		return c, done, nil
	}
	return probeTrustPath(context.Background(), scope, dir, open), c, opened
}

// TestTrustProbeCountsWorkTrees: the probe counts the directories holding a
// .git entry among the path and its direct subdirectories (scan-engine
// §4.9).
func TestTrustProbeCountsWorkTrees(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		entries []string
		want    TrustProbe
	}{
		{"three clones", []string{"a/.git/HEAD", "b/.git/HEAD", "c/.git/HEAD", "notes/todo.txt", "README.md"}, TrustProbe{WorkTrees: 3}},
		{"the path is a work tree with a child clone", []string{".git/HEAD", "vendor/dep/.git/HEAD", "sub/.git/HEAD"}, TrustProbe{WorkTrees: 2, Self: true}},
		{"the path is the only work tree", []string{".git/HEAD", "vendor/dep/.git/HEAD"}, TrustProbe{WorkTrees: 1, Self: true}},
		{"work tree holding three clones", []string{".git/HEAD", "a/.git/HEAD", "b/.git/HEAD", "c/.git"}, TrustProbe{WorkTrees: 4, Self: true}},
		{"a linked work tree has a .git file", []string{"a/.git", "b/.git/HEAD"}, TrustProbe{WorkTrees: 2}},
		{"one clone", []string{"a/.git/HEAD", "b/main.go"}, TrustProbe{WorkTrees: 1}},
		{"no work tree", []string{"a/main.go", "b/"}, TrustProbe{}},
		{"empty", nil, TrustProbe{}},
		{"depth 3 is not listed", []string{"org/a/.git/HEAD", "org/b/.git/HEAD"}, TrustProbe{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _, _ := probeCounted(t, ScopeUser, probeTree(t, tc.entries...))
			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("probe (-want +got):\n%s", d)
			}
		})
	}
	t.Run("exported entry point", func(t *testing.T) {
		t.Parallel()
		dir := probeTree(t, "a/.git/HEAD", "b/.git/HEAD", "c/.git/HEAD")
		if d := cmp.Diff(TrustProbe{WorkTrees: 3}, ProbeTrustPath(context.Background(), ScopeAll, dir)); d != "" {
			t.Errorf("ProbeTrustPath (-want +got):\n%s", d)
		}
	})
	t.Run("a path that does not exist holds no work tree", func(t *testing.T) {
		t.Parallel()
		got := ProbeTrustPath(context.Background(), ScopeUser, filepath.Join(t.TempDir(), "gone"))
		if d := cmp.Diff(TrustProbe{}, got); d != "" {
			t.Errorf("ProbeTrustPath (-want +got):\n%s", d)
		}
	})
}

// TestTrustProbeReadsNoFileContent: the probe lists the path and its direct
// subdirectories and nothing else; it opens no file (FR-1.20,
// FR-1.3).
func TestTrustProbeReadsNoFileContent(t *testing.T) {
	t.Parallel()
	dir := probeTree(t, ".git/HEAD", "a/.git/HEAD", "a/.git/config", "a/main.go", "b/.git/HEAD", "b/deep/er/file.txt", "top.txt", "c/")
	got, c, _ := probeCounted(t, ScopeUser, dir)
	if d := cmp.Diff(TrustProbe{WorkTrees: 3, Self: true}, got); d != "" {
		t.Errorf("probe (-want +got):\n%s", d)
	}
	if opens := c.ops("open"); len(opens) != 0 {
		t.Errorf("the probe opened %v, want no file opened", opens)
	}
	lists := c.ops("readdir")
	sort.Strings(lists)
	if d := cmp.Diff([]string{".", "a", "b", "c"}, lists); d != "" {
		t.Errorf("directories listed (-want +got):\n%s", d)
	}
	for _, name := range lists {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !fi.IsDir() {
			t.Errorf("listed %q, which is not a directory (%v)", name, err)
		}
	}
}

// memFS is an in-memory walkFS: the entry names of each directory, by its
// name relative to the probed path. A name ending in "/" is a directory.
type memFS map[string][]string

type memEntry string

func (e memEntry) Name() string               { return strings.TrimSuffix(string(e), "/") }
func (e memEntry) IsDir() bool                { return strings.HasSuffix(string(e), "/") }
func (e memEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrInvalid }

func (e memEntry) Type() fs.FileMode {
	if e.IsDir() {
		return fs.ModeDir
	}
	return 0
}

func (m memFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	names, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if n > 0 && len(names) > n {
		names = names[:n]
	}
	out := make([]fs.DirEntry, len(names))
	for i, e := range names {
		out[i] = memEntry(e)
	}
	return out, nil
}

func (memFS) Lstat(string) (fs.FileInfo, error)  { return nil, fs.ErrInvalid }
func (memFS) Open(string) (io.ReadCloser, error) { return nil, fs.ErrInvalid }

// clones is a memFS of n clones below the probed path, each holding .git
// and perDir-1 files: n + n*perDir entries in all.
func clones(n, perDir int) memFS {
	m := memFS{}
	for i := range n {
		d := "d" + strconv.Itoa(1000+i)
		m["."] = append(m["."], d+"/")
		for j := 1; j < perDir; j++ {
			m[d] = append(m[d], "f"+strconv.Itoa(j))
		}
		m[d] = append(m[d], ".git/")
	}
	return m
}

// TestTrustProbeStopsAtTheEntryLimit: at most MaxTrustProbeEntries directory
// entries are visited; a tree that reaches the limit is not counted, and the
// result is Unknown, never a small count.
func TestTrustProbeStopsAtTheEntryLimit(t *testing.T) {
	t.Parallel()
	if MaxTrustProbeEntries != 2000 {
		t.Fatalf("MaxTrustProbeEntries = %d, want 2000 (scan-engine.md §4.9)", MaxTrustProbeEntries)
	}
	// The probe takes absolute paths only; on Windows that has a drive.
	trusted, err := filepath.Abs("/trusted")
	if err != nil {
		t.Fatal(err)
	}
	probeMem := func(m memFS) (TrustProbe, *entryCountFS) {
		c := &entryCountFS{countingFS: &countingFS{inner: m, denied: map[string]bool{}}}
		open := func(string) (walkFS, func(), error) { return c, func() {}, nil }
		return probeTrustPath(context.Background(), ScopeUser, trusted, open), c
	}
	wide := memFS{".": nil}
	for i := range 5000 {
		wide["."] = append(wide["."], "f"+strconv.Itoa(i))
	}
	atLimit := clones(19, 100) // 1,919 entries
	for i := range 81 {
		atLimit["."] = append(atLimit["."], "f"+strconv.Itoa(i))
	}
	selfWithClones := clones(30, 1)
	selfWithClones["."] = append(selfWithClones["."], ".git/")
	selfOverLimit := clones(30, 100)
	selfOverLimit["."] = append(selfOverLimit["."], ".git/")
	cases := []struct {
		name string
		tree memFS
		want TrustProbe
		// visited is the number of entries handed to the probe.
		visited int
	}{
		{"30 clones of 100 entries", clones(30, 100), TrustProbe{Unknown: ReasonTreeTruncated}, 2000},
		{"one directory of 5,000 entries", wide, TrustProbe{Unknown: ReasonTreeTruncated}, 2000},
		{"exactly 2,000 entries", atLimit, TrustProbe{Unknown: ReasonTreeTruncated}, 2000},
		{"1,919 entries are counted exactly", clones(19, 100), TrustProbe{WorkTrees: 19}, 1919},
		{"work tree holding 30 clones", selfWithClones, TrustProbe{WorkTrees: 31, Self: true}, 61},
		{"work tree with children exceeding the budget", selfOverLimit, TrustProbe{Unknown: ReasonTreeTruncated}, 2000},
	}
	for _, tc := range cases {
		got, c := probeMem(tc.tree)
		if d := cmp.Diff(tc.want, got); d != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, d)
		}
		if c.entries != tc.visited || c.entries > MaxTrustProbeEntries {
			t.Errorf("%s: the probe visited %d entries, want %d", tc.name, c.entries, tc.visited)
		}
		if len(c.ops("open")) != 0 || len(c.ops("lstat")) != 0 {
			t.Errorf("%s: the probe did more than list: %v", tc.name, c.calls)
		}
	}
	// The same through the operating system: one directory of 2,001 files.
	var files []string
	for i := range 2001 {
		files = append(files, "f"+strconv.Itoa(i))
	}
	got, c, _ := probeCounted(t, ScopeUser, probeTree(t, files...))
	if got != (TrustProbe{Unknown: ReasonTreeTruncated}) || c.entries > MaxTrustProbeEntries || len(c.ops("open")) != 0 {
		t.Errorf("on disk: %+v after %d entries, opened %v", got, c.entries, c.ops("open"))
	}
}

// TestTrustProbeFollowsNoLink: a link placed in the probed directory is not
// entered, whatever it points to, and a trusted path that is itself a link is
// not probed (FR-1.20).
func TestTrustProbeFollowsNoLink(t *testing.T) {
	t.Parallel()
	outside := probeTree(t, "repo/.git/HEAD", ".git/HEAD")
	dir := probeTree(t, "real/.git/HEAD", "plain/file.txt")
	links := map[string]string{
		filepath.Join(dir, "to-repo"):          filepath.Join(outside, "repo"), // would count if entered
		filepath.Join(dir, "to-parent"):        outside,
		filepath.Join(dir, "inside"):           filepath.Join(dir, "real"),
		filepath.Join(dir, "plain", ".git"):    filepath.Join(outside, ".git"), // a link named .git is an entry of its directory
		filepath.Join(dir, "plain", "to-repo"): filepath.Join(outside, "repo"),
	}
	for name, target := range links {
		if err := os.Symlink(target, name); err != nil {
			t.Fatalf("symlink: %v", err)
		}
	}
	got, c, _ := probeCounted(t, ScopeUser, dir)
	if d := cmp.Diff(TrustProbe{WorkTrees: 2}, got); d != "" {
		t.Errorf("probe (-want +got):\n%s", d)
	}
	lists := c.ops("readdir")
	sort.Strings(lists)
	if d := cmp.Diff([]string{".", "plain", "real"}, lists); d != "" {
		t.Errorf("directories listed (-want +got): a link was entered\n%s", d)
	}

	linked := filepath.Join(t.TempDir(), "trusted-link")
	if err := os.Symlink(outside, linked); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	got, c, _ = probeCounted(t, ScopeUser, linked)
	if d := cmp.Diff(TrustProbe{Unknown: ReasonTreeTruncated}, got); d != "" {
		t.Errorf("probe of a link (-want +got):\n%s", d)
	}
	if len(c.calls) != 0 {
		t.Errorf("a trusted path that is a link was listed: %v", c.calls)
	}
}

// TestTrustProbeOnlyInUserScope: a --scope repo run performs no probe; the
// path is not even opened (FR-1.3).
func TestTrustProbeOnlyInUserScope(t *testing.T) {
	t.Parallel()
	dir := probeTree(t, "a/.git/HEAD", "b/.git/HEAD")
	for _, scope := range []Scope{ScopeRepo, "", "everything"} {
		got, c, opened := probeCounted(t, scope, dir)
		if d := cmp.Diff(TrustProbe{Unknown: ReasonScopeNotScanned}, got); d != "" {
			t.Errorf("scope %q (-want +got):\n%s", scope, d)
		}
		if opened != 0 || len(c.calls) != 0 {
			t.Errorf("scope %q: the probe opened the path %d times, calls %v", scope, opened, c.calls)
		}
	}
	if got := ProbeTrustPath(context.Background(), ScopeRepo, dir); got.Unknown != ReasonScopeNotScanned || got.WorkTrees != 0 {
		t.Errorf("ProbeTrustPath at scope repo = %+v", got)
	}
	for _, scope := range []Scope{ScopeUser, ScopeAll} {
		got, _, opened := probeCounted(t, scope, dir)
		if d := cmp.Diff(TrustProbe{WorkTrees: 2}, got); d != "" || opened != 1 {
			t.Errorf("scope %q: opened %d times (-want +got):\n%s", scope, opened, d)
		}
	}
}

// TestTrustProbeFailsClosed: a directory that cannot be listed, a relative
// path and a cancelled run give Unknown, never a count.
func TestTrustProbeFailsClosed(t *testing.T) {
	t.Parallel()
	dir := probeTree(t, "a/.git/HEAD", "b/.git/HEAD", "c/.git/HEAD")
	want := TrustProbe{Unknown: ReasonTreeTruncated}
	for _, denied := range []string{".", "b"} {
		got, _, _ := probeCounted(t, ScopeUser, dir, denied)
		if d := cmp.Diff(want, got); d != "" {
			t.Errorf("%q unreadable (-want +got):\n%s", denied, d)
		}
	}
	if d := cmp.Diff(want, ProbeTrustPath(context.Background(), ScopeUser, "relative/path")); d != "" {
		t.Errorf("relative path (-want +got):\n%s", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d := cmp.Diff(want, ProbeTrustPath(ctx, ScopeUser, dir)); d != "" {
		t.Errorf("cancelled (-want +got):\n%s", d)
	}
}
