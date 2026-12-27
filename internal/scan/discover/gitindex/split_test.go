// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// ewah encodes an EWAH bitmap of n bits with the given bits set, as git's
// ewah_serialize writes it: one run-length word of literal words only.
func ewah(n int, set ...int) []byte {
	words := make([]uint64, (n+63)/64)
	for _, i := range set {
		words[i/64] |= 1 << (i % 64)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(n))           //nolint:gosec // G115: test sizes are small.
	out = binary.BigEndian.AppendUint32(out, uint32(len(words)+1)) //nolint:gosec // G115: test sizes are small.
	out = binary.BigEndian.AppendUint64(out, uint64(len(words))<<33)
	for _, w := range words {
		out = binary.BigEndian.AppendUint64(out, w)
	}
	return binary.BigEndian.AppendUint32(out, 0)
}

// ewahRun is a bitmap with bits 0 to 64 set in one run-length word: a run of
// one word of ones, then one literal word with bit 0 set.
func ewahRun() []byte {
	out := binary.BigEndian.AppendUint32(nil, 65)
	out = binary.BigEndian.AppendUint32(out, 2)
	out = binary.BigEndian.AppendUint64(out, 1<<33|1<<1|1)
	out = binary.BigEndian.AppendUint64(out, 1)
	return binary.BigEndian.AppendUint32(out, 0)
}

// splitFixture is a split index and its shared index.
type splitFixture struct {
	format   ObjectFormat
	version  uint32
	shared   []synthEntry
	split    []synthEntry
	del      []int
	replace  []int
	hash     []byte // link hash; nil means the shared index checksum
	trailing []byte // bytes after the bitmaps
}

// files returns the split index and the shared index with its file name.
func (s splitFixture) files() (index, shared []byte, name string) {
	shared = encode(s.version, s.format, s.shared, nil)
	hash := s.hash
	if hash == nil {
		hash = shared[len(shared)-s.format.size():]
	}
	data := slices.Concat(hash, ewah(len(s.shared), s.del...), ewah(len(s.shared), s.replace...), s.trailing)
	index = encode(s.version, s.format, s.split, [][]byte{extension("link", data)})
	return index, shared, "sharedindex." + hex.EncodeToString(hash)
}

// repo writes the split index and its shared index into root/.git.
func (s splitFixture) repo(t *testing.T) string {
	t.Helper()
	index, shared, name := s.files()
	cfg, err := Synthesize(Spec{ObjectFormat: s.format})
	if err != nil {
		t.Fatal(err)
	}
	root := writeRepo(t, Files{Index: index, Config: cfg.Config})
	mustWrite(t, filepath.Join(root, ".git", name), string(shared))
	return root
}

// TestSplitEqualsPlain (scan-engine §2.7 step 5): a split index with a shared index, a delete bitmap and a
// replace bitmap yields the same path set as the equivalent plain index.
func TestSplitEqualsPlain(t *testing.T) {
	t.Parallel()
	for _, format := range formats {
		for _, version := range []uint32{2, 3, 4} {
			fx := splitFixture{
				format: format, version: version,
				shared:  []synthEntry{{path: "a"}, {path: "b"}, {path: "c"}, {path: "x/.mcp.json"}},
				split:   []synthEntry{{path: ""}, {path: "d"}}, // replaces b, adds d
				del:     []int{2},                              // c
				replace: []int{1},                              // b
			}
			plain := Parse(context.Background(), encode(version, format, []synthEntry{{path: "a"}, {path: "b"}, {path: "d"}, {path: "x/.mcp.json"}}, nil), format)
			ix := Load(context.Background(), fx.repo(t))
			if ix.State != StateRead {
				t.Fatalf("%s v%d: state %q reason %q", format, version, ix.State, ix.Reason)
			}
			if diff := cmp.Diff(paths(plain), paths(ix)); diff != "" {
				t.Errorf("%s v%d: paths (-plain +split):\n%s", format, version, diff)
			}
			// The replaced entry keeps the shared path and takes the object
			// id of its replacement (written with an empty name).
			i := slices.IndexFunc(ix.Entries, func(e Entry) bool { return e.Path == "b" })
			if i < 0 || ix.Entries[i].ObjectID != syntheticOID(format, "") {
				t.Errorf("%s v%d: b not replaced: %+v", format, version, ix.Entries)
			}
			if ix.Tracked("c") != TrackedFalse || ix.Tracked("d") != TrackedTrue {
				t.Errorf("%s v%d: c %s d %s", format, version, ix.Tracked("c"), ix.Tracked("d"))
			}
		}
	}
}

// A link extension with the null hash names no shared index: the entries
// are those of the index itself, as in git.
func TestSplitNullHashIsPlain(t *testing.T) {
	t.Parallel()
	data := encode(2, SHA1, []synthEntry{{path: "a"}}, [][]byte{extension("link", make([]byte, 20))})
	ix := Parse(context.Background(), data, SHA1)
	if ix.State != StateRead || ix.Tracked("a") != TrackedTrue {
		t.Errorf("null link: state %q reason %q", ix.State, ix.Reason)
	}
}

// Every inconsistency of a split index fails closed with
// git_index_unreadable and git_tracked null.
func TestSplitFailsClosed(t *testing.T) {
	t.Parallel()
	base := func() splitFixture {
		return splitFixture{
			format: SHA1, version: 2,
			shared:  []synthEntry{{path: "a"}, {path: "b"}},
			split:   []synthEntry{{path: ""}},
			replace: []int{1},
		}
	}
	cases := map[string]func(*splitFixture){
		"hash does not match shared checksum": func(s *splitFixture) { s.hash = make([]byte, 20); s.hash[0] = 1 },
		"replace bit beyond shared entries":   func(s *splitFixture) { s.replace = []int{7} },
		"delete bit beyond shared entries":    func(s *splitFixture) { s.del = []int{2} },
		"entry both deleted and replaced":     func(s *splitFixture) { s.del = []int{1} },
		"replacement has a name":              func(s *splitFixture) { s.split = []synthEntry{{path: "b"}} },
		"more replace bits than entries":      func(s *splitFixture) { s.replace = []int{0, 1} },
		"added entry has no name":             func(s *splitFixture) { s.split = []synthEntry{{path: ""}, {path: ""}} },
		"garbage after the bitmaps":           func(s *splitFixture) { s.trailing = []byte{0} },
	}
	for name, mutate := range cases {
		fx := base()
		mutate(&fx)
		ix := Load(context.Background(), fx.repo(t))
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Tracked("a") != TrackedUnknown {
			t.Errorf("%s: state %q code %q", name, ix.State, ix.Code)
		}
	}

	// The shared index is missing.
	fx := base()
	root := fx.repo(t)
	_, _, name := fx.files()
	if err := os.Remove(filepath.Join(root, ".git", name)); err != nil {
		t.Fatal(err)
	}
	if ix := Load(context.Background(), root); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
		t.Errorf("missing shared index: state %q code %q", ix.State, ix.Code)
	}

	// The shared index is itself split.
	fx = base()
	inner, _, _ := fx.files()
	nested := splitFixture{format: SHA1, version: 2, split: []synthEntry{{path: "z"}}}
	index := encode(2, SHA1, nested.split, [][]byte{extension("link", slices.Concat(inner[len(inner)-20:], ewah(2), ewah(2)))})
	root = writeRepo(t, Files{Index: index, Config: []byte("[core]\n")})
	mustWrite(t, filepath.Join(root, ".git", "sharedindex."+hex.EncodeToString(inner[len(inner)-20:])), string(inner))
	if ix := Load(context.Background(), root); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
		t.Errorf("nested split: state %q code %q", ix.State, ix.Code)
	}

	// Parse has no git directory, so it cannot read a shared index.
	data, _, _ := base().files()
	if ix := Parse(context.Background(), data, SHA1); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
		t.Errorf("Parse of a split index: state %q code %q", ix.State, ix.Code)
	}
}

// An entry added by the split index for a path the shared index also holds
// is the newer one: it wins, as git's add_index_entry replaces the entry.
func TestSplitAdditionReplacesSharedPath(t *testing.T) {
	t.Parallel()
	base := []Entry{{Path: "a", ObjectID: "01", Mode: 0o100644}, {Path: "b", ObjectID: "02", Mode: 0o100644}}
	split := []Entry{{Path: "a", ObjectID: "03", Mode: 0o100755}}
	got, err := merge(base, split, make([]bool, 2), make([]bool, 2))
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{Path: "b", ObjectID: "02", Mode: 0o100644}, {Path: "a", ObjectID: "03", Mode: 0o100755}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("merge (-want +got):\n%s", diff)
	}
}

// git refuses to combine a split index with a sparse index ("cannot use
// split index with a sparse index"), so a replacement of or by a sparse
// directory entry is malformed, never a directory that reads as untracked.
func TestSplitSparseReplacementFailsClosed(t *testing.T) {
	t.Parallel()
	file, dir := synthEntry{path: "a"}, synthEntry{path: "dir/", dir: true, skipWorktree: true}
	for name, fx := range map[string]splitFixture{
		"directory replaces file": {shared: []synthEntry{file}, split: []synthEntry{{dir: true, skipWorktree: true}}, replace: []int{0}},
		"file replaces directory": {shared: []synthEntry{dir}, split: []synthEntry{{}}, replace: []int{0}},
		"directory replaced":      {shared: []synthEntry{dir}, split: []synthEntry{{dir: true, skipWorktree: true}}, replace: []int{0}},
		"skip-worktree clear":     {shared: []synthEntry{dir}, split: []synthEntry{{dir: true}}, replace: []int{0}},
		"added without a name":    {shared: []synthEntry{file}, split: []synthEntry{{dir: true, skipWorktree: true}}},
		"shared without a name":   {shared: []synthEntry{{dir: true, skipWorktree: true}}},
	} {
		fx.format, fx.version = SHA1, 3
		ix := Load(t.Context(), fx.repo(t))
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Tracked("dir/x") != TrackedUnknown {
			t.Errorf("%s: state %q code %q", name, ix.State, ix.Code)
		}
	}
}

// readEWAH expands run-length words and refuses a set bit at or beyond the
// number of shared entries, and truncated input.
func TestReadEWAH(t *testing.T) {
	t.Parallel()
	run := ewahRun()
	bits, used, err := readEWAH(run, 65)
	if err != nil || used != len(run) || len(bits) != 65 || slices.Contains(bits, false) {
		t.Errorf("run of ones: bits %v used %d err %v", bits, used, err)
	}
	if _, _, err := readEWAH(run, 64); err == nil {
		t.Error("bit 64 accepted with 64 entries")
	}
	for n := range len(run) {
		if _, _, err := readEWAH(run[:n], 65); err == nil {
			t.Errorf("truncated to %d bytes accepted", n)
		}
	}
	// A clear run longer than the bitmap is harmless.
	zeros := binary.BigEndian.AppendUint32(nil, 3)
	zeros = binary.BigEndian.AppendUint32(zeros, 1)
	zeros = binary.BigEndian.AppendUint64(zeros, 0xffffffff<<1)
	zeros = binary.BigEndian.AppendUint32(zeros, 0)
	if bits, _, err := readEWAH(zeros, 3); err != nil || slices.Contains(bits, true) {
		t.Errorf("clear run: bits %v err %v", bits, err)
	}
}

// checkSplit is the split-index part of FuzzGitIndex: shared is the shared
// index of a well-formed split index whose link extension holds bitmaps. The
// bitmap decoder stays within its input; a merge that succeeds has the shared
// entries that are not deleted and the added one, and any other is unreadable.
func checkSplit(t *testing.T, shared, bitmaps []byte, replacements int, format ObjectFormat) {
	t.Helper()
	for _, n := range []int{0, 1, 64, 1000} {
		set, used, err := readEWAH(bitmaps, n)
		if err == nil && (len(set) != n || used < 12 || used > len(bitmaps)) {
			t.Fatalf("bitmap over %d entries: %d bits from %d of %d bytes", n, len(set), used, len(bitmaps))
		}
	}

	if len(shared) < format.size() {
		return
	}
	const added = "zz/added"
	split := append(make([]synthEntry, replacements), synthEntry{path: added})
	link := slices.Concat(shared[len(shared)-format.size():], bitmaps)
	data := encode(2, format, split, [][]byte{extension("link", link)})
	ix := parse(t.Context(), data, format, func(string) ([]byte, error) { return shared, nil })
	if ix.State != StateRead {
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Entries != nil || ix.Tracked(added) != TrackedUnknown {
			t.Fatalf("split index: state %q code %q", ix.State, ix.Code)
		}
		return
	}
	if ix.Tracked(added) != TrackedTrue {
		t.Fatal("the added entry is not tracked")
	}
	if allZero(link[:format.size()]) {
		return // no shared index is named
	}
	base, bad := decode(t.Context(), shared, format)
	if bad.State != "" {
		t.Fatalf("read with a malformed shared index: %s", bad.Reason)
	}
	del, replaced := make([]bool, len(base.entries)), 0
	if len(bitmaps) > 0 {
		var used int
		del, used, _ = readEWAH(bitmaps, len(del))
		replace, _, _ := readEWAH(bitmaps[used:], len(del))
		for _, r := range replace {
			if r {
				replaced++
			}
		}
	}
	if replaced != replacements {
		t.Fatalf("read with %d replace bits and %d replacements", replaced, replacements)
	}
	for i, e := range base.entries {
		path := e.Path
		if strings.HasSuffix(path, "/") {
			path += "x" // a sparse directory tracks the paths below it
		}
		if !del[i] && ix.Tracked(path) != TrackedTrue {
			t.Fatalf("shared entry %d is neither deleted nor tracked", i)
		}
	}
}
