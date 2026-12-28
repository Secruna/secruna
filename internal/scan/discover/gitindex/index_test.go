// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gitindex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git index checksum format, not a security primitive.
	"crypto/sha256"
	"encoding/binary"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var formats = []ObjectFormat{SHA1, SHA256} //nolint:gochecknoglobals // test table shared by tests and the fuzz seed.

// writeRepo creates root/.git with the synthesised index and config and
// returns root.
func writeRepo(t *testing.T, files Files) string {
	t.Helper()
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.Mkdir(gitDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), files.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	if files.Index != nil {
		if err := os.WriteFile(filepath.Join(gitDir, "index"), files.Index, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func paths(ix Index) []string {
	out := make([]string, 0, len(ix.Entries))
	for _, e := range ix.Entries {
		out = append(out, e.Path)
	}
	return out
}

// resum replaces the trailing checksum of an index with a correct one.
func resum(data []byte, format ObjectFormat) []byte {
	n := format.size()
	if len(data) < n {
		return data
	}
	out := slices.Clone(data)
	body := out[:len(out)-n]
	if format == SHA256 {
		s := sha256.Sum256(body)
		copy(out[len(out)-n:], s[:])
	} else {
		s := sha1.Sum(body) //nolint:gosec // G401: git index checksum.
		copy(out[len(out)-n:], s[:])
	}
	return out
}

// Criterion 1: versions 2, 3 and 4 with SHA-1 and SHA-256 round-trip.
func TestSynthesisedIndexRoundTrip(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("d/", 2100) + "long.json" // name length above 0xFFF
	tracked := []string{"src/pkg/b.go", ".mcp.json", "src/pkg/a.go", "a", "src/main.go", ".claude/settings.json", long}
	want := slices.Clone(tracked)
	slices.Sort(want)
	for _, format := range formats {
		for _, version := range []uint32{2, 3, 4} {
			t.Run(string(format)+"/v"+strconv.Itoa(int(version)), func(t *testing.T) {
				t.Parallel()
				files, err := Synthesize(Spec{Tracked: tracked, ObjectFormat: format, Version: version})
				if err != nil {
					t.Fatal(err)
				}
				ix := Load(context.Background(), writeRepo(t, files))
				if ix.State != StateRead || ix.Code != "" {
					t.Fatalf("state = %q code = %q reason = %q, want read", ix.State, ix.Code, ix.Reason)
				}
				if ix.Format != format || ix.Version != version {
					t.Errorf("format, version = %q, %d; want %q, %d", ix.Format, ix.Version, format, version)
				}
				if got := paths(ix); !slices.Equal(got, want) {
					t.Errorf("paths = %q, want %q", got, want)
				}
				for _, e := range ix.Entries {
					if e.Mode != 0o100644 || e.ObjectID != syntheticOID(format, e.Path) {
						t.Errorf("%s: mode %o oid %s", e.Path, e.Mode, e.ObjectID)
					}
				}
			})
		}
	}
}

// Criterion 2: indexes written by a real git (recorded once with git 2.39
// together with `git ls-files -s`) are read correctly.
func TestRealGitIndexes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		format  ObjectFormat
		version uint32
	}{
		{"r2", SHA1, 2},     // plain add + write-tree (TREE extension)
		{"r3", SHA1, 3},     // git add -N: intent-to-add, extended flags
		{"r4", SHA1, 4},     // update-index --index-version 4
		{"r256", SHA256, 2}, // init --object-format=sha256 + write-tree
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data, err := os.ReadFile(filepath.Join("testdata", "real", tc.name+".index"))
			if err != nil {
				t.Fatal(err)
			}
			want := readLsFiles(t, filepath.Join("testdata", "real", tc.name+".ls-files"))
			ix := Parse(context.Background(), data, tc.format)
			if ix.State != StateRead || ix.Version != tc.version {
				t.Fatalf("state %q version %d reason %q", ix.State, ix.Version, ix.Reason)
			}
			if !reflect.DeepEqual(ix.Entries, want) {
				t.Errorf("entries =\n%v\nwant\n%v", ix.Entries, want)
			}
			// The same bytes under the wrong object format do not verify.
			other := SHA256
			if tc.format == SHA256 {
				other = SHA1
			}
			if ix := Parse(context.Background(), data, other); ix.State != StateUnreadable {
				t.Errorf("wrong format: state %q, want unreadable", ix.State)
			}
		})
	}
}

func readLsFiles(t *testing.T, name string) []Entry {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []Entry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		meta, path, _ := strings.Cut(sc.Text(), "\t")
		f := strings.Fields(meta)
		mode, err := strconv.ParseUint(f[0], 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Entry{Path: path, ObjectID: f[1], Mode: uint32(mode)})
	}
	return out
}

// Criterion 3: a corrupted checksum yields git_index_unreadable and Unknown
// for every file of the unit.
func TestCorruptedChecksum(t *testing.T) {
	t.Parallel()
	for _, format := range formats {
		files, err := Synthesize(Spec{Tracked: []string{".mcp.json", "src/a.go"}, ObjectFormat: format})
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range []int{len(files.Index) - 1, 20} { // in the checksum, in the body
			bad := slices.Clone(files.Index)
			bad[at] ^= 0x01
			ix := Load(context.Background(), writeRepo(t, Files{Index: bad, Config: files.Config}))
			if ix.State != StateUnreadable || ix.Code != CodeUnreadable {
				t.Errorf("%s byte %d: state %q code %q, want unreadable", format, at, ix.State, ix.Code)
			}
			if ix.Entries != nil {
				t.Errorf("%s: entries of an unreadable index: %v", format, ix.Entries)
			}
			for _, p := range []string{".mcp.json", "src/a.go", "other"} {
				if got := ix.Tracked(p); got != TrackedUnknown {
					t.Errorf("%s: Tracked(%q) = %v, want Unknown", format, p, got)
				}
			}
		}
	}
}

// withoutHash zeroes the trailing checksum, as git writes it with
// index.skipHash=true.
func withoutHash(data []byte, format ObjectFormat) []byte {
	out := slices.Clone(data)
	clear(out[len(out)-format.size():])
	return out
}

// TestSkippedHash: an all-zero trailing checksum means that git did not
// compute one, so the index is read; everything else is still checked.
func TestSkippedHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, format := range formats {
		for _, version := range []uint32{2, 3, 4} {
			files, err := Synthesize(Spec{Tracked: []string{".mcp.json", "src/a.go"}, ObjectFormat: format, Version: version})
			if err != nil {
				t.Fatal(err)
			}
			data := withoutHash(files.Index, format)
			ix := Load(ctx, writeRepo(t, Files{Index: data, Config: files.Config}))
			if ix.State != StateRead || ix.Tracked("src/a.go") != TrackedTrue || ix.Tracked("b") != TrackedFalse {
				t.Errorf("%s v%d: state %q reason %q", format, version, ix.State, ix.Reason)
			}

			// One non-zero byte is a checksum again, and a wrong one.
			partial := slices.Clone(data)
			partial[len(partial)-1] = 1
			// Structural damage is found without the checksum.
			count := slices.Clone(data)
			binary.BigEndian.PutUint32(count[8:12], 3)
			cut := withoutHash(data[:len(data)-8], format)
			for name, bad := range map[string][]byte{"partial hash": partial, "entry count": count, "truncated": cut} {
				if ix := Parse(ctx, bad, format); ix.State != StateUnreadable || ix.Tracked(".mcp.json") != TrackedUnknown {
					t.Errorf("%s v%d %s: state %q", format, version, name, ix.State)
				}
			}

			// The wrong object format still fails closed, with and without entries.
			other := SHA256
			if format == SHA256 {
				other = SHA1
			}
			empty := withoutHash(encode(version, format, nil, nil), format)
			for name, wrong := range map[string][]byte{"entries": data, "no entries": empty} {
				if ix := Parse(ctx, wrong, other); ix.State != StateUnreadable {
					t.Errorf("%s v%d read as %s, %s: state %q", format, version, other, name, ix.State)
				}
			}
		}
	}
}

// Criterion 4: an index claiming 2^31 entries returns a diagnostic within
// 1 s and allocates less than 16 MiB. Not parallel: it reads the global
// allocation counter.
func TestHugeEntryCount(t *testing.T) {
	files, err := Synthesize(Spec{Tracked: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	claim := slices.Clone(files.Index)
	binary.BigEndian.PutUint32(claim[8:12], 1<<31)
	claim = resum(claim, SHA1)
	header := resum(append([]byte("DIRC\x00\x00\x00\x02\x80\x00\x00\x00"), make([]byte, 20)...), SHA1)
	for name, data := range map[string][]byte{"entries": claim, "header": header} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		ix := Parse(context.Background(), data, SHA1)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable {
			t.Errorf("%s: state %q code %q, want unreadable", name, ix.State, ix.Code)
		}
		if elapsed >= time.Second {
			t.Errorf("%s: took %v", name, elapsed)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc >= 16<<20 {
			t.Errorf("%s: allocated %d bytes", name, alloc)
		}
	}
}

// allocated returns the bytes allocated by f (TotalAlloc delta).
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// TestPathCaps: one path is at most maxPathBytes and the expanded paths of
// a version 4 index at most maxTotalPathBytes (NFR-1.3). Not parallel: it
// reads the global allocation counter.
func TestPathCaps(t *testing.T) {
	ctx := context.Background()
	atCap := strings.Repeat("p", maxPathBytes)
	for _, version := range []uint32{2, 3, 4} {
		ok := encode(version, SHA1, []synthEntry{{path: atCap}}, nil)
		if ix := Parse(ctx, ok, SHA1); ix.State != StateRead {
			t.Errorf("v%d path of %d bytes: state %q reason %q", version, maxPathBytes, ix.State, ix.Reason)
		}
		over := encode(version, SHA1, []synthEntry{{path: atCap + "q"}}, nil)
		if ix := Parse(ctx, over, SHA1); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
			t.Errorf("v%d path of %d bytes: state %q code %q", version, maxPathBytes+1, ix.State, ix.Code)
		}
	}
	// Version 4: a path that grows past the cap through prefix compression.
	grown := encode(4, SHA1, []synthEntry{{path: atCap[1:] + "a"}, {path: atCap + "b"}}, nil)
	if ix := Parse(ctx, grown, SHA1); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
		t.Errorf("v4 grown path: state %q code %q", ix.State, ix.Code)
	}

	// The paths of a version 2 or 3 index are never larger than the file, so
	// version 4 may not expand to more than the largest file either.
	if maxTotalPathBytes > MaxIndexBytes {
		t.Errorf("version 4 paths may expand to %d bytes, above the largest index file", maxTotalPathBytes)
	}

	// Version 4: 2-byte suffixes on a 32 KiB prefix expand about 170 KiB of
	// input to more than maxTotalPathBytes of paths; the reader stops at the
	// cap instead of holding them all.
	n := maxTotalPathBytes/maxPathBytes + 1
	entries := make([]synthEntry, n)
	prefix := atCap[:maxPathBytes-2]
	for i := range entries {
		entries[i] = synthEntry{path: prefix + string([]byte{byte(0x40 + i/64), byte(0x40 + i%64)})}
	}
	slices.SortFunc(entries, func(a, b synthEntry) int { return strings.Compare(a.path, b.path) })
	if ix := Parse(ctx, encode(4, SHA1, entries[:n-1], nil), SHA1); ix.State != StateRead {
		t.Errorf("v4 paths of %d bytes in total: state %q reason %q", maxTotalPathBytes, ix.State, ix.Reason)
	}
	bomb := encode(4, SHA1, entries, nil)
	runtime.GC()
	var ix Index
	start := time.Now()
	alloc := allocated(func() { ix = Parse(ctx, bomb, SHA1) })
	elapsed := time.Since(start)
	if ix.State != StateUnreadable || ix.Code != CodeUnreadable {
		t.Errorf("v4 path bomb of %d bytes: state %q code %q", len(bomb), ix.State, ix.Code)
	}
	if limit := uint64(maxTotalPathBytes + 16<<20); alloc > limit {
		t.Errorf("v4 path bomb: allocated %d bytes, limit %d", alloc, limit)
	}
	if elapsed >= 5*time.Second {
		t.Errorf("v4 path bomb: took %v", elapsed)
	}
}

// TestLargestIndexMemory: reading the most expensive index that is accepted (64
// MiB of version 4 entries whose prefix compression expands to about as many
// path bytes as allowed) allocates less than 300 MB in total, garbage included,
// so the live heap stays below that as well (NFR-1.3). Not parallel: it reads
// the global allocation counter.
func TestLargestIndexMemory(t *testing.T) {
	// An entry is 62 fixed bytes, the strip length, a suffix of four bytes and
	// a NUL. It is written here because encode is slow for a million entries.
	const count = (MaxIndexBytes - 1024) / (62 + 1 + 4 + 1)
	const pathLen = MaxIndexBytes / count
	fixed := make([]byte, 62)
	binary.BigEndian.PutUint32(fixed[24:], 0o100644)
	binary.BigEndian.PutUint16(fixed[60:], pathLen)
	data := make([]byte, 0, MaxIndexBytes)
	data = append(data, "DIRC\x00\x00\x00\x04"...)
	data = binary.BigEndian.AppendUint32(data, count)
	for i := range count {
		data = append(data, fixed...)
		if i == 0 {
			data = append(append(data, 0), strings.Repeat("p", pathLen-4)...)
		} else {
			data = append(data, 4)
		}
		data = append(data, 'a'+byte(i>>15), 'a'+byte(i>>10&31), 'a'+byte(i>>5&31), 'a'+byte(i&31), 0)
	}
	data = resum(append(data, make([]byte, sha1.Size)...), SHA1)
	root := writeRepo(t, Files{Index: data, Config: []byte("[core]\n")})
	runtime.GC()
	var ix Index
	alloc := allocated(func() { ix = Load(context.Background(), root) })
	if ix.State != StateRead || len(ix.Entries) != count {
		t.Fatalf("state %q reason %q entries %d, want %d", ix.State, ix.Reason, len(ix.Entries), count)
	}
	t.Logf("allocated %d bytes for an index of %d bytes", alloc, len(data))
	if alloc >= 300_000_000 {
		t.Errorf("allocated %d bytes for an index of %d bytes", alloc, len(data))
	}
}

// TestCancelled: a context that ends before or during the entries yields
// git_index_unreadable, never a partial path set.
func TestCancelled(t *testing.T) {
	t.Parallel()
	files, err := Synthesize(Spec{Tracked: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, ix := range map[string]Index{
		"load": Load(ctx, writeRepo(t, files)), "parse": Parse(ctx, files.Index, SHA1),
	} {
		if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Entries != nil || ix.Tracked("a") != TrackedUnknown {
			t.Errorf("%s: state %q code %q entries %d", name, ix.State, ix.Code, len(ix.Entries))
		}
	}
}

// TestSmallFileCaps: the .git file and commondir are read up to 4 KiB and the
// config up to 1 MiB; a larger file fails closed even if its first line is
// valid.
func TestSmallFileCaps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files, err := Synthesize(Spec{Tracked: []string{"x"}, ObjectFormat: SHA256})
	if err != nil {
		t.Fatal(err)
	}
	pad := func(s string, size int) string { return s + strings.Repeat("\n", size-len(s)) }

	// .git file with a valid gitdir: line.
	for size, want := range map[int]State{maxGitFileBytes: StateRead, maxGitFileBytes + 1: StateUnreadable} {
		store := writeRepo(t, files)
		wt := t.TempDir()
		mustWrite(t, filepath.Join(wt, ".git"), pad("gitdir: "+filepath.Join(store, ".git")+"\n", size))
		if ix := Load(ctx, wt); ix.State != want {
			t.Errorf(".git file of %d bytes: state %q code %q, want %q", size, ix.State, ix.Code, want)
		}
	}
	// commondir with a valid first line.
	for size, want := range map[int]State{maxGitFileBytes: StateRead, maxGitFileBytes + 1: StateUnreadable} {
		common := writeRepo(t, Files{Config: files.Config})
		wtGit := filepath.Join(common, ".git", "worktrees", "wt")
		if err := os.MkdirAll(wtGit, 0o750); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(wtGit, "commondir"), pad("../..\n", size))
		mustWrite(t, filepath.Join(wtGit, "index"), string(files.Index))
		wt := t.TempDir()
		mustWrite(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")
		if ix := Load(ctx, wt); ix.State != want {
			t.Errorf("commondir of %d bytes: state %q code %q, want %q", size, ix.State, ix.Code, want)
		}
	}
	// config naming sha256.
	for size, want := range map[int]State{maxConfigBytes: StateRead, maxConfigBytes + 1: StateUnreadable} {
		root := writeRepo(t, Files{Index: files.Index, Config: []byte(pad(string(files.Config), size))})
		if ix := Load(ctx, root); ix.State != want {
			t.Errorf("config of %d bytes: state %q code %q, want %q", size, ix.State, ix.Code, want)
		}
	}
}

func TestVersionsSignatureAndSize(t *testing.T) {
	t.Parallel()
	files, err := Synthesize(Spec{Tracked: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	withVersion := func(v uint32) []byte {
		d := slices.Clone(files.Index)
		binary.BigEndian.PutUint32(d[4:8], v)
		return resum(d, SHA1)
	}
	badSig := slices.Clone(files.Index)
	copy(badSig, "DIRX")
	for _, tc := range []struct {
		name string
		data []byte
		code Code
	}{
		{"v1", withVersion(1), CodeUnsupported},
		{"v5", withVersion(5), CodeUnsupported},
		{"signature", resum(badSig, SHA1), CodeUnreadable},
		{"empty", nil, CodeUnreadable},
		{"short", []byte("DIRC\x00\x00\x00\x02"), CodeUnreadable},
		{"truncated", resum(files.Index[:40], SHA1), CodeUnreadable},
		{"trailing garbage", resum(append(slices.Clone(files.Index), 1, 2, 3), SHA1), CodeUnreadable},
	} {
		ix := Parse(context.Background(), tc.data, SHA1)
		if ix.State != StateUnreadable || ix.Code != tc.code || ix.Tracked("a") != TrackedUnknown {
			t.Errorf("%s: state %q code %q, want unreadable %q", tc.name, ix.State, ix.Code, tc.code)
		}
	}

	// Larger than 64 MiB: git_index_unsupported (a sparse file, cheap to create).
	root := writeRepo(t, Files{Config: files.Config})
	f, err := os.Create(filepath.Join(root, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxIndexBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if ix := Load(context.Background(), root); ix.State != StateUnreadable || ix.Code != CodeUnsupported {
		t.Errorf("oversized: state %q code %q, want unreadable unsupported", ix.State, ix.Code)
	}
}

func TestParseSizeLimit(t *testing.T) {
	// An optional extension fills the index to the limit without many entries.
	// Reuse one buffer and skip the checksum as git's index.skipHash does.
	data := make([]byte, MaxIndexBytes+1)
	copy(data, "DIRC")
	binary.BigEndian.PutUint32(data[4:8], 2)
	copy(data[headerBytes:], "TEST")
	for _, format := range formats {
		for _, size := range []int{MaxIndexBytes, MaxIndexBytes + 1} {
			extensionSize := size - headerBytes - 8 - format.size()
			binary.BigEndian.PutUint32(data[headerBytes+4:], uint32(extensionSize)) //nolint:gosec // G115: between 0 and 64 MiB.
			ix := Parse(t.Context(), data[:size], format)
			if size == MaxIndexBytes {
				if ix.State != StateRead || ix.Code != "" || ix.Tracked("a") != TrackedFalse {
					t.Errorf("%s at limit: state %q code %q, want read", format, ix.State, ix.Code)
				}
			} else if ix.State != StateUnreadable || ix.Code != CodeUnsupported || ix.Entries != nil || ix.Tracked("a") != TrackedUnknown {
				t.Errorf("%s over limit: state %q code %q, want unreadable unsupported", format, ix.State, ix.Code)
			}
		}
	}
}

func TestNameLengthSentinel(t *testing.T) {
	t.Parallel()
	for _, format := range formats {
		for _, version := range []uint32{2, 3, 4} {
			for _, size := range []int{1, flagNameMask - 1, flagNameMask, flagNameMask + 1} {
				path := strings.Repeat("a", size)
				data := encode(version, format, []synthEntry{{path: path}}, nil)
				if ix := Parse(t.Context(), data, format); ix.State != StateRead || ix.Tracked(path) != TrackedTrue {
					t.Fatalf("%s v%d length %d: valid name rejected: %s", format, version, size, ix.Reason)
				}
				if size >= flagNameMask {
					continue
				}
				flagOffset := headerBytes + fixedEntryFields + format.size()
				binary.BigEndian.PutUint16(data[flagOffset:], flagNameMask)
				ix := Parse(t.Context(), resum(data, format), format)
				if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Entries != nil || ix.Tracked(path) != TrackedUnknown {
					t.Errorf("%s v%d length %d: state %q code %q, want unreadable", format, version, size, ix.State, ix.Code)
				}
			}
		}
	}
}

func TestGitDirectorySymlink(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                string
		file, absolute, chain, broken, loop bool
	}{
		{name: "relative directory"},
		{name: "absolute directory", absolute: true},
		{name: "relative gitdir file", file: true},
		{name: "absolute gitdir file", file: true, absolute: true},
		{name: "link chain", chain: true},
		{name: "dangling", broken: true},
		{name: "loop", loop: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			files, err := Synthesize(Spec{Tracked: []string{"a"}, ObjectFormat: SHA256})
			if err != nil {
				t.Fatal(err)
			}
			root := writeRepo(t, files)
			dotGit := filepath.Join(root, ".git")
			if err := os.Rename(dotGit, filepath.Join(root, "metadata")); err != nil {
				t.Fatal(err)
			}
			target := "metadata"
			if tc.file {
				target = "gitfile"
				mustWrite(t, filepath.Join(root, target), "gitdir: metadata\n")
			}
			if tc.chain {
				if err := os.Symlink(target, filepath.Join(root, "link")); err != nil {
					t.Fatal(err)
				}
				target = "link"
			}
			if tc.broken {
				target = "missing"
			}
			if tc.loop {
				target = ".git"
			}
			if tc.absolute {
				target = filepath.Join(root, target)
			}
			if err := os.Symlink(target, dotGit); err != nil {
				t.Fatal(err)
			}
			ix := Load(t.Context(), root)
			if tc.broken || tc.loop {
				if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Tracked("a") != TrackedUnknown {
					t.Errorf("state %q code %q, want unreadable", ix.State, ix.Code)
				}
				return
			}
			if ix.State != StateRead || ix.Format != SHA256 || ix.Tracked("a") != TrackedTrue || ix.Tracked("b") != TrackedFalse {
				t.Errorf("state %q format %q reason %q, want read sha256", ix.State, ix.Format, ix.Reason)
			}
		})
	}
}

// A relative commondir is resolved from the directory the .git link names, not
// from the work tree that holds the link.
func TestGitDirectorySymlinkToLinkedWorkTree(t *testing.T) {
	t.Parallel()
	files, err := Synthesize(Spec{Tracked: []string{"a"}, ObjectFormat: SHA256})
	if err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(writeRepo(t, files), ".git")
	linked := filepath.Join(common, "worktrees", "wt")
	if err := os.MkdirAll(linked, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(common, "index"), filepath.Join(linked, "index")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(linked, "commondir"), "../..\n")
	root := t.TempDir()
	if err := os.Symlink(linked, filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	ix := Load(t.Context(), root)
	if ix.State != StateRead || ix.Format != SHA256 || ix.Tracked("a") != TrackedTrue {
		t.Errorf("state %q format %q reason %q, want read sha256", ix.State, ix.Format, ix.Reason)
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()
	for _, format := range formats {
		for _, version := range []uint32{3, 4} {
			data := encode(version, format, []synthEntry{
				{path: "added.txt", intentToAdd: true},
				{path: "conflict.go", stage: 1},
				{path: "conflict.go", stage: 2},
				{path: "conflict.go", stage: 3},
				{path: "plain.go"},
				{path: "skipped.go", skipWorktree: true},
			}, nil)
			ix := Parse(context.Background(), data, format)
			if ix.State != StateRead {
				t.Fatalf("%s v%d: state %q reason %q", format, version, ix.State, ix.Reason)
			}
			want := []string{"added.txt", "conflict.go", "plain.go", "skipped.go"}
			if got := paths(ix); !slices.Equal(got, want) {
				t.Errorf("%s v%d: paths %q, want %q", format, version, got, want)
			}
		}
		// The extended flag is invalid in version 2.
		data := encode(2, format, []synthEntry{{path: "a", intentToAdd: true}}, nil)
		if ix := Parse(context.Background(), data, format); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
			t.Errorf("%s v2 extended: state %q code %q", format, ix.State, ix.Code)
		}
	}
}

// TestExtensions: an extension whose signature starts with A to Z is optional
// and skipped; any other one that the reader does not know is required to
// understand the index, so the index is git_index_unsupported.
func TestExtensions(t *testing.T) {
	t.Parallel()
	for sig, want := range map[string]Index{
		"TREE": {State: StateRead}, "ZZZZ": {State: StateRead}, "sdir": {State: StateRead},
		"abcd": {State: StateUnreadable, Code: CodeUnsupported},
		"1abc": {State: StateUnreadable, Code: CodeUnsupported},
		"Link": {State: StateRead},
	} {
		data := encode(2, SHA1, []synthEntry{{path: "a"}}, [][]byte{extension(sig, []byte("x"))})
		ix := Parse(context.Background(), data, SHA1)
		if ix.State != want.State || ix.Code != want.Code {
			t.Errorf("%s: state %q code %q, want %q %q", sig, ix.State, ix.Code, want.State, want.Code)
		}
		if tracked := ix.Tracked("a"); (tracked == TrackedTrue) != (want.State == StateRead) {
			t.Errorf("%s: Tracked = %v", sig, tracked)
		}
	}
}

// TestImpossiblePaths: git refuses to add a path that is absolute or has an
// empty, "." or ".." component, so an index holding one is malformed.
func TestImpossiblePaths(t *testing.T) {
	t.Parallel()
	for _, version := range []uint32{2, 3, 4} {
		for path, want := range map[string]State{
			"/etc/x": StateUnreadable, "../x": StateUnreadable, "a/../x": StateUnreadable, "a/..": StateUnreadable,
			"./x": StateUnreadable, "a/./x": StateUnreadable, "a//x": StateUnreadable, "a/": StateUnreadable,
			"..x/...": StateRead, ".x": StateRead, "a\\..\\x": StateRead, "\xff": StateRead,
		} {
			data := encode(version, SHA1, []synthEntry{{path: path}, {path: "z"}}, nil)
			ix := Parse(context.Background(), data, SHA1)
			if ix.State != want || (want == StateUnreadable && (ix.Code != CodeUnreadable || ix.Tracked("z") != TrackedUnknown)) {
				t.Errorf("v%d %q: state %q code %q, want %q", version, path, ix.State, ix.Code, want)
			}
		}
		if version < 3 {
			continue
		}
		data := encode(version, SHA1, []synthEntry{{path: "a/../b/", dir: true, skipWorktree: true}}, nil)
		if ix := Parse(context.Background(), data, SHA1); ix.State != StateUnreadable || ix.SparseDirs != nil {
			t.Errorf("v%d sparse directory: state %q", version, ix.State)
		}
	}
}

func TestTrackedThreeStates(t *testing.T) {
	t.Parallel()
	files, err := Synthesize(Spec{Tracked: []string{".mcp.json", "src/a.go"}})
	if err != nil {
		t.Fatal(err)
	}
	ix := Load(context.Background(), writeRepo(t, files))
	for path, want := range map[string]Tracked{
		".mcp.json": TrackedTrue, "src/a.go": TrackedTrue,
		"src/b.go": TrackedFalse, "src": TrackedFalse, ".MCP.json": TrackedFalse, "src\\a.go": TrackedFalse,
	} {
		if got := ix.Tracked(path); got != want {
			t.Errorf("Tracked(%q) = %v, want %v", path, got, want)
		}
	}
	if (Index{}).Tracked("a") != TrackedUnknown {
		t.Error("zero Index must be Unknown")
	}
}

func TestLocateGitDirAndAbsentIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sha256Files, err := Synthesize(Spec{Tracked: []string{"x"}, ObjectFormat: SHA256})
	if err != nil {
		t.Fatal(err)
	}

	// No .git at all, and a .git directory without an index: absent.
	if ix := Load(ctx, t.TempDir()); ix.State != StateAbsent || ix.Tracked("x") != TrackedUnknown {
		t.Errorf("no .git: state %q", ix.State)
	}
	if ix := Load(ctx, writeRepo(t, Files{Config: sha256Files.Config})); ix.State != StateAbsent || ix.Code != "" {
		t.Errorf("no index: state %q code %q", ix.State, ix.Code)
	}

	// A linked work tree: .git file -> gitdir with index, config in commondir.
	common := writeRepo(t, Files{Config: sha256Files.Config})
	wtGit := filepath.Join(common, ".git", "worktrees", "wt")
	if err := os.MkdirAll(wtGit, 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(wtGit, "commondir"), "../..\n")
	mustWrite(t, filepath.Join(wtGit, "index"), string(sha256Files.Index))
	wt := t.TempDir()
	mustWrite(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")
	if ix := Load(ctx, wt); ix.State != StateRead || ix.Format != SHA256 || ix.Tracked("x") != TrackedTrue {
		t.Errorf("worktree: state %q format %q reason %q", ix.State, ix.Format, ix.Reason)
	}

	// A relative gitdir: line (submodule layout).
	sub := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sub, "store", "m"), 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(sub, "store", "m", "config"), string(sha256Files.Config))
	mustWrite(t, filepath.Join(sub, "store", "m", "index"), string(sha256Files.Index))
	if err := os.Mkdir(filepath.Join(sub, "work"), 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(sub, "work", ".git"), "gitdir: ../store/m\n")
	if ix := Load(ctx, filepath.Join(sub, "work")); ix.State != StateRead || ix.Tracked("x") != TrackedTrue {
		t.Errorf("relative gitdir: state %q reason %q", ix.State, ix.Reason)
	}

	// Broken .git files and an unknown object format fail closed.
	for name, content := range map[string]string{
		"no gitdir line": "hello\n", "missing target": "gitdir: does/not/exist\n", "empty": "",
	} {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, ".git"), content)
		if ix := Load(ctx, dir); ix.State != StateUnreadable || ix.Code != CodeUnreadable {
			t.Errorf("%s: state %q code %q", name, ix.State, ix.Code)
		}
	}
	odd := writeRepo(t, Files{Index: sha256Files.Index, Config: []byte("[extensions]\n\tobjectFormat = sha512\n")})
	if ix := Load(ctx, odd); ix.State != StateUnreadable || ix.Code != CodeUnsupported {
		t.Errorf("sha512: state %q code %q", ix.State, ix.Code)
	}
	// A directory where the index should be.
	dirIndex := writeRepo(t, Files{Config: sha256Files.Config})
	if err := os.Mkdir(filepath.Join(dirIndex, ".git", "index"), 0o750); err != nil {
		t.Fatal(err)
	}
	if ix := Load(ctx, dirIndex); ix.State != StateUnreadable {
		t.Errorf("index directory: state %q", ix.State)
	}
}

func mustWrite(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestObjectFormatFromConfig(t *testing.T) {
	t.Parallel()
	for cfg, want := range map[string]ObjectFormat{
		"":                         SHA1,
		"[core]\n\tbare = false\n": SHA1,
		"[extensions]\n\tobjectformat = sha256\n":     SHA256,
		"[Extensions]\nObjectFormat=SHA256 # c\n":     SHA256,
		"[extensions]\n\tobjectformat = sha1\n":       SHA1,
		"[core]\nobjectformat = sha256\n":             SHA1, // wrong section
		"; c\n[extensions] objectformat = sha256\n":   SHA256,
		"[extensions]\n\tobjectformat = \"sha256\"\n": SHA256,
	} {
		got, ok := objectFormat([]byte(cfg))
		if !ok || got != want {
			t.Errorf("objectFormat(%q) = %q, %v; want %q", cfg, got, ok, want)
		}
	}
	if _, ok := objectFormat([]byte("[extensions]\nobjectformat = blake3\n")); ok {
		t.Error("unknown object format accepted")
	}
}

// git reads extensions.objectformat from the config file itself and does not
// follow includes for it, so an included value has no effect here either.
func TestObjectFormatIgnoresIncludes(t *testing.T) {
	t.Parallel()
	files, err := Synthesize(Spec{Tracked: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	files.Config = []byte("[include]\n\tpath = extra\n[includeIf \"gitdir:/\"]\n\tpath = extra\n")
	root := writeRepo(t, files)
	mustWrite(t, filepath.Join(root, ".git", "extra"), "[extensions]\n\tobjectformat = sha256\n")
	if ix := Load(context.Background(), root); ix.State != StateRead || ix.Format != SHA1 {
		t.Errorf("state %q format %q reason %q, want read sha1", ix.State, ix.Format, ix.Reason)
	}
}

func TestParseSpec(t *testing.T) {
	t.Parallel()
	got, err := ParseSpec([]byte("# git state\nversion: 4\nobject_format: sha256\ntracked:\n  - .mcp.json\n  - \"src/a b.go\"\n  - 'c.go'\nsparse_dirs: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := Spec{Tracked: []string{".mcp.json", "src/a b.go", "c.go"}, ObjectFormat: SHA256, Version: 4}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseSpec = %+v, want %+v", got, want)
	}
	got, err = ParseSpec([]byte("tracked: [a, b/c]\nversion: \"3\"\nsparse_dirs:\n  - vendor\n"))
	if err != nil {
		t.Fatal(err)
	}
	want = Spec{Tracked: []string{"a", "b/c"}, SparseDirs: []string{"vendor"}, Version: 3}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseSpec = %+v, want %+v", got, want)
	}
	for _, bad := range []string{
		"unknown: 1\n", "version: 5\n", "object_format: md5\n", "tracked: a\n", "  - orphan\n", "tracked:\n  - \n",
		"tracked: [a, a]\n",
		// YAML outside the subset is refused, not read as part of a path.
		"tracked:\n  - a # note\n", "tracked:\n  - \"a\n", "tracked:\n  - \"a\\tb\"\n", "tracked:\n  - &x a\n",
		"tracked: [\"a,b\"]\n", "tracked: [a, , b]\n", "tracked: [a, [b]]\n",
		"version: x\n", "version:\n", "tracked: [a]\ntracked: [b]\n", "version: 3\nversion: 4\n", "object_format:\n",
		// Paths that git never writes.
		"tracked: [/a]\n", "tracked: [../a]\n", "tracked: [./a]\n", "tracked: [a//b]\n", "tracked: [a/]\n",
		"version: 3\nsparse_dirs: [v/../w]\n", "version: 3\nsparse_dirs: [v, v/]\n",
	} {
		if _, err := ParseSpec([]byte(bad)); err == nil {
			t.Errorf("ParseSpec(%q) accepted", bad)
		}
	}
	if _, err := Synthesize(Spec{Tracked: []string{"a"}, SparseDirs: []string{"v"}, Version: 2}); err == nil {
		t.Error("sparse_dirs with version 2 accepted")
	}
}

// TestPackageNeitherExecutesNorConnects: git is never executed (FR-1.20);
// no file of this package imports a process or network package.
func TestPackageNeitherExecutesNorConnects(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files: %v", err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "os/exec" || p == "syscall" || p == "net" || strings.HasPrefix(p, "net/") || strings.HasPrefix(p, "golang.org/x/") {
				t.Errorf("%s imports %q", name, p)
			}
		}
	}
}

// FuzzGitConfig fuzzes the parsers of the small untrusted git files (NFR-1.3):
// extensions.objectformat from a config, and the first line of a .git file or
// commondir. No panic, bounded time, and only the two known formats.
func FuzzGitConfig(f *testing.F) {
	for _, seed := range []string{
		"", "[extensions]\n\tobjectformat = sha256\n", "[Extensions]\nObjectFormat=SHA256 # c\n",
		"; c\n[extensions] objectformat = sha256\n", "[extensions]\nobjectformat = blake3\n",
		"[\n]\n[extensions\n=\n", "gitdir: ../store/m\r\n", "\n\n", "[extensions]\nobjectformat\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxConfigBytes {
			return
		}
		start := time.Now()
		format, ok := objectFormat(data)
		line := firstLine(data)
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("%d bytes took %v", len(data), elapsed)
		}
		if ok != (format == SHA1 || format == SHA256) || (!ok && format != "") {
			t.Fatalf("objectFormat = %q, %v", format, ok)
		}
		if strings.Contains(line, "\n") || line != strings.TrimSpace(line) || len(line) > len(data) {
			t.Fatalf("firstLine returned %d bytes with a newline or outer space", len(line))
		}
	})
}

func FuzzGitIndex(f *testing.F) {
	for _, format := range formats {
		for _, version := range []uint32{2, 3, 4} {
			data := encode(version, format, []synthEntry{
				{path: "a/b", intentToAdd: version > 2}, {path: "a/c"}, {path: "d", stage: 2},
			}, [][]byte{extension("TREE", []byte("x"))})
			f.Add(data, format == SHA256, false, []byte(nil), uint8(0))
			f.Add(withoutHash(data, format), format == SHA256, false, []byte(nil), uint8(0))
			f.Add(data, format == SHA256, true, slices.Concat(ewah(3, 0), ewah(3, 1, 2)), uint8(2))
			f.Add(data, format == SHA256, true, ewahRun(), uint8(0))
		}
	}
	if names, err := filepath.Glob(filepath.Join("testdata", "real", "*.index")); err == nil {
		for _, name := range names {
			if data, err := os.ReadFile(name); err == nil {
				f.Add(data, strings.Contains(name, "256"), false, slices.Concat(ewah(1, 0), ewah(1)), uint8(0))
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, useSHA256, fixChecksum bool, bitmaps []byte, replacements uint8) {
		format := SHA1
		if useSHA256 {
			format = SHA256
		}
		if fixChecksum {
			data = resum(data, format) // reach the entry parser past the checksum
		}
		var ix Index
		start := time.Now()
		alloc := allocated(func() { ix = Parse(context.Background(), data, format) })
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("%d bytes took %v", len(data), elapsed)
		}
		// Bounded memory: a small multiple of the input for the entry table
		// and object ids, plus the expanded paths, which are capped per entry
		// and in total; 1 MiB of slack for the fuzzing runtime.
		pathBound := min(maxTotalPathBytes, (len(data)/minEntrySize(format)+1)*maxPathBytes)
		if limit := uint64(8*len(data)) + uint64(pathBound) + 1<<20; alloc > limit { //nolint:gosec // G115: lengths are non-negative.
			t.Fatalf("%d bytes allocated %d, limit %d", len(data), alloc, limit)
		}
		switch ix.State {
		case StateRead:
			if ix.Code != "" || len(ix.Entries) > len(data)/minEntrySize(format) {
				t.Fatalf("read with code %q and %d entries from %d bytes", ix.Code, len(ix.Entries), len(data))
			}
			total := 0
			for _, e := range ix.Entries {
				total += len(e.Path)
				if len(e.Path) > maxPathBytes || total > maxTotalPathBytes {
					t.Fatalf("path caps exceeded: %d, total %d", len(e.Path), total)
				}
			}
			for i, e := range ix.Entries {
				if i > 0 && ix.Entries[i-1].Path >= e.Path {
					t.Fatalf("entries not sorted and unique at %d", i)
				}
				if len(e.ObjectID) != 2*format.size() || ix.Tracked(e.Path) != TrackedTrue {
					t.Fatalf("entry %d inconsistent", i)
				}
			}
		case StateUnreadable:
			if ix.Code == "" || ix.Entries != nil || ix.Tracked("a/b") != TrackedUnknown {
				t.Fatalf("unreadable index leaks state: code %q", ix.Code)
			}
		case StateAbsent:
			t.Fatal("Parse never reports absent")
		default:
			t.Fatalf("unknown state %q", ix.State)
		}
		checkSplit(t, data, bitmaps, int(replacements), format)
	})
}
