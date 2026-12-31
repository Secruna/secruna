// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name and index-checksum format, not a security primitive.
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/adler32"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

// The .mcp.json of the staged tests: only the staged version has an
// unencrypted remote server, which SCN-504 reports.
const (
	mcpHTTP  = `{"mcpServers":{"acme":{"url":"http://mcp.example.com"}}}`
	mcpHTTPS = `{"mcpServers":{"acme":{"url":"https://mcp.example.com"}}}`
)

// testSum is the object-name and index-checksum hash of a repository.
func testSum(format gitindex.ObjectFormat, data []byte) []byte {
	if format == gitindex.SHA256 {
		sum := sha256.Sum256(data)
		return sum[:]
	}
	sum := sha1.Sum(data) //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	return sum[:]
}

// testBlob returns the git object of a blob (header and content) and its
// SHA-1 object name.
func testBlob(content string) ([]byte, string) {
	return testBlobIn(gitindex.SHA1, content)
}

// testBlobIn is testBlob in a repository of the given object format.
func testBlobIn(format gitindex.ObjectFormat, content string) ([]byte, string) {
	obj := []byte("blob " + strconv.Itoa(len(content)) + "\x00" + content)
	return obj, hex.EncodeToString(testSum(format, obj))
}

func deflate(t testing.TB, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// stagedEntry is one index entry of a staged-test repository.
type stagedEntry struct {
	path   string
	staged string // the staged content; its blob id is the entry's object id
	mode   uint32 // 0 means 0o100644
	loose  bool   // write the staged content as a loose object
}

// stagedRepo writes a work tree with the given working-tree files, and a
// version 2 SHA-1 index of the entries with real object names, and returns
// its unit.
func stagedRepo(t *testing.T, work map[string]string, entries []stagedEntry) Unit {
	t.Helper()
	return stagedRepoIn(t, gitindex.SHA1, work, entries)
}

// stagedRepoIn is stagedRepo in a repository of the given object format.
func stagedRepoIn(t *testing.T, format gitindex.ObjectFormat, work map[string]string, entries []stagedEntry) Unit {
	t.Helper()
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	for name, content := range work {
		writeTestFile(t, filepath.Join(root, filepath.FromSlash(name)), []byte(content))
	}
	var b bytes.Buffer
	b.WriteString("DIRC")
	_ = binary.Write(&b, binary.BigEndian, uint32(2))
	_ = binary.Write(&b, binary.BigEndian, uint32(len(entries))) //nolint:gosec // G115: test sizes are small.
	for _, e := range entries {
		obj, oid := testBlobIn(format, e.staged)
		if e.loose {
			writeTestFile(t, filepath.Join(gitDir, "objects", oid[:2], oid[2:]), deflate(t, obj))
		}
		start := b.Len()
		b.Write(make([]byte, 24))
		mode := e.mode
		if mode == 0 {
			mode = 0o100644
		}
		_ = binary.Write(&b, binary.BigEndian, mode)
		b.Write(make([]byte, 12))
		raw, _ := hex.DecodeString(oid)
		b.Write(raw)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(e.path))) //nolint:gosec // G115: test sizes are small.
		b.WriteString(e.path)
		b.Write(make([]byte, start+((b.Len()-start+8)&^7)-b.Len()))
	}
	b.Write(testSum(format, b.Bytes()))
	writeTestFile(t, filepath.Join(gitDir, "index"), b.Bytes())
	if format == gitindex.SHA256 {
		writeTestFile(t, filepath.Join(gitDir, "config"), []byte("[extensions]\n\tobjectformat = sha256\n"))
	}
	return Unit{ID: "local/acme", Root: root, GitDir: gitDir}
}

func writeTestFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// walkStaged walks u with the built-in candidate table and the unit's index
// and applies --staged.
func walkStaged(t *testing.T, u Unit) (WalkResult, gitindex.Index) {
	t.Helper()
	ix := gitindex.Load(t.Context(), u.Root)
	w, err := NewWalker(WalkConfig{Tracked: ix.Tracked})
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.Walk(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	return w.Staged(t.Context(), u, ix, res), ix
}

// mcpFile returns the .mcp.json candidate of res.
func mcpFile(t *testing.T, res WalkResult) File {
	t.Helper()
	for _, f := range res.Files {
		if f.Path == ".mcp.json" {
			return f
		}
	}
	t.Fatalf("no candidate .mcp.json in %+v", res.Files)
	return File{}
}

// evalSCN504 runs SCN-504 over the .mcp.json candidate of res: a read file is
// modelled, one refused as staged_object_packed is unparsed, and any other
// state fails the test. That a scan maps the refusal the same way is tested
// in the engine package.
func evalSCN504(t *testing.T, res WalkResult) rules.Result {
	t.Helper()
	var cat rules.Catalogue
	rs, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	var r *rules.Rule
	for _, x := range rs {
		if x.ID == "SCN-504" {
			r = x
		}
	}
	if r == nil {
		t.Fatal("SCN-504 is not a built-in rule")
	}
	f := mcpFile(t, res)
	var u rules.Unit
	if f.Content == nil {
		if f.Refused != DiagStagedObjectPacked {
			t.Fatalf("no content and refused %q, want %s", f.Refused, DiagStagedObjectPacked)
		}
		u.Unparsed = []rules.UnparsedFile{{Path: f.Path, Kinds: []string{parse.KindMCPServer}}}
	} else {
		ui := parse.UnitInput{ID: "local/acme", OS: "linux", Mode: "staged"}
		fi := parse.FileInput{Path: f.Path, Client: f.Pattern.Client, Scope: model.ScopeProject, Format: f.Pattern.Format, Parsed: true, Data: f.Content}
		p := parse.ModelMCPServers(t.Context(), ui, fi, mcpid.Context{Workspace: "/work/acme"})
		u.Nodes, u.ID = p.Nodes, "local/acme"
	}
	return rules.EvaluateContext(t.Context(), r, u)
}

// Step 2 of scan-engine §2.8: when the working-tree file has the index
// object id, its content is used and no object is read (none exists here).
func TestStagedBlobIDMatch(t *testing.T) {
	t.Parallel()
	for name, work := range map[string]string{"plain": mcpHTTPS, "with BOM": "\xef\xbb\xbf" + mcpHTTPS} {
		u := stagedRepo(t, map[string]string{".mcp.json": work}, []stagedEntry{{path: ".mcp.json", staged: work}})
		res, _ := walkStaged(t, u)
		f := mcpFile(t, res)
		if string(f.Content) != mcpHTTPS || f.Refused != "" || len(res.Diagnostics) != 0 {
			t.Errorf("%s: content %q refused %q diagnostics %v", name, f.Content, f.Refused, res.Diagnostics)
		}
	}
}

// TestStagedLooseObjectScanned: with
// --staged, a file whose working-tree content differs from its staged loose
// object is scanned with the staged content, so a finding present only in
// the staged version is reported.
func TestStagedLooseObjectScanned(t *testing.T) {
	t.Parallel()
	u := stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP, loose: true}})

	// Control: the working tree has no finding.
	w, err := NewWalker(WalkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := w.Walk(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	if got := evalSCN504(t, plain); got.Outcome != rules.OutcomeNoMatch {
		t.Fatalf("working tree: outcome %v, want no match", got.Outcome)
	}

	res, _ := walkStaged(t, u)
	if f := mcpFile(t, res); string(f.Content) != mcpHTTP || f.Refused != "" {
		t.Fatalf("staged content %q refused %q", f.Content, f.Refused)
	}
	if got := evalSCN504(t, res); got.Outcome != rules.OutcomeMatch || len(got.Hits) != 1 {
		t.Errorf("staged: outcome %v hits %d, want one finding", got.Outcome, len(got.Hits))
	}
}

// TestStagedPackedObjectNotAssessed: an
// object that is not loose yields staged_object_packed, and the rule is not
// assessed (input_unparsed) for that file.
func TestStagedPackedObjectNotAssessed(t *testing.T) {
	t.Parallel()
	u := stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP}})
	res, _ := walkStaged(t, u)
	f := mcpFile(t, res)
	if f.Content != nil || f.Refused != DiagStagedObjectPacked {
		t.Errorf("content %q refused %q, want %s", f.Content, f.Refused, DiagStagedObjectPacked)
	}
	if diff := cmp.Diff([]WalkDiagnostic{{Code: DiagStagedObjectPacked, Path: ".mcp.json"}}, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
	got := evalSCN504(t, res)
	if diff := cmp.Diff([]rules.NotAssessed{{Path: ".mcp.json", Reason: "input_unparsed"}}, got.NotAssessed); got.Outcome != rules.OutcomeNotAssessed || len(got.Hits) != 0 || diff != "" {
		t.Errorf("outcome %v hits %d not assessed (-want +got):\n%s", got.Outcome, len(got.Hits), diff)
	}
}

// Untracked candidates are dropped (step 1); a corrupt loose object, an
// index entry that is not a regular file and an index that was not read
// never yield content (fail closed).
func TestStagedFailsClosed(t *testing.T) {
	t.Parallel()
	// An untracked candidate is no candidate.
	u := stagedRepo(t, map[string]string{".mcp.json": mcpHTTP}, nil)
	if res, _ := walkStaged(t, u); len(res.Files) != 0 || len(res.Diagnostics) != 0 {
		t.Errorf("untracked: files %+v diagnostics %v", res.Files, res.Diagnostics)
	}

	// A loose object whose content does not hash to its name.
	u = stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP}})
	_, oid := testBlob(mcpHTTP)
	other, _ := testBlob(mcpHTTPS)
	writeTestFile(t, filepath.Join(u.GitDir, "objects", oid[:2], oid[2:]), deflate(t, other))
	res, _ := walkStaged(t, u)
	if f := mcpFile(t, res); f.Content != nil || f.Refused != "parse_error" {
		t.Errorf("corrupt object: content %q refused %q, want parse_error", f.Content, f.Refused)
	}
	// Not zlib at all.
	writeTestFile(t, filepath.Join(u.GitDir, "objects", oid[:2], oid[2:]), []byte("not zlib"))
	res, _ = walkStaged(t, u)
	if f := mcpFile(t, res); f.Content != nil || f.Refused != "parse_error" {
		t.Errorf("not zlib: content %q refused %q, want parse_error", f.Content, f.Refused)
	}
	// A loose object that cannot be opened is a per-file failure, never the
	// unit-level git_index_unreadable.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		obj := filepath.Join(u.GitDir, "objects", oid[:2], oid[2:])
		if err := os.Chmod(obj, 0); err != nil {
			t.Fatal(err)
		}
		res, _ = walkStaged(t, u)
		if f := mcpFile(t, res); f.Content != nil || f.Refused != DiagPermissionDenied {
			t.Errorf("unopenable object: content %q refused %q, want %s", f.Content, f.Refused, DiagPermissionDenied)
		}
		if err := os.Chmod(obj, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// A symbolic link or a submodule in the index whose working-tree file is
	// regular, also when that file has the object id of the entry.
	for name, mode := range map[string]uint32{"symlink": 0o120000, "submodule": 0o160000} {
		for _, work := range []string{mcpHTTPS, mcpHTTP} {
			u = stagedRepo(t, map[string]string{".mcp.json": work}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP, mode: mode, loose: true}})
			res, _ = walkStaged(t, u)
			if f := mcpFile(t, res); f.Content != nil || !f.Unread {
				t.Errorf("%s entry: content %q unread %v", name, f.Content, f.Unread)
			}
		}
	}

	// An index that cannot be read: every candidate is listed unread.
	u = stagedRepo(t, map[string]string{".mcp.json": mcpHTTP}, nil)
	writeTestFile(t, filepath.Join(u.GitDir, "index"), []byte("DIRC broken"))
	res, ix := walkStaged(t, u)
	if f := mcpFile(t, res); ix.State != gitindex.StateUnreadable || f.Content != nil || !f.Unread {
		t.Errorf("unreadable index: state %q content %q unread %v", ix.State, f.Content, f.Unread)
	}
}

// The staged content passes the same checks as a working-tree file: size,
// binary and UTF-8, and a declared length above the limit is refused before
// it is inflated.
func TestStagedContentChecks(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ staged, want string }{
		"too large": {staged: string(bytes.Repeat([]byte(" "), 2048)), want: DiagFileTooLarge},
		"binary":    {staged: "{\x00}", want: DiagBinaryFile},
		"not utf-8": {staged: "{\xff}", want: DiagInvalidUTF8},
	} {
		u := stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: tc.staged, loose: true}})
		ix := gitindex.Load(t.Context(), u.Root)
		w, err := NewWalker(WalkConfig{Tracked: ix.Tracked, MaxFileBytes: 1024})
		if err != nil {
			t.Fatal(err)
		}
		walked, err := w.Walk(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		res := w.Staged(t.Context(), u, ix, walked)
		if f := mcpFile(t, res); f.Content != nil || f.Refused != tc.want {
			t.Errorf("%s: refused %q, want %s", name, f.Refused, tc.want)
		}
	}
}

// In a SHA-256 repository the working-tree content is used when its blob id
// matches, the loose object when it does not, and a missing object is packed.
func TestStagedSHA256(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		work          string
		loose         bool
		want, refused string
	}{
		"blob id match": {work: mcpHTTP, want: mcpHTTP},
		"loose object":  {work: mcpHTTPS, loose: true, want: mcpHTTP},
		"packed object": {work: mcpHTTPS, refused: DiagStagedObjectPacked},
	} {
		u := stagedRepoIn(t, gitindex.SHA256, map[string]string{".mcp.json": tc.work}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP, loose: tc.loose}})
		res, ix := walkStaged(t, u)
		if ix.Format != gitindex.SHA256 {
			t.Fatalf("%s: object format %q", name, ix.Format)
		}
		if f := mcpFile(t, res); string(f.Content) != tc.want || f.Refused != tc.refused {
			t.Errorf("%s: content %q refused %q, want %q %q", name, f.Content, f.Refused, tc.want, tc.refused)
		}
	}
}

// cancelledAfter is a context that reports cancellation after n checks.
type cancelledAfter struct {
	context.Context
	n int
}

func (c *cancelledAfter) Err() error {
	if c.n--; c.n < 0 {
		return context.Canceled
	}
	return nil
}

// Cancellation lists every candidate not yet handled as unread, without
// content, although its working-tree content is the staged one.
func TestStagedCancelled(t *testing.T) {
	t.Parallel()
	work := map[string]string{"a.json": "{}", "b.json": mcpHTTP}
	u := stagedRepo(t, work, []stagedEntry{{path: "a.json", staged: "{}"}, {path: "b.json", staged: mcpHTTP}})
	ix := gitindex.Load(t.Context(), u.Root)
	w, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "*.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	walked, err := w.Walk(t.Context(), u)
	if err != nil || len(walked.Files) != 2 {
		t.Fatalf("walk: files %+v err %v", walked.Files, err)
	}
	for handled := range 3 {
		res := w.Staged(&cancelledAfter{Context: t.Context(), n: handled}, u, ix, walked)
		if len(res.Files) != 2 {
			t.Fatalf("cancelled after %d: files %+v", handled, res.Files)
		}
		for i, f := range res.Files {
			if unread := i >= handled; f.Unread != unread || (f.Content == nil) != unread {
				t.Errorf("cancelled after %d: %s unread %v content %q", handled, f.Path, f.Unread, f.Content)
			}
		}
	}
}

// Diagnostics stay in walk order: those of the staged content take their
// place between those of the walk.
func TestStagedDiagnosticsInWalkOrder(t *testing.T) {
	t.Parallel()
	u := stagedRepo(t, nil, []stagedEntry{{path: "a/x.json", staged: "1"}, {path: "c.json", staged: "2"}, {path: "d.json", staged: "3", loose: true}})
	w, err := NewWalker(WalkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	file := func(p, refused string) File { return File{Candidate: Candidate{Path: p}, Refused: refused} }
	res := w.Staged(t.Context(), u, gitindex.Load(t.Context(), u.Root), WalkResult{
		Files: []File{file("a/x.json", ""), file("c.json", DiagBinaryFile), file("d.json", DiagFileTooLarge)},
		Diagnostics: []WalkDiagnostic{
			{Code: DiagPermissionDenied, Path: "a/y"},
			{Code: DiagSymlinkDirSkipped, Path: "b"},
			{Code: DiagBinaryFile, Path: "c.json"},
			{Code: DiagFileTooLarge, Path: "d.json"},
			{Code: DiagPermissionDenied, Path: "e"},
		},
	})
	want := []WalkDiagnostic{
		{Code: DiagStagedObjectPacked, Path: "a/x.json"},
		{Code: DiagPermissionDenied, Path: "a/y"},
		{Code: DiagSymlinkDirSkipped, Path: "b"},
		{Code: DiagStagedObjectPacked, Path: "c.json"},
		{Code: DiagPermissionDenied, Path: "e"},
	}
	if diff := cmp.Diff(want, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// A tracked link that the walk did not follow keeps its diagnostic with the
// target class; an untracked one is no candidate.
func TestStagedKeepsLinkDiagnostic(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		entries []stagedEntry
		want    []WalkDiagnostic
	}{
		"tracked":   {entries: []stagedEntry{{path: ".mcp.json", staged: "../mcp.json", mode: 0o120000}}, want: []WalkDiagnostic{{Code: DiagSymlinkOutsideRoot, Path: ".mcp.json", Detail: string(LinkOutside)}}},
		"untracked": {},
	} {
		u := stagedRepo(t, nil, tc.entries)
		w, err := NewWalker(WalkConfig{})
		if err != nil {
			t.Fatal(err)
		}
		link := File{Candidate: Candidate{Path: ".mcp.json", Symlink: true, LinkTarget: LinkOutside}, Refused: DiagSymlinkOutsideRoot}
		res := w.Staged(t.Context(), u, gitindex.Load(t.Context(), u.Root), WalkResult{
			Files:       []File{link},
			Diagnostics: []WalkDiagnostic{{Code: DiagSymlinkOutsideRoot, Path: ".mcp.json", Detail: string(LinkOutside)}},
		})
		if diff := cmp.Diff(tc.want, res.Diagnostics); diff != "" {
			t.Errorf("%s: diagnostics (-want +got):\n%s", name, diff)
		}
		if len(res.Files) != len(tc.entries) || (len(res.Files) == 1 && res.Files[0].Content != nil) {
			t.Errorf("%s: files %+v", name, res.Files)
		}
	}
}

// Only <git-dir>/objects is read: an object that is found only through
// objects/info/alternates, or whose common directory cannot be located, is
// staged_object_packed, never the working-tree content.
func TestStagedOtherObjectStores(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"alternates", "commondir"} {
		u := stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP}})
		obj, oid := testBlob(mcpHTTP)
		store := t.TempDir()
		writeTestFile(t, filepath.Join(store, "objects", oid[:2], oid[2:]), deflate(t, obj))
		ix := gitindex.Load(t.Context(), u.Root)
		if name == "alternates" {
			writeTestFile(t, filepath.Join(u.GitDir, "objects", "info", "alternates"), []byte(filepath.Join(store, "objects")+"\n"))
		} else {
			writeTestFile(t, filepath.Join(u.GitDir, "commondir"), []byte(filepath.Join(store, "missing")+"\n"))
		}
		w, err := NewWalker(WalkConfig{})
		if err != nil {
			t.Fatal(err)
		}
		walked, err := w.Walk(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		if f := mcpFile(t, w.Staged(t.Context(), u, ix, walked)); f.Content != nil || f.Refused != DiagStagedObjectPacked {
			t.Errorf("%s: content %q refused %q, want %s", name, f.Content, f.Refused, DiagStagedObjectPacked)
		}
	}
}

// What the walk found wrong with the working-tree file says nothing about the
// staged content: a packed object is reported as packed.
func TestStagedPackedReplacesWalkRefusal(t *testing.T) {
	t.Parallel()
	u := stagedRepo(t, map[string]string{".mcp.json": "{\x00}"}, []stagedEntry{{path: ".mcp.json", staged: mcpHTTP}})
	res, _ := walkStaged(t, u)
	if diff := cmp.Diff([]WalkDiagnostic{{Code: DiagStagedObjectPacked, Path: ".mcp.json"}}, res.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// A candidate tracked only through a sparse directory has no blob id, so it
// is listed unread and its working-tree content is not used.
func TestStagedBelowSparseDirectoryUnread(t *testing.T) {
	t.Parallel()
	u := stagedRepo(t, map[string]string{"dir/a.json": "{}"}, nil)
	files, err := gitindex.Synthesize(gitindex.Spec{SparseDirs: []string{"dir"}, Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(u.GitDir, "index"), files.Index)
	w, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "dir/*.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	walked, err := w.Walk(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	res := w.Staged(t.Context(), u, gitindex.Load(t.Context(), u.Root), walked)
	if len(res.Files) != 1 || !res.Files[0].Unread || res.Files[0].Content != nil {
		t.Errorf("files %+v, want one unread candidate", res.Files)
	}
}

// fixedHuffman is a zlib stream of data in one block of the fixed Huffman
// code without matches: 9 bits for a byte of 144 or more, the longest code of
// a literal.
func fixedHuffman(data []byte) []byte {
	out := []byte{0x78, 0x01}
	acc, n := uint64(0), 0
	put := func(v uint64, width int) { // least significant bit first
		acc |= v << n
		for n += width; n >= 8; n -= 8 {
			out = append(out, byte(acc&0xff))
			acc >>= 8
		}
	}
	put(1|1<<1, 3) // the last block, fixed code
	for _, b := range data {
		code, width := uint16(b)+0x30, 8
		if b >= 144 {
			code, width = uint16(b)-144+0x190, 9
		}
		put(uint64(bits.Reverse16(code)>>(16-width)), width)
	}
	put(0, 7) // end of block
	put(0, 7) // pad to a byte
	return binary.BigEndian.AppendUint32(out, adler32.Checksum(data))
}

// The compressed input of a loose object is bounded by what an encoder needs
// for the largest accepted object: incompressible content of exactly the limit
// is accepted however it was compressed, and a stream of empty blocks, which
// inflates to nothing, is not read to its end.
func TestLooseCompressedInputBound(t *testing.T) {
	t.Parallel()
	for _, limit := range []int64{0, 1, 100, 4096, 1 << 20} {
		content := make([]byte, limit)
		for i := range content {
			content[i] = byte(144 + (i*i+i/7)%112)
		}
		obj, oid := testBlob(string(content))
		streams := map[string][]byte{"fixed Huffman code": fixedHuffman(obj)}
		for _, level := range []int{zlib.NoCompression, zlib.BestSpeed, zlib.DefaultCompression, zlib.HuffmanOnly} {
			var b bytes.Buffer
			zw, err := zlib.NewWriterLevel(&b, level)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = zw.Write(obj)
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			streams["level "+strconv.Itoa(level)] = b.Bytes()
		}
		for name, stream := range streams {
			got, err := looseObject(bytes.NewReader(stream), gitindex.SHA1, oid, limit)
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("limit %d, %s: %d bytes, err %v", limit, name, len(got), err)
			}
		}

		empty := append([]byte{0x78, 0x01}, bytes.Repeat([]byte{0, 0, 0, 0xff, 0xff}, 1<<20)...)
		cr := &countingReader{r: bytes.NewReader(empty)}
		if _, err := looseObject(cr, gitindex.SHA1, oid, limit); !errors.Is(err, errLooseCorrupt) {
			t.Errorf("limit %d: empty blocks: err %v, want %v", limit, err, errLooseCorrupt)
		}
		if most := maxLooseCompressed(limit); cr.n > most {
			t.Errorf("limit %d: %d compressed bytes read, want at most %d", limit, cr.n, most)
		}
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// FuzzLooseObject: the loose-object reader never panics, never returns more
// than the limit, and never inflates more than the header bound plus the
// limit plus one byte or reads more than maxLooseCompressed, whatever the
// stream says (scan-engine §2.8 step 3).
func FuzzLooseObject(f *testing.F) {
	const limit = 4096
	for _, s := range []string{"", "blob 0\x00", "blob 3\x00abc", "blob 3\x00abcd", "tree 3\x00abc", "blob 99999999999999999999\x00", "blob 03\x00abc", "blob \x00", "blob 5000\x00"} {
		f.Add([]byte(s), true)
		f.Add([]byte(s), false)
	}
	f.Add(append([]byte("blob 3\x00"), make([]byte, 1<<20)...), true) // trailing bomb
	f.Fuzz(func(t *testing.T, data []byte, compress bool) {
		sum := sha1.Sum(data) //nolint:gosec // G401: git object names are SHA-1.
		oid := hex.EncodeToString(sum[:])
		// The inflated stream, as looseContent sees it.
		cr := &countingReader{r: bytes.NewReader(data)}
		var (
			out []byte
			err error
		)
		fuzzbound.Check(t, func() { out, err = looseContent(cr, gitindex.SHA1, oid, limit) })
		if cr.n > maxLooseHeader+limit+1 {
			t.Fatalf("read %d inflated bytes, bound %d", cr.n, maxLooseHeader+limit+1)
		}
		if err == nil && (len(out) > limit || !bytes.HasPrefix(data, []byte("blob "))) {
			t.Fatalf("accepted %d bytes from a %d-byte object", len(out), len(data))
		}
		if err != nil && out != nil {
			t.Fatal("content returned with an error")
		}
		// The compressed stream.
		in := data
		if compress {
			in = deflate(t, data)
		}
		cr = &countingReader{r: bytes.NewReader(in)}
		fuzzbound.Check(t, func() { out, err = looseObject(cr, gitindex.SHA1, oid, limit) })
		if err != nil && out != nil {
			t.Fatal("content of a compressed object returned with an error")
		}
		if cr.n > maxLooseCompressed(limit) {
			t.Fatalf("read %d compressed bytes, bound %d", cr.n, maxLooseCompressed(limit))
		}
		if err == nil && len(out) > limit {
			t.Fatalf("accepted %d bytes", len(out))
		}
		// A well-formed object within the limit is accepted.
		if nul := bytes.IndexByte(data, 0); compress && nul >= 0 && string(data[:nul]) == "blob "+strconv.Itoa(len(data)-nul-1) && len(data)-nul-1 <= limit && err != nil {
			t.Fatalf("well-formed object refused: %v", err)
		}
	})
}
