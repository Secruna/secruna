// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name and index-checksum format, not a security primitive.
	"encoding/binary"
	"encoding/hex"
	"io"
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
)

// The .mcp.json of the staged tests: only the staged version has an
// unencrypted remote server, which SCN-504 reports.
const (
	mcpHTTP  = `{"mcpServers":{"acme":{"url":"http://mcp.example.com"}}}`
	mcpHTTPS = `{"mcpServers":{"acme":{"url":"https://mcp.example.com"}}}`
)

// testBlob returns the git object of a blob (header and content) and its
// SHA-1 object name.
func testBlob(content string) ([]byte, string) {
	obj := []byte("blob " + strconv.Itoa(len(content)) + "\x00" + content)
	sum := sha1.Sum(obj) //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	return obj, hex.EncodeToString(sum[:])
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
		obj, oid := testBlob(e.staged)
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
	sum := sha1.Sum(b.Bytes()) //nolint:gosec // G401: the index checksum is SHA-1 here.
	b.Write(sum[:])
	writeTestFile(t, filepath.Join(gitDir, "index"), b.Bytes())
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

// evalSCN504 runs SCN-504 over the .mcp.json candidate of res as the engine
// would: a read file is modelled, a refused one is unparsed.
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

	// A symbolic link in the index whose working-tree file is regular.
	u = stagedRepo(t, map[string]string{".mcp.json": mcpHTTPS}, []stagedEntry{{path: ".mcp.json", staged: "target", mode: 0o120000, loose: true}})
	res, _ = walkStaged(t, u)
	if f := mcpFile(t, res); f.Content != nil || !f.Unread {
		t.Errorf("symlink entry: content %q unread %v", f.Content, f.Unread)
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
// limit plus one byte, whatever the stream says (scan-engine §2.8 step 3).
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
		out, err := looseContent(cr, gitindex.SHA1, oid, limit)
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
		out, err = looseObject(bytes.NewReader(in), gitindex.SHA1, oid, limit)
		if err == nil && len(out) > limit {
			t.Fatalf("accepted %d bytes", len(out))
		}
		// A well-formed object within the limit is accepted.
		if nul := bytes.IndexByte(data, 0); compress && nul >= 0 && string(data[:nul]) == "blob "+strconv.Itoa(len(data)-nul-1) && len(data)-nul-1 <= limit && err != nil {
			t.Fatalf("well-formed object refused: %v", err)
		}
	})
}
