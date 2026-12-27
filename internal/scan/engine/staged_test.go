// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format of the test repository.
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestStagedIndexRejectsMultiplePaths(t *testing.T) {
	_, err := Scan(t.Context(), Options{
		Staged: true, GitIndexFile: "alternate index", Paths: []string{"first", "second"},
	})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("multiple repositories with one index: %v, want ErrUsage", err)
	}
}

// testBlobID is the SHA-1 git object name of a blob.
func testBlobID(content string) string {
	h := sha1.New() //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(content)) + "\x00" + content))
	return hex.EncodeToString(h.Sum(nil))
}

// writeObject writes raw as the deflated loose object oid under gitDir.
func writeObject(t *testing.T, gitDir, oid, raw string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(gitDir, "objects", oid[:2])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, oid[2:]), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStagedAuxiliary uses a real loose object for the staged bytes, so that
// each refusal case fails for its own cause and not for a missing object.
func TestStagedAuxiliary(t *testing.T) {
	w, err := discover.NewWalker(discover.WalkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(t.TempDir(), ".git")
	const staged = "echo staged"
	stagedOID := testBlobID(staged)
	writeObject(t, gitDir, stagedOID, "blob "+strconv.Itoa(len(staged))+"\x00"+staged)
	corruptOID := testBlobID("echo corrupt")
	writeObject(t, gitDir, corruptOID, "blob 3\x00bad")
	u := discover.Unit{GitDir: gitDir}

	type tc struct {
		name, path, oid   string
		state             gitindex.State
		mode              uint32
		limit             int64
		working           []byte
		cancel, readError bool
		want              string
		ok                bool
		code              string
	}
	base := tc{path: "check.sh", oid: stagedOID, state: gitindex.StateRead, mode: 0o100644, limit: 100, working: []byte("echo working")}
	with := func(name string, change func(*tc)) tc {
		c := base
		c.name = name
		change(&c)
		return c
	}
	for _, c := range []tc{
		with("working differs uses loose object", func(c *tc) { c.want, c.ok = staged, true }),
		with("working matches without object", func(c *tc) {
			c.oid, c.want, c.ok = testBlobID("echo working"), "echo working", true
		}),
		with("empty working matches empty blob", func(c *tc) {
			c.oid, c.working, c.ok = testBlobID(""), []byte{}, true
		}),
		with("working read failure uses loose object", func(c *tc) { c.readError, c.want, c.ok = true, staged, true }),
		with("oversized working uses loose object", func(c *tc) {
			c.limit, c.working, c.want, c.ok = int64(len(staged)), []byte("echo working!"), staged, true
		}),
		// Oversized working bytes are not hashed as an empty blob.
		with("oversized working with empty staged blob", func(c *tc) { c.oid, c.limit, c.code = testBlobID(""), 5, "staged_object_packed" }),
		with("unavailable object", func(c *tc) { c.oid, c.code = testBlobID("echo missing"), "staged_object_packed" }),
		with("corrupt object", func(c *tc) { c.oid, c.code = corruptOID, "parse_error" }),
		with("absent index", func(c *tc) { c.state = gitindex.StateAbsent }),
		with("unreadable index", func(c *tc) { c.state = gitindex.StateUnreadable }),
		with("untracked", func(c *tc) { c.path = "other.sh" }),
		with("outside root", func(c *tc) { c.path = "../check.sh" }),
		with("staged symlink", func(c *tc) { c.mode = 0o120000 }),
		with("no budget", func(c *tc) { c.limit = 0 }),
		with("over budget", func(c *tc) { c.limit = 5 }),
		with("matching working over budget", func(c *tc) { c.limit, c.working = 5, []byte(staged) }),
		with("cancelled", func(c *tc) { c.cancel = true }),
	} {
		t.Run(c.name, func(t *testing.T) {
			idx := gitindex.Index{State: c.state, Format: gitindex.SHA1, Entries: []gitindex.Entry{{
				Path: "check.sh", Mode: c.mode, ObjectID: c.oid,
			}}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if c.cancel {
				cancel()
			}
			var refused refusals
			read := readStaged(ctx, w, u, idx, func(string, int64) ([]byte, error) {
				if c.readError {
					return nil, errors.New("read fault")
				}
				return c.working, nil
			}, &refused)
			data, err := read(c.path, c.limit)
			switch {
			case !c.ok && (err == nil || data != nil):
				t.Fatalf("unknown staged content was accepted: %q", data)
			case c.ok && (err != nil || string(data) != c.want):
				t.Fatalf("staged content = %q, %v; want %q", data, err, c.want)
			}
			if got := refused.codes[c.path]; got != c.code {
				t.Errorf("refusal code = %q, want %q", got, c.code)
			}
		})
	}
}

// TestStagedWalk: the index decides the candidates, whatever the working
// tree holds, and content that is not known is never an absent file.
func TestStagedWalk(t *testing.T) {
	gitDir := filepath.Join(t.TempDir(), ".git")
	writeObject(t, gitDir, testBlobID("{}"), "blob 2\x00{}")
	const (
		file   = 0o100644
		link   = 0o120000
		module = 0o160000
		read   = "read"
		unread = "unread"
		packed = "staged_object_packed"
	)
	entry := func(name string, mode uint32, content string) gitindex.Entry {
		return gitindex.Entry{Path: name, Mode: mode, ObjectID: testBlobID(content)}
	}
	disk := discover.WalkResult{Complete: true, FilesExamined: 9, Diagnostics: []discover.WalkDiagnostic{{Code: "permission_denied", Path: "closed"}}}
	for _, c := range []struct {
		name    string
		entries []gitindex.Entry
		sparse  []string
		path    string
		disk    []string
		want    map[string]string
		diags   []string
	}{
		{name: "loose", entries: []gitindex.Entry{entry("a.json", file, "{}")}, want: map[string]string{"a.json": read}},
		{name: "packed", entries: []gitindex.Entry{entry("a.json", file, "x")}, want: map[string]string{"a.json": packed}, diags: []string{"a.json"}},
		{name: "packed, working copy equal", entries: []gitindex.Entry{entry("a.json", file, "work")}, want: map[string]string{"a.json": read}},
		{name: "link", entries: []gitindex.Entry{entry("a.json", link, "{}")}, want: map[string]string{"a.json": unread}},
		{name: "name only", entries: []gitindex.Entry{entry("a.name", file, "x")}, want: map[string]string{"a.name": unread}},
		{name: "submodule", entries: []gitindex.Entry{entry("a.json", module, "{}")}, want: map[string]string{}},
		{name: "not indexed", disk: []string{"a.json"}, want: map[string]string{}},
		{name: "below sparse directory", sparse: []string{"s/"}, disk: []string{"s/a.json"}, want: map[string]string{"s/a.json": unread}},
		{name: "skipped directory", entries: []gitindex.Entry{entry("node_modules/a.json", file, "{}")}, want: map[string]string{}},
		{name: "scanned directory", path: "in", entries: []gitindex.Entry{entry("in/a.json", file, "{}"), entry("inner/a.json", file, "{}")}, want: map[string]string{"in/a.json": read}},
		{
			name:    "names no tree can hold",
			entries: []gitindex.Entry{entry("\xe9.json", file, "{}"), entry(`a\b.json`, file, "x"), entry("a\ufffd.json", file, "{}")},
			want:    map[string]string{"\xe9.json": read, `a\b.json`: packed, "a\ufffd.json": read},
			diags:   []string{`a\b.json`},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			slices.SortFunc(c.entries, func(a, b gitindex.Entry) int { return strings.Compare(a.Path, b.Path) })
			idx := gitindex.Index{State: gitindex.StateRead, Format: gitindex.SHA1, Entries: c.entries, SparseDirs: c.sparse}
			w, err := discover.NewWalker(discover.WalkConfig{Patterns: []discover.Pattern{{Path: "**/*.json"}, {Path: "*.name", NameOnly: true}}, Tracked: idx.Tracked})
			if err != nil {
				t.Fatal(err)
			}
			wr := disk
			for _, p := range c.disk {
				wr.Files = append(wr.Files, discover.File{Candidate: discover.Candidate{Path: p}, Content: []byte("work")})
			}
			got, err := stagedWalk(t.Context(), w, discover.Unit{GitDir: gitDir, Path: c.path}, idx, wr, func(string, int64) ([]byte, error) {
				return []byte("work"), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			states := map[string]string{}
			for _, f := range got.Files {
				switch {
				case f.Refused != "":
					states[f.Path] = f.Refused
				case f.Unread:
					states[f.Path] = unread
				case f.Content != nil:
					states[f.Path] = read
				}
			}
			if diff := cmp.Diff(c.want, states); diff != "" {
				t.Errorf("candidates (-want +got): %s", diff)
			}
			want := slices.Clone(disk.Diagnostics)
			for _, p := range c.diags {
				want = append(want, discover.WalkDiagnostic{Code: packed, Path: p})
			}
			if diff := cmp.Diff(want, got.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got): %s", diff)
			}
			if !got.Complete || got.FilesExamined == disk.FilesExamined {
				t.Errorf("complete=%v, %d files examined", got.Complete, got.FilesExamined)
			}
		})
	}
}

// TestStagedWalkDirectorySkippedOnDisk: an untracked file that makes the walk
// of the working tree skip a directory does not hide the staged files below it.
func TestStagedWalkDirectorySkippedOnDisk(t *testing.T) {
	for _, c := range []struct{ name, file, marker string }{
		{"virtual environment", "env/a.json", "env/pyvenv.cfg"},
		{"nested work tree", "nested/a.json", "nested/.git"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			gitDir := filepath.Join(dir, ".git")
			writeObject(t, gitDir, testBlobID("{}"), "blob 2\x00{}")
			for _, name := range []string{c.file, c.marker} {
				name = filepath.Join(dir, filepath.FromSlash(name))
				if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte("work"), 0o600)); err != nil {
					t.Fatal(err)
				}
			}
			idx := gitindex.Index{State: gitindex.StateRead, Format: gitindex.SHA1, Entries: []gitindex.Entry{{
				Path: c.file, Mode: 0o100644, ObjectID: testBlobID("{}"),
			}}}
			w, err := discover.NewWalker(discover.WalkConfig{Patterns: []discover.Pattern{{Path: "**/*.json"}}, Tracked: idx.Tracked})
			if err != nil {
				t.Fatal(err)
			}
			u := discover.Unit{Root: dir, GitDir: gitDir}
			disk, err := w.WalkWithLinks(t.Context(), u)
			if err != nil || len(disk.Files) != 0 {
				t.Fatalf("walk of the working tree = %+v, %v; want the directory skipped", disk.Files, err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			got, err := stagedWalk(t.Context(), w, u, idx, disk, workingRegular(root, readUnder(root)))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Files) != 1 || got.Files[0].Path != c.file || string(got.Files[0].Content) != "{}" {
				t.Errorf("candidates = %+v, want the staged content of %s", got.Files, c.file)
			}
		})
	}
}

// stagedIndex is the git index of one staged file with the given content. The
// synthesised index names its object after the path; the blob id takes its
// place and the checksum is renewed.
func stagedIndex(t *testing.T, name, content string) []byte {
	t.Helper()
	files, err := gitindex.Synthesize(gitindex.Spec{Tracked: []string{name}})
	if err != nil {
		t.Fatal(err)
	}
	oid, err := hex.DecodeString(testBlobID(content))
	if err != nil {
		t.Fatal(err)
	}
	pathSum := sha1.Sum([]byte(name)) //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	if bytes.Count(files.Index, pathSum[:]) != 1 {
		t.Fatal("the synthesised index does not name its object after the path")
	}
	body := bytes.Replace(files.Index[:len(files.Index)-sha1.Size], pathSum[:], oid, 1)
	sum := sha1.Sum(body) //nolint:gosec // G401: the index checksum is SHA-1 in SHA-1 repositories.
	return append(body, sum[:]...)
}

// TestScanStagedPackedNotAssessed: a scan maps a staged object that is not
// loose to not_assessed input_unparsed for the file, beside the
// staged_object_packed diagnostic. The working copy is clean, so a fallback
// to it would show as a clean rule; the loose object is the control.
func TestScanStagedPackedNotAssessed(t *testing.T) {
	const (
		name    = ".mcp.json"
		staged  = `{"mcpServers":{"acme":{"url":"http://mcp.example.com"}}}`
		working = `{"mcpServers":{"acme":{"url":"https://mcp.example.com"}}}`
	)
	index := stagedIndex(t, name, staged)
	for _, c := range []struct {
		name        string
		loose       bool
		findings    []string
		notAssessed []string
		diagnostics []string
	}{
		{name: "loose", loose: true, findings: []string{"SCN-504 .mcp.json"}},
		{name: "packed", notAssessed: []string{"SCN-504 .mcp.json input_unparsed"}, diagnostics: []string{"staged_object_packed warning .mcp.json"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo := writeRepo(t, map[string]string{name: working, ".git/index": string(index)})
			if c.loose {
				writeObject(t, filepath.Join(repo, ".git"), testBlobID(staged), "blob "+strconv.Itoa(len(staged))+"\x00"+staged)
			}
			res, err := Scan(t.Context(), Options{Paths: []string{repo}, Staged: true, Rules: []*rules.Rule{builtinRule(t, "SCN-504")}})
			if err != nil {
				t.Fatal(err)
			}
			var findings, notAssessed, diagnostics []string
			for _, f := range res.Findings {
				findings = append(findings, f.RuleID+" "+f.Location.Path)
			}
			for _, n := range res.NotAssessed {
				notAssessed = append(notAssessed, n.RuleID+" "+n.Path+" "+n.Reason)
			}
			for _, d := range res.Diagnostics {
				diagnostics = append(diagnostics, d.Code+" "+d.Class+" "+d.Path)
			}
			if diff := cmp.Diff(c.findings, findings); diff != "" {
				t.Errorf("findings (-want +got): %s", diff)
			}
			if diff := cmp.Diff(c.notAssessed, notAssessed); diff != "" {
				t.Errorf("not assessed (-want +got): %s", diff)
			}
			if diff := cmp.Diff(c.diagnostics, diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got): %s", diff)
			}
		})
	}
}

// TestStagedWalkFailsClosed: an index that cannot be walked whole is an
// error or an incomplete run, never a clean one.
func TestStagedWalkFailsClosed(t *testing.T) {
	w, err := discover.NewWalker(discover.WalkConfig{Patterns: []discover.Pattern{{Path: "**/*.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	none := func(string, int64) ([]byte, error) { return nil, errors.New("no working tree") }
	walk := func(ctx context.Context, names ...string) (discover.WalkResult, error) {
		idx := gitindex.Index{State: gitindex.StateRead, Format: gitindex.SHA1}
		for _, n := range names {
			idx.Entries = append(idx.Entries, gitindex.Entry{Path: n, Mode: 0o100644, ObjectID: testBlobID("{}")})
		}
		return stagedWalk(ctx, w, discover.Unit{GitDir: t.TempDir()}, idx, discover.WalkResult{Complete: true}, none)
	}
	for _, names := range [][]string{{"a", "a/b.json"}, {"../a.json"}, {"/a.json"}} {
		if _, err := walk(t.Context(), names...); !errors.Is(err, ErrUsage) {
			t.Errorf("index of %q: %v, want ErrUsage", names, err)
		}
	}
	deep, err := walk(t.Context(), strings.Repeat("d/", discover.MaxWalkDepth+1)+"a.json")
	if err != nil || deep.Complete || deep.NotAssessed == "" || deep.IncompleteReason == "" {
		t.Errorf("index deeper than the walk: %+v, %v", deep, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := walk(ctx, "a.json"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled walk: %v", err)
	}
}

// TestWorkingRegular: only a regular file is a working copy.
func TestWorkingRegular(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600), os.Mkdir(filepath.Join(dir, "dir"), 0o700)); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	read := workingRegular(root, func(string, int64) ([]byte, error) { return []byte("x"), nil })
	for name, ok := range map[string]bool{"file": true, "dir": false, "missing": false} {
		if _, err := read(name, 1); (err == nil) != ok {
			t.Errorf("%s: %v, want read=%v", name, err, ok)
		}
	}
}
