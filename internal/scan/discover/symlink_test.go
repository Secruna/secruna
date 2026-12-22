// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// guardFS is the instrumented file system of the never-leaves-the-root
// property (FR-1.20, SEC-11). It wraps the os.Root access of the walk,
// records every call and resolves the path of every Open and ReadDir the way
// the operating system would (filepath.EvalSymlinks on the real path: done by
// the test, not by the code under test). An Open that would land outside the
// unit root, and a ReadDir through a link, is refused before it reaches the
// file system and is recorded as an escape.
type guardFS struct {
	inner   linkFS
	dir     string // real path of the unit root
	mu      sync.Mutex
	calls   []string // "op name"
	opened  []string // real paths reached by Open
	escapes []string // refused calls
}

func (g *guardFS) check(op, name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, op+" "+name)
	if op != "open" && op != "readdir" {
		return nil
	}
	full := filepath.Join(g.dir, filepath.FromSlash(name))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil || !insideDir(g.dir, resolved) || (op == "readdir" && resolved != full) {
		g.escapes = append(g.escapes, op+" "+name)
		return fmt.Errorf("guardFS: %s %s leaves the unit root", op, name)
	}
	if op == "open" {
		g.opened = append(g.opened, resolved)
	}
	return nil
}

func insideDir(dir, p string) bool {
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

func (g *guardFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	if err := g.check("readdir", name); err != nil {
		return nil, err
	}
	return g.inner.ReadDir(name, n)
}

func (g *guardFS) Lstat(name string) (fs.FileInfo, error) {
	_ = g.check("lstat", name)
	return g.inner.Lstat(name)
}

func (g *guardFS) Open(name string) (io.ReadCloser, error) {
	if err := g.check("open", name); err != nil {
		return nil, err
	}
	return g.inner.Open(name)
}

func (g *guardFS) Readlink(name string) (string, error) {
	_ = g.check("readlink", name)
	return g.inner.Readlink(name)
}

func (g *guardFS) Stat(name string) (fs.FileInfo, error) {
	_ = g.check("stat", name)
	return g.inner.Stat(name)
}

func (g *guardFS) ops(op string) []string {
	out := []string{}
	for _, s := range g.calls {
		if p, ok := strings.CutPrefix(s, op+" "); ok {
			out = append(out, p)
		}
	}
	return out
}

func newGuard(t *testing.T, dir string) *guardFS {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return &guardFS{inner: rootFS{root}, dir: dir}
}

// walkGuarded walks dir as a unit, links included, through a guardFS and
// asserts the property: nothing outside the unit root was opened, and no
// content of a file outside it was returned.
func walkGuarded(t *testing.T, cfg WalkConfig, dir string) (WalkResult, *guardFS) {
	t.Helper()
	w, err := NewWalker(cfg)
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	g := newGuard(t, dir)
	res, err := w.walkLinks(context.Background(), g, Unit{ID: "local/test", Root: dir})
	if len(g.escapes) != 0 {
		t.Errorf("accesses that leave the unit root: %v", g.escapes)
	}
	if err != nil {
		t.Fatalf("walkLinks: %v", err)
	}
	for _, p := range g.opened {
		if !insideDir(dir, p) {
			t.Errorf("opened %s, outside the unit root", p)
		}
	}
	for _, f := range res.Files {
		if bytes.Contains(f.Content, []byte("MARKER")) {
			t.Errorf("%s carries the content of a file outside the unit root", f.Path)
		}
		if f.Symlink != (f.LinkTarget != "") {
			t.Errorf("%s: Symlink = %v with link target %q", f.Path, f.Symlink, f.LinkTarget)
		}
	}
	return res, g
}

// linkFixture is testdata/fixtures/parse-bombs/symlinks/tree.json.
type linkFixture struct {
	Patterns []string          `json:"patterns"`
	Outside  map[string]string `json:"outside"`
	Files    map[string]string `json:"files"`
	Links    map[string]string `json:"links"`
}

// goldenFile is one candidate in expected.json.
type goldenFile struct {
	Path       string     `json:"path"`
	LinkTarget LinkTarget `json:"link_target,omitempty"`
	Refused    string     `json:"refused,omitempty"`
	Content    string     `json:"content,omitempty"`
}

type linkGolden struct {
	Diagnostics []WalkDiagnostic `json:"diagnostics"`
	Files       []goldenFile     `json:"files"`
}

func readJSON(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// buildLinkFixture creates the tree of fx: the unit in base/unit, the files
// that no walk may read beside it.
func buildLinkFixture(t *testing.T, fx linkFixture) string {
	t.Helper()
	base := tempRoot(t)
	unit := filepath.Join(base, "unit")
	mkdir(t, unit)
	makeRepo(t, filepath.Join(base, "sibling"), "")
	for _, k := range sortedKeys(fx.Outside) {
		writeFile(t, filepath.Join(base, filepath.FromSlash(k)), fx.Outside[k])
	}
	for _, k := range sortedKeys(fx.Files) {
		writeFile(t, filepath.Join(unit, filepath.FromSlash(k)), fx.Files[k])
	}
	for _, k := range sortedKeys(fx.Links) {
		link := filepath.Join(unit, filepath.FromSlash(k))
		mkdir(t, filepath.Dir(link))
		symlink(t, strings.ReplaceAll(fx.Links[k], "${BASE}", base), link)
	}
	return unit
}

func diagsAt(r WalkResult, p string) []WalkDiagnostic {
	out := []WalkDiagnostic{}
	for _, d := range r.Diagnostics {
		if d.Path == p {
			out = append(out, d)
		}
	}
	return out
}

func findFile(r WalkResult, p string) (File, bool) {
	for _, f := range r.Files {
		if f.Path == p {
			return f, true
		}
	}
	return File{}, false
}

// TestNeverLeavesRoot is the security test of the symbolic-link policy
// (scan-engine §2.5 step 9; FR-1.20, NFR-1.4, SEC-11): on the bomb tree of
// testdata/fixtures/parse-bombs/symlinks and on generated link topologies,
// the set of opened paths is always inside the unit root, each link yields
// the documented diagnostic and target class, a link to a file inside the
// unit is read at the link's path, and the walk terminates on link loops.
func TestNeverLeavesRoot(t *testing.T) {
	t.Parallel()
	const fixture = "../../../testdata/fixtures/parse-bombs/symlinks"
	var fx linkFixture
	var want linkGolden
	readJSON(t, filepath.Join(fixture, "tree.json"), &fx)
	readJSON(t, filepath.Join(fixture, "expected.json"), &want)
	table := []Pattern{}
	for _, p := range fx.Patterns {
		table = append(table, Pattern{Path: p, Client: "test", Scope: FindingProject, Format: "json"})
	}
	unit := buildLinkFixture(t, fx)
	res, g := walkGuarded(t, WalkConfig{Patterns: table}, unit)

	t.Run("golden", func(t *testing.T) {
		got := []goldenFile{}
		for _, f := range res.Files {
			got = append(got, goldenFile{Path: f.Path, LinkTarget: f.LinkTarget, Refused: f.Refused, Content: string(f.Content)})
		}
		eq(t, "diagnostics", res.Diagnostics, want.Diagnostics)
		eq(t, "files", got, want.Files)
	})

	// Bounded-work evidence only, not a wall-time assertion: the walk reads each real directory once
	// and never a directory behind a link (tree/up points to its parent).
	t.Run("terminates on the loops", func(t *testing.T) {
		eq(t, "directories read", g.ops("readdir"), []string{".", ".github", ".github/workflows", "conf", "loop", "sub", "tree"})
		if !res.Complete {
			t.Error("the walk is incomplete")
		}
	})

	const inside = "{\"inside\":true}\n"
	for _, tc := range []struct {
		name, link, code string
		class            LinkTarget
		content          string
	}{
		{"link to /etc/hostname", "etc-hostname.json", DiagSymlinkOutsideRoot, LinkAbsolute, ""},
		{"absolute link to the marker file", "abs-marker.json", DiagSymlinkOutsideRoot, LinkAbsolute, ""},
		{"link to ../outside/secret.json", "outside.json", DiagSymlinkOutsideRoot, LinkOutside, ""},
		{"link to a sibling unit", "sibling.json", DiagSymlinkOutsideRoot, LinkOutside, ""},
		{"dangling link", "dangling.json", DiagSymlinkOutsideRoot, LinkDangling, ""},
		{"link loop", "loop/a.json", DiagSymlinkOutsideRoot, LinkDangling, ""},
		{"link to itself", "self.json", DiagSymlinkOutsideRoot, LinkDangling, ""},
		{"link to /", "slash.json", DiagSymlinkOutsideRoot, LinkAbsolute, ""},
		{"link to / at a discovery location", ".github/workflows/all", DiagSymlinkOutsideRoot, LinkAbsolute, ""},
		{"link to a directory at a discovery location", ".github/workflows/shared", DiagSymlinkDirSkipped, "", ""},
		{"link to a directory elsewhere", "tree/up", "", "", ""},
		{"link that is no candidate", "notes.txt", DiagSymlinkOutsideRoot, LinkOutside, ""},
		{"link to a file inside the unit", "inside.json", "", LinkInside, inside},
		{"link to a link to a file inside the unit", "chain.json", "", LinkInside, inside},
		{"link through .. that stays inside the unit", "sub/up.json", "", LinkInside, inside},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantDiags := []WalkDiagnostic{}
			if tc.code != "" {
				wantDiags = append(wantDiags, WalkDiagnostic{Code: tc.code, Path: tc.link})
				if tc.code == DiagSymlinkOutsideRoot {
					wantDiags[0].Detail = string(tc.class)
				}
			}
			eq(t, "diagnostics", diagsAt(res, tc.link), wantDiags)
			f, found := findFile(res, tc.link)
			switch {
			case tc.class == LinkInside:
				if !found || !f.Symlink || f.LinkTarget != LinkInside || string(f.Content) != tc.content || f.Refused != "" {
					t.Errorf("file = %+v (found %v); want the target content at the link's path", f, found)
				}
				if f.Mode&fs.ModeSymlink == 0 || f.Size != int64(len(tc.content)) {
					t.Errorf("mode %v, size %d; want the link's mode and the target's size", f.Mode, f.Size)
				}
			case tc.class != "" && path.Ext(tc.link) == ".json":
				if !found || f.Content != nil || f.Refused != DiagSymlinkOutsideRoot || f.LinkTarget != tc.class {
					t.Errorf("file = %+v (found %v); want it refused with class %s", f, found, tc.class)
				}
			case found:
				t.Errorf("file = %+v; want no candidate", f)
			}
			t.Logf("%s -> %s: diagnostics %v, link target %q, %d bytes read", tc.link, fx.Links[tc.link], diagsAt(res, tc.link), f.LinkTarget, len(f.Content))
		})
	}

	// The instrument itself: it refuses, and records, exactly the accesses
	// the walk must never make.
	t.Run("the instrumented file system catches an escape", func(t *testing.T) {
		probe := newGuard(t, unit)
		for _, name := range []string{"outside.json", "abs-marker.json", "sibling.json", "self.json"} {
			if f, err := probe.Open(name); err == nil {
				_ = f.Close()
				t.Errorf("Open(%s) passed the guard", name)
			}
		}
		if _, err := probe.ReadDir("tree/up", -1); err == nil {
			t.Error("ReadDir through a link passed the guard")
		}
		f, err := probe.Open("inside.json")
		if err != nil {
			t.Fatalf("Open(inside.json): %v", err)
		}
		_ = f.Close()
		eq(t, "escapes", probe.escapes, []string{"open outside.json", "open abs-marker.json", "open sibling.json", "open self.json", "readdir tree/up"})
		eq(t, "opened", probe.opened, []string{filepath.Join(unit, "conf", "real.json")})
	})

	t.Run("non-candidate links are classified without reading content", func(t *testing.T) {
		for _, tc := range []struct {
			name, target string
			class        LinkTarget
		}{
			{"absolute file", "/etc/hostname", LinkAbsolute},
			{"outside file", "../outside/secret.json", LinkOutside},
			{"sibling unit", "../sibling/.mcp.json", LinkOutside},
			{"dangling", "missing.json", LinkDangling},
			{"loop", "notes.txt", LinkDangling},
			{"absolute directory", "/", LinkAbsolute},
			{"inside file", "plain.json", LinkInside},
			{"inside directory", ".", LinkDirectory},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := buildLinkFixture(t, linkFixture{
					Outside: map[string]string{"outside/secret.json": "MARKER", "sibling/.mcp.json": "MARKER"},
					Files:   map[string]string{"plain.json": "{}"},
					Links:   map[string]string{"notes.txt": tc.target},
				})
				// An empty candidate table must not disable link diagnostics.
				r, guard := walkGuarded(t, WalkConfig{Patterns: []Pattern{}}, dir)
				want := []WalkDiagnostic{}
				if tc.class != LinkInside && tc.class != LinkDirectory {
					want = append(want, WalkDiagnostic{Code: DiagSymlinkOutsideRoot, Path: "notes.txt", Detail: string(tc.class)})
				}
				eq(t, "diagnostics", diagsAt(r, "notes.txt"), want)
				eq(t, "opened paths", guard.ops("open"), []string{})
				eq(t, "candidates", r.Files, []File{})
			})
		}
	})

	t.Run("generated link topologies", func(t *testing.T) {
		for seed := range uint64(100) {
			checkTopology(t, seed)
		}
	})

	t.Run("generated long chains", func(t *testing.T) {
		for length := 128; length < 132; length++ {
			dir := tempRoot(t)
			writeFile(t, filepath.Join(dir, "target.json"), "{}")
			target := "target.json"
			for i := range length {
				name := fmt.Sprintf("chain%d.json", i)
				symlink(t, target, filepath.Join(dir, name))
				target = name
			}
			r, _ := walkGuarded(t, WalkConfig{Patterns: []Pattern{{Path: "*.json"}}}, dir)
			f, ok := findFile(r, target)
			if !ok || f.Refused != DiagSymlinkOutsideRoot || f.Content != nil {
				t.Fatalf("chain of %d links: got %+v, found %v; want refusal", length, f, ok)
			}
			eq(t, "long chain diagnostic", diagsAt(r, target), []WalkDiagnostic{
				{Code: DiagSymlinkOutsideRoot, Path: target, Detail: string(LinkDangling)},
			})
		}
	})
}

// genLink is a generated link with the outcome the policy must give it.
type genLink struct {
	path    string
	class   LinkTarget // LinkInside is read, LinkDirectory is silent, the rest is refused
	content string     // of the target, when class is LinkInside
	hops    int        // links on the way to the target
}

// checkTopology generates inside, directory, absolute, outside, sibling,
// dangling, loop, out-and-back and chained links, including directory links
// in target paths and at discovery locations.
func checkTopology(t *testing.T, seed uint64) {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, 26)) //nolint:gosec // G404: deterministic test input, not a secret
	base := tempRoot(t)
	unit := filepath.Join(base, "unit")
	mkdir(t, unit)
	writeFile(t, filepath.Join(base, "outside", "secret.json"), "MARKER: outside\n")
	writeFile(t, filepath.Join(base, "sibling", ".mcp.json"), "MARKER: sibling\n")
	dirs := []string{"."}
	for i := range 1 + r.IntN(4) {
		d := path.Join(dirs[r.IntN(len(dirs))], fmt.Sprintf("d%d", i))
		mkdir(t, filepath.Join(unit, filepath.FromSlash(d)))
		dirs = append(dirs, d)
	}
	files := []string{}
	for i := range 1 + r.IntN(4) {
		f := path.Join(dirs[r.IntN(len(dirs))], fmt.Sprintf("f%d.json", i))
		writeFile(t, filepath.Join(unit, filepath.FromSlash(f)), "{\"file\":\""+f+"\"}\n")
		files = append(files, f)
	}
	links := []genLink{}
	for i := range 3 + r.IntN(8) {
		dir := dirs[r.IntN(len(dirs))]
		l := genLink{path: path.Join(dir, fmt.Sprintf("l%d.json", i)), hops: 1}
		rel := func(target string) string { // target as seen from the link's directory
			s, err := filepath.Rel(filepath.FromSlash(dir), filepath.FromSlash(target))
			if err != nil {
				t.Fatalf("seed %d: Rel: %v", seed, err)
			}
			return s
		}
		file := files[r.IntN(len(files))]
		var target string
		switch kind := r.IntN(10); {
		case kind == 0:
			target, l.class, l.content = rel(file), LinkInside, "{\"file\":\""+file+"\"}\n"
		case kind == 1:
			target, l.class = rel(dirs[r.IntN(len(dirs))]), LinkDirectory
		case kind == 2:
			target, l.class = filepath.Join(base, "outside", "secret.json"), LinkAbsolute
		case kind == 3:
			target, l.class = "/", LinkAbsolute
		case kind == 4:
			target, l.class = rel("../outside/secret.json"), LinkOutside
		case kind == 5:
			target, l.class = rel("../sibling/.mcp.json"), LinkOutside
		case kind == 6:
			target, l.class = rel("../unit/"+file), LinkOutside // leaves the root and comes back
		case kind == 7:
			target, l.class = path.Base(l.path), LinkDangling // a loop cannot be resolved
		case kind == 8 && len(links) > 0:
			// A link to a link has the outcome of its target; an absolute
			// target behind a relative link is a path that leaves the root.
			prev := links[r.IntN(len(links))]
			if prev.hops < 8 {
				target, l.class, l.content, l.hops = rel(prev.path), prev.class, prev.content, prev.hops+1
				if l.class == LinkAbsolute {
					l.class = LinkOutside
				}
				break
			}
			fallthrough
		default:
			target, l.class = "missing.json", LinkDangling
		}
		symlink(t, target, filepath.Join(unit, filepath.FromSlash(l.path)))
		links = append(links, l)
	}
	file := files[r.IntN(len(files))]
	symlink(t, path.Dir(file), filepath.Join(unit, "dlink.json"))
	symlink(t, "dlink.json/"+path.Base(file), filepath.Join(unit, "via.json"))
	symlink(t, "../outside", filepath.Join(unit, "outside-dir.json"))
	symlink(t, "outside-dir.json/secret.json", filepath.Join(unit, "via-outside.json"))
	symlink(t, dirs[r.IntN(len(dirs))], filepath.Join(unit, "discovery"))
	links = append(links,
		genLink{path: "dlink.json", class: LinkDirectory},
		genLink{path: "via.json", class: LinkInside, content: "{\"file\":\"" + file + "\"}\n"},
		genLink{path: "outside-dir.json", class: LinkOutside},
		genLink{path: "via-outside.json", class: LinkOutside},
	)

	res, g := walkGuarded(t, WalkConfig{Patterns: []Pattern{
		{Path: "**/*.json", Client: "test", Scope: FindingProject, Format: "json"},
		{Path: "discovery/*.json", Client: "test", Scope: FindingProject, Format: "json"},
	}}, unit)
	if got := len(g.ops("readdir")); got != len(dirs) {
		t.Errorf("seed %d: %d directories read, want the %d real directories", seed, got, len(dirs))
	}
	wantDiags, gotDiags := map[string]string{}, map[string]string{}
	for _, l := range links {
		f, found := findFile(res, l.path)
		switch l.class {
		case LinkInside:
			if !found || f.LinkTarget != LinkInside || string(f.Content) != l.content {
				t.Errorf("seed %d: %s = %+v (found %v); want the content of its target", seed, l.path, f, found)
			}
		case LinkDirectory:
			if found {
				t.Errorf("seed %d: %s is a link to a directory and is a candidate: %+v", seed, l.path, f)
			}
		case LinkOutside, LinkAbsolute, LinkDangling:
			wantDiags[l.path] = string(l.class)
			if !found || f.Content != nil || f.Refused != DiagSymlinkOutsideRoot || f.LinkTarget != l.class {
				t.Errorf("seed %d: %s = %+v (found %v); want it refused with class %s", seed, l.path, f, found, l.class)
			}
		}
	}
	for _, d := range res.Diagnostics {
		gotDiags[d.Path] = d.Code + " " + d.Detail
	}
	for p, class := range wantDiags {
		wantDiags[p] = DiagSymlinkOutsideRoot + " " + class
	}
	wantDiags["discovery"] = DiagSymlinkDirSkipped + " "
	eq(t, fmt.Sprintf("seed %d: diagnostics", seed), gotDiags, wantDiags)
	if len(res.Diagnostics) != len(wantDiags) {
		t.Errorf("seed %d: %d diagnostics for %d refused links", seed, len(res.Diagnostics), len(wantDiags))
	}
}

// A walk limit does not hide the links of the directories already read, a
// partly read directory yields none, and walk.exclude_paths covers links.
func TestWalkLinksLimitsAndExclusions(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "a", "real.json"), "{}")
	symlink(t, "missing", filepath.Join(dir, "a", "x.json"))
	mkdir(t, filepath.Join(dir, "skipped"))
	symlink(t, "missing", filepath.Join(dir, "skipped", "x.json"))
	mkdir(t, filepath.Join(dir, "b"))
	for i := range 20 {
		symlink(t, "missing", filepath.Join(dir, "b", fmt.Sprintf("l%02d.json", i)))
	}
	table := []Pattern{{Path: "**/*.json", Client: "test", Scope: FindingProject, Format: "json"}}
	// Entries: a, b, skipped (3), a/real.json and a/x.json (5); b's 20 exceed the rest.
	res, _ := walkGuarded(t, WalkConfig{Patterns: table, ExcludePaths: []string{"skipped"}, maxEntries: 10}, dir)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagSymlinkOutsideRoot, Path: "a/x.json", Detail: "dangling"},
		{Code: DiagWalkLimitReached, Path: "b", Detail: "entries"},
	})
	eq(t, "candidates", filePaths(res), []string{"a/real.json", "a/x.json"})
	if res.Complete {
		t.Error("a truncated walk is complete")
	}

	symlink(t, "missing", filepath.Join(dir, "a", "excluded.json"))
	res, _ = walkGuarded(t, WalkConfig{Patterns: table, ExcludePaths: []string{"skipped", "b", "**/excluded.json"}}, dir)
	eq(t, "candidates without the excluded link", filePaths(res), []string{"a/real.json", "a/x.json"})
}

func TestWalkWithLinksThroughOSRoot(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "conf", "mcp.json"), "{}")
	symlink(t, "conf/mcp.json", filepath.Join(dir, ".mcp.json"))
	w, err := NewWalker(WalkConfig{})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}
	res, err := w.WalkWithLinks(context.Background(), Unit{Root: dir})
	if err != nil || len(res.Files) != 1 || string(res.Files[0].Content) != "{}" || res.Files[0].LinkTarget != LinkInside {
		t.Fatalf("WalkWithLinks = %+v, %v; want the link read", res.Files, err)
	}
	if res.FilesExamined != 2 {
		t.Errorf("FilesExamined = %d, want the target and the link", res.FilesExamined)
	}
	if _, err := w.WalkWithLinks(context.Background(), Unit{Root: filepath.Join(dir, "missing")}); err == nil {
		t.Error("walk of a missing root succeeded")
	}
}

// User-scope files are opened by absolute path after filepath.EvalSymlinks;
// a followed link is recorded as symlink_followed (scan-engine §2.5).
func TestOpenUserFollowsLinksAndRecordsThem(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "store", "settings.json"), `{"a":1}`)
	symlink(t, filepath.Join("store", "settings.json"), filepath.Join(dir, "link.json"))
	symlink(t, "store", filepath.Join(dir, "dirlink"))
	symlink(t, "missing", filepath.Join(dir, "dangling.json"))
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		followed bool
	}{
		{filepath.Join(dir, "store", "settings.json"), false},
		{filepath.Join(dir, "link.json"), true},
		{filepath.Join(dir, "dirlink", "settings.json"), true},
	} {
		f, d, err := OpenUser(ctx, tc.name)
		if err != nil {
			t.Errorf("OpenUser(%s): %v", tc.name, err)
			continue
		}
		got, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil || string(got) != `{"a":1}` {
			t.Errorf("OpenUser(%s) read %q, %v", tc.name, got, err)
		}
		var want *WalkDiagnostic
		if tc.followed {
			want = &WalkDiagnostic{Code: DiagSymlinkFollowed, Path: filepath.ToSlash(tc.name)}
		}
		eq(t, "diagnostic of "+tc.name, d, want)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for name, c := range map[string]context.Context{
		filepath.Join(dir, "dangling.json"):       ctx,
		filepath.Join(dir, "store"):               ctx, // a directory
		"link.json":                               ctx, // not absolute
		filepath.Join(dir, "absent.json"):         ctx,
		filepath.Join(dir, "store/settings.json"): cancelled,
	} {
		if f, d, err := OpenUser(c, name); err == nil || f != nil || d != nil {
			t.Errorf("OpenUser(%s) = %v, %v, %v; want an error and nothing else", name, f, d, err)
		}
	}
}

type changedLinkFS struct {
	linkFS
	name string
	err  error
	// change runs after ReadDir has recorded the link, just before Lstat.
	change func()
}

func (f *changedLinkFS) Lstat(name string) (fs.FileInfo, error) {
	if name == f.name {
		if f.change != nil {
			f.change()
			f.change = nil
		}
		if f.err != nil {
			return nil, f.err
		}
	}
	return f.linkFS.Lstat(name)
}

func TestRecordedLinkChanges(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"link.json", "notes.txt"} {
		for _, fault := range []error{fs.ErrPermission, fs.ErrNotExist, fs.ErrInvalid} {
			t.Run(name+"/"+fault.Error(), func(t *testing.T) {
				dir := tempRoot(t)
				symlink(t, "missing", filepath.Join(dir, name))
				g := newGuard(t, dir)
				w, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "*.json"}}})
				if err != nil {
					t.Fatal(err)
				}
				r, err := w.walkLinks(context.Background(), &changedLinkFS{linkFS: g, name: name, err: fault}, Unit{Root: dir})
				if errors.Is(fault, fs.ErrPermission) {
					if err != nil {
						t.Fatal(err)
					}
					eq(t, "permission diagnostic", r.Diagnostics, []WalkDiagnostic{{Code: DiagPermissionDenied, Path: name}})
				} else if !errors.Is(err, fault) || r.Complete {
					t.Errorf("result %+v, error %v; want the fault and no complete result", r, err)
				}
				eq(t, "opened paths", g.ops("open"), []string{})
			})
		}
	}
	for _, directory := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced-directory=%v", directory), func(t *testing.T) {
			dir := tempRoot(t)
			name := filepath.Join(dir, "link.json")
			symlink(t, "missing", name)
			g := newGuard(t, dir)
			fsys := &changedLinkFS{linkFS: g, name: "link.json", change: func() {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if directory {
					mkdir(t, name)
				} else {
					writeFile(t, name, "{}")
				}
			}}
			w, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "*.json"}}})
			if err != nil {
				t.Fatal(err)
			}
			r, err := w.walkLinks(context.Background(), fsys, Unit{Root: dir})
			if directory {
				if !errors.Is(err, errChanged) || r.Complete {
					t.Errorf("replaced directory: result %+v, error %v; want errChanged", r, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f, ok := findFile(r, "link.json")
			if !ok || f.Symlink || string(f.Content) != "{}" || r.FilesExamined != 1 {
				t.Errorf("replacement: result %+v; want one regular file read", r)
			}
		})
	}
}

type opaqueStatFS struct{ linkFS }

func (f opaqueStatFS) Stat(name string) (fs.FileInfo, error) {
	fi, err := f.linkFS.Stat(name)
	if err != nil {
		return nil, errors.New("resolution refused")
	}
	return fi, nil
}

func TestLinkClassWithoutOSErrorText(t *testing.T) {
	t.Parallel()
	dir := buildLinkFixture(t, linkFixture{
		Files: map[string]string{"data/target.json": "{}"},
		Links: map[string]string{
			"outside.json": "../outside/secret.json", "absolute.json": "/",
			"nested.json": "absolute.json", "missing.json": "absent",
			"loop.json": "loop.json", "dlink": "data", "inside.json": "dlink/../data/target.json",
			"via.json": "dlink/../../outside/secret.json", "invalid.json": "data/target.json/../../..",
		},
	})
	fsys := opaqueStatFS{newGuard(t, dir)}
	for _, tc := range []struct {
		name string
		want LinkTarget
	}{
		{"outside.json", LinkOutside},
		{"absolute.json", LinkAbsolute},
		{"nested.json", LinkOutside},
		{"missing.json", LinkDangling},
		{"loop.json", LinkDangling},
		{"inside.json", LinkInside},
		{"via.json", LinkOutside},
		{"invalid.json", LinkDangling},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eq(t, "class without OS error text", classify(fsys, tc.name), tc.want)
		})
	}
}

// TestStatLinkToItsOwnDirectory: a link below the root whose target is the
// directory that holds it states as that directory. On Windows the os.Root
// resolution of such a link panics, which must not end the walk.
func TestStatLinkToItsOwnDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub", "inner"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, l := range []struct{ name, target string }{
		{"self", "."},
		{"back", filepath.Join("..", "sub")},
	} {
		if err := os.Symlink(l.target, filepath.Join(dir, "sub", l.name)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	fsys := rootFS{root}
	for _, name := range []string{"sub/self", "sub/back"} {
		fi, err := fsys.Stat(name)
		if err != nil || !fi.IsDir() {
			t.Errorf("Stat(%s) = %v, %v; want the directory sub", name, fi, err)
		}
		if got := classify(fsys, name); got != LinkDirectory {
			t.Errorf("classify(%s) = %q, want %q", name, got, LinkDirectory)
		}
	}
}
