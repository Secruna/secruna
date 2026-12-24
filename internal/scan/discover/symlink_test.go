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
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/parse"
)

// guardFS is the instrumented file system of the never-leaves-the-root
// property (FR-1.20, SEC-11). It wraps the os.Root access of the walk,
// records every call and resolves the path of every Open and ReadDir the way
// the operating system would (filepath.EvalSymlinks on the real path: done by
// the test, not by the code under test). An Open that would land outside the
// unit root, and a ReadDir through a link, is refused before it reaches the
// file system and is recorded as an escape. After maxCalls calls every further
// one fails, so a walk that does not terminate ends as a failure and not as a
// hang.
type guardFS struct {
	inner   linkFS
	dir     string // real path of the unit root
	mu      sync.Mutex
	calls   []string // "op name"
	opened  []string // real paths reached by Open
	escapes []string // refused calls
	max     int      // calls allowed; 0 means maxGuardCalls
}

// maxGuardCalls is far above what the largest tree of these tests needs.
const maxGuardCalls = 50_000

var errGuardCalls = errors.New("guardFS: too many calls")

// exhausted reports that the walk used up its calls.
func (g *guardFS) exhausted() bool { return len(g.calls) > g.limit() }

func (g *guardFS) limit() int {
	if g.max > 0 {
		return g.max
	}
	return maxGuardCalls
}

func (g *guardFS) check(op, name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exhausted() {
		return errGuardCalls
	}
	g.calls = append(g.calls, op+" "+name)
	if g.exhausted() {
		return errGuardCalls
	}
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
	if err := g.check("lstat", name); err != nil {
		return nil, err
	}
	return g.inner.Lstat(name)
}

func (g *guardFS) Open(name string) (io.ReadCloser, error) {
	if err := g.check("open", name); err != nil {
		return nil, err
	}
	return g.inner.Open(name)
}

func (g *guardFS) Readlink(name string) (string, error) {
	if err := g.check("readlink", name); err != nil {
		return "", err
	}
	return g.inner.Readlink(name)
}

func (g *guardFS) Stat(name string) (fs.FileInfo, error) {
	if err := g.check("stat", name); err != nil {
		return nil, err
	}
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
	if g.exhausted() {
		t.Errorf("the walk did not end within %d file-system calls", g.limit())
	}
	for _, v := range violations(res, g) {
		t.Error(v)
	}
	if err != nil {
		t.Fatalf("walkLinks: %v", err)
	}
	for _, f := range res.Files {
		if f.Symlink != (f.LinkTarget != "") {
			t.Errorf("%s: Symlink = %v with link target %q", f.Path, f.Symlink, f.LinkTarget)
		}
	}
	return res, g
}

// violations lists what breaks the property in a walk through g: every access
// that leaves the unit root and every file that carries outside content.
func violations(res WalkResult, g *guardFS) []string {
	out := []string{}
	for _, e := range g.escapes {
		out = append(out, "leaves the unit root: "+e)
	}
	for _, p := range g.opened {
		if !insideDir(g.dir, p) {
			out = append(out, "opened outside the unit root: "+p)
		}
	}
	for _, f := range res.Files {
		if bytes.Contains(f.Content, []byte("MARKER")) {
			out = append(out, "carries content from outside the unit root: "+f.Path)
		}
	}
	return out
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

	// Bounded work, not wall time (unit tests read no real clock): the walk
	// reads each real directory once and never a directory behind a link
	// (tree/up points to its parent), and every call of any kind, link
	// resolution included, is counted.
	t.Run("terminates on the loops", func(t *testing.T) {
		eq(t, "directories read", g.ops("readdir"), []string{".", ".github", ".github/workflows", "conf", "loop", "sub", "tree"})
		if !res.Complete {
			t.Error("the walk is incomplete")
		}
		// Resolving one link follows at most 40 links, two calls each.
		if n, most := len(g.calls), 100*len(fx.Links); n > most {
			t.Errorf("%d file-system calls for %d links; want at most %d", n, len(fx.Links), most)
		}
	})

	// The engine gives a walk diagnostic the class of its code.
	t.Run("diagnostic classes", func(t *testing.T) {
		for _, d := range res.Diagnostics {
			want := map[string]parse.Class{
				DiagSymlinkOutsideRoot: parse.ClassWarning,
				DiagSymlinkDirSkipped:  parse.ClassInfo,
			}[d.Code]
			if got := parse.Code(d.Code).Class(); got != want {
				t.Errorf("%s at %s has class %q, want %q", d.Code, d.Path, got, want)
			}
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

	t.Run("the instrumented file system ends a walk without end", func(t *testing.T) {
		probe := newGuard(t, unit)
		probe.max = 3
		for i := range 5 {
			if _, err := probe.Lstat("plain.json"); (err != nil) != (i >= 3) {
				t.Errorf("call %d: error %v", i, err)
			}
		}
		if !probe.exhausted() {
			t.Error("the guard is not exhausted")
		}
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

// followingFS makes the walk follow links. With entries set, a link looks like
// its target in a listing and in Lstat; without it, the link is recorded as a
// link and the policy is told that the target is inside the root.
type followingFS struct {
	linkFS
	dir     string
	entries bool
}

func (f followingFS) Stat(name string) (fs.FileInfo, error) {
	return os.Stat(filepath.Join(f.dir, filepath.FromSlash(name)))
}

func (f followingFS) Readlink(string) (string, error) { return "inside", nil }

func (f followingFS) Lstat(name string) (fs.FileInfo, error) {
	if f.entries {
		return f.Stat(name)
	}
	return f.linkFS.Lstat(name)
}

func (f followingFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	ents, err := f.linkFS.ReadDir(name, n)
	for i, e := range ents {
		if fi, serr := f.Stat(join(name, e.Name())); f.entries && serr == nil {
			ents[i] = fs.FileInfoToDirEntry(fi)
		}
	}
	return ents, err
}

// TestNeverLeavesRootNegativeControl is the test of the test: the property
// check of TestNeverLeavesRoot must report a walk that follows links, and must
// not report the real walk of the same tree.
func TestNeverLeavesRootNegativeControl(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, target string
		entries      bool
		want         string
	}{
		{"listing follows a file link", "../outside/secret.json", true, "open link.json"},
		{"listing follows an absolute file link", "${BASE}/outside/secret.json", true, "open link.json"},
		{"listing follows a directory link", "../outside", true, "readdir link.json"},
		{"listing follows a link to the root", ".", true, "readdir link.json"},
		{"policy accepts a file link", "../outside/secret.json", false, "open link.json"},
		{"policy accepts a sibling unit", "../sibling/.mcp.json", false, "open link.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := buildLinkFixture(t, linkFixture{
				Outside: map[string]string{"outside/secret.json": "MARKER", "sibling/.mcp.json": "MARKER"},
				Links:   map[string]string{"link.json": tc.target},
			})
			cfg := WalkConfig{Patterns: []Pattern{{Path: "**/*.json"}}}
			walkGuarded(t, cfg, dir)
			w, err := NewWalker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			g := newGuard(t, dir)
			res, err := w.walkLinks(context.Background(), followingFS{g, dir, tc.entries}, Unit{Root: dir})
			if err == nil {
				t.Error("the guard let the access through")
			}
			eq(t, "violations", violations(res, g), []string{"leaves the unit root: " + tc.want})
		})
	}
	t.Run("content from outside", func(t *testing.T) {
		res := WalkResult{Files: []File{{Candidate: Candidate{Path: "link.json"}, Content: []byte("MARKER")}}}
		eq(t, "violations", violations(res, newGuard(t, tempRoot(t))), []string{"carries content from outside the unit root: link.json"})
	})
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

// The links of a directory that was listed before the depth limit stopped the
// walk are all reported, also those that sort after the stop: the result is
// incomplete, and a refused link that was seen is not dropped from it.
func TestDepthLimitKeepsTheLinksSeen(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	mkdir(t, filepath.Join(dir, "a", "deep"))
	writeFile(t, filepath.Join(dir, "real.json"), "{}")
	symlink(t, "missing", filepath.Join(dir, "a", "z.json"))
	symlink(t, "real.json", filepath.Join(dir, "z.json"))
	res, _ := walkGuarded(t, WalkConfig{Patterns: []Pattern{{Path: "**/*.json"}}, maxDepth: 1}, dir)
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic{
		{Code: DiagWalkLimitReached, Path: "a/deep", Detail: "depth"},
		{Code: DiagSymlinkOutsideRoot, Path: "a/z.json", Detail: string(LinkDangling)},
	})
	eq(t, "candidates", filePaths(res), []string{"a/z.json", "z.json"})
	if res.Complete || res.NotAssessed != NotAssessedTreeTruncated {
		t.Errorf("complete %v, not assessed %q; want a truncated walk", res.Complete, res.NotAssessed)
	}
}

// A link to a pipe or a device inside the unit is never opened, because the
// open could block. Like the pipe itself it is no candidate.
func TestLinkToAPipeIsNeverOpened(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	writeFile(t, filepath.Join(dir, "pipe"), "")
	symlink(t, "pipe", filepath.Join(dir, ".mcp.json"))
	g := newGuard(t, dir)
	w, err := NewWalker(WalkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	fifo := targetFS{g, func(fi fs.FileInfo) (fs.FileInfo, error) { return pipeInfo{fi}, nil }}
	res, err := w.walkLinks(context.Background(), fifo, Unit{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "opened paths", g.ops("open"), []string{})
	eq(t, "candidates", res.Files, []File{})
	eq(t, "diagnostics", res.Diagnostics, []WalkDiagnostic(nil))
}

// ListCandidates and the walk give the same link the same class.
func TestLinkClassIsTheSameInBothListings(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		links map[string]string
		want  LinkTarget
	}{
		"self":    {map[string]string{".mcp.json": ".mcp.json"}, LinkDangling},
		"loop":    {map[string]string{".mcp.json": "b", "b": ".mcp.json"}, LinkDangling},
		"missing": {map[string]string{".mcp.json": "missing"}, LinkDangling},
		"outside": {map[string]string{".mcp.json": "../outside.json"}, LinkOutside},
		"escape":  {map[string]string{".mcp.json": "b", "b": "/"}, LinkOutside},
		"root":    {map[string]string{".mcp.json": "/"}, LinkAbsolute},
	} {
		t.Run(name, func(t *testing.T) {
			dir := buildLinkFixture(t, linkFixture{Links: tc.links})
			listed, err := ListCandidates(context.Background(), Unit{Root: dir})
			if err != nil || len(listed) != 1 {
				t.Fatalf("ListCandidates = %+v, %v; want one candidate", listed, err)
			}
			res, _ := walkGuarded(t, WalkConfig{}, dir)
			f, _ := findFile(res, ".mcp.json")
			eq(t, "classes", []LinkTarget{listed[0].LinkTarget, f.LinkTarget}, []LinkTarget{tc.want, tc.want})
		})
	}
}

// A client that reads the link gets the target, wherever it lies in the unit:
// a target in an excluded or skipped directory or in a nested work tree is
// read at the link's path, and never listed at its own.
func TestLinkIntoUnwalkedDirectoryIsRead(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"excluded/a.json", "node_modules/p/a.json", ".git/a.json", "nested/a.json"} {
		t.Run(target, func(t *testing.T) {
			dir := tempRoot(t)
			makeRepo(t, filepath.Join(dir, "nested"), "")
			writeFile(t, filepath.Join(dir, filepath.FromSlash(target)), "{}")
			symlink(t, target, filepath.Join(dir, "link.json"))
			res, _ := walkGuarded(t, WalkConfig{Patterns: []Pattern{{Path: "**/*.json"}}, ExcludePaths: []string{"excluded"}}, dir)
			eq(t, "candidates", filePaths(res), []string{"link.json"})
			if f, _ := findFile(res, "link.json"); string(f.Content) != "{}" || f.LinkTarget != LinkInside {
				t.Errorf("file = %+v; want the content of the target", f)
			}
		})
	}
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
	symlink(t, "self.json", filepath.Join(dir, "self.json"))
	ctx, r := context.Background(), homeResolver(t, dir)

	for _, tc := range []struct {
		name    string
		logical string // of a followed link
	}{
		{filepath.Join(dir, "store", "settings.json"), ""},
		{filepath.Join(dir, "link.json"), "~/link.json"},
		{filepath.Join(dir, "dirlink", "settings.json"), "~/dirlink/settings.json"},
	} {
		f, d, err := OpenUser(ctx, r, tc.name)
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
		if tc.logical != "" {
			want = &WalkDiagnostic{Code: DiagSymlinkFollowed, Path: tc.logical}
		}
		eq(t, "diagnostic of "+tc.name, d, want)
	}
	eq(t, "class", parse.Code(DiagSymlinkFollowed).Class(), parse.ClassInfo)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for name, c := range map[string]context.Context{
		filepath.Join(dir, "dangling.json"):       ctx,
		filepath.Join(dir, "store"):               ctx, // a directory
		"link.json":                               ctx, // not absolute
		filepath.Join(dir, "absent.json"):         ctx,
		filepath.Join(dir, "self.json"):           ctx, // a loop
		filepath.Join(dir, "store/settings.json"): cancelled,
	} {
		f, d, err := OpenUser(c, r, name)
		if err == nil || f != nil || d != nil {
			t.Errorf("OpenUser(%s) = %v, %v, %v; want an error and nothing else", name, f, d, err)
			continue
		}
		if strings.Contains(err.Error(), dir) {
			t.Errorf("OpenUser(%s): the error names the absolute path: %v", name, err)
		}
	}
	if _, _, err := OpenUser(ctx, r, filepath.Join(dir, "absent.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("absent file: %v; want fs.ErrNotExist", err)
	}
}

// homeResolver resolves the user roots with home as the home directory.
func homeResolver(t *testing.T, home string) *paths.Resolver {
	t.Helper()
	r, err := paths.New(paths.Env{
		OS: runtime.GOOS, Home: home,
		LookupEnv: func(string) (string, bool) { return "", false },
		Exists:    func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("paths.New: %v", err)
	}
	return r
}

// The file size limit of the walk holds for a user-scope file, also when the
// file grows after it was opened; a cut-off read is never a clean end.
func TestOpenUserLimitsTheSize(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	name := filepath.Join(dir, "settings.json")
	writeFile(t, name, "")
	r := homeResolver(t, dir)
	resize := func(size int64) {
		t.Helper()
		if err := os.Truncate(name, size); err != nil {
			t.Fatalf("Truncate: %v", err)
		}
	}
	resize(MaxCandidateBytes + 1)
	if f, _, err := OpenUser(context.Background(), r, name); !errors.Is(err, errUserFileTooLarge) || f != nil {
		t.Errorf("a file above the limit: %v, %v; want errUserFileTooLarge", f, err)
	}
	for _, grown := range []int64{0, 1} {
		resize(MaxCandidateBytes)
		f, _, err := OpenUser(context.Background(), r, name)
		if err != nil {
			t.Fatalf("OpenUser: %v", err)
		}
		resize(MaxCandidateBytes + grown)
		data, err := io.ReadAll(f)
		if len(data) != MaxCandidateBytes || errors.Is(err, errUserFileTooLarge) != (grown > 0) {
			t.Errorf("grown by %d: read %d bytes, %v", grown, len(data), err)
		}
		if n, again := f.Read(make([]byte, 1)); grown > 0 && (n != 0 || !errors.Is(again, errUserFileTooLarge)) {
			t.Errorf("read after the limit = %d, %v; want errUserFileTooLarge again", n, again)
		}
		_ = f.Close()
	}
}

// What is opened must be the file that was checked: anything swapped in
// between the check and the open is refused unread.
func TestOpenUserRefusesASwappedFile(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	name, other := filepath.Join(dir, "settings.json"), filepath.Join(dir, "other.json")
	writeFile(t, name, "{}")
	writeFile(t, other, "{}")
	checked, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := openChecked(name, checked)
	if err != nil {
		t.Fatalf("openChecked of the checked file: %v", err)
	}
	_ = f.Close()
	for _, swapped := range []string{other, dir} {
		if f, err := openChecked(swapped, checked); !errors.Is(err, errChanged) || f != nil {
			t.Errorf("openChecked(%s) = %v, %v; want errChanged", swapped, f, err)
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

// changedOpenFS runs change after the link was classified, just before Open.
type changedOpenFS struct {
	linkFS
	change func()
}

func (f changedOpenFS) Open(name string) (io.ReadCloser, error) {
	f.change()
	return f.linkFS.Open(name)
}

// A link that is pointed elsewhere between its classification and the read
// fails the unit. The guard is left out: the os.Root itself must refuse.
func TestLinkRetargetedBeforeTheRead(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]string{
		"outside file":     "../outside/secret.json",
		"absolute file":    "${BASE}/outside/secret.json",
		"inside directory": "conf",
		"missing":          "missing",
	} {
		t.Run(name, func(t *testing.T) {
			dir := buildLinkFixture(t, linkFixture{
				Outside: map[string]string{"outside/secret.json": "MARKER"},
				Files:   map[string]string{"conf/real.json": "{}"},
				Links:   map[string]string{"link.json": "conf/real.json"},
			})
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			opens := 0
			fsys := changedOpenFS{rootFS{root}, func() {
				opens++
				link := filepath.Join(dir, "link.json")
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				symlink(t, strings.ReplaceAll(target, "${BASE}", filepath.Dir(dir)), link)
			}}
			w, err := NewWalker(WalkConfig{Patterns: []Pattern{{Path: "*.json"}}})
			if err != nil {
				t.Fatal(err)
			}
			res, err := w.walkLinks(context.Background(), fsys, Unit{Root: dir})
			if err == nil || opens != 1 || res.Complete || len(res.Files) != 0 {
				t.Errorf("result %+v, error %v after %d opens; want an error and no result", res, err, opens)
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
