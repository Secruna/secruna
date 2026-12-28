// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover/permtest"
)

// unitView is the part of a Unit the multi-repository tests compare: the id
// and the root relative to the searched PATH.
type unitView struct {
	ID, Root string
}

func viewUnits(t *testing.T, base string, units []Unit) []unitView {
	t.Helper()
	out := []unitView{}
	for _, u := range units {
		rel, err := filepath.Rel(base, u.Root)
		if err != nil {
			t.Fatalf("Rel: %v", err)
		}
		out = append(out, unitView{ID: u.ID, Root: filepath.ToSlash(rel)})
	}
	return out
}

func mustDiscover(t *testing.T, cfg MultiConfig, paths ...string) Discovery {
	t.Helper()
	d, err := Discover(context.Background(), paths, cfg)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return d
}

// fiveClones lays out five clones at depths 1 to 4 under base, with ids
// whose order differs from the breadth-first order, plus work trees that the
// search must not report: one in a skipped directory, one nested in a unit.
func fiveClones(t *testing.T, base string) {
	t.Helper()
	makeRepo(t, filepath.Join(base, "zeta"), originConfig("https://github.com/acme/e.git"))
	makeRepo(t, filepath.Join(base, "alpha"), originConfig("git@github.com:acme/d.git"))
	makeRepo(t, filepath.Join(base, "x", "beta"), originConfig("https://github.com/acme/c"))
	makeRepo(t, filepath.Join(base, "x", "y", "gamma"), originConfig("https://github.com/acme/b"))
	makeRepo(t, filepath.Join(base, "x", "y", "z", "delta"), originConfig("https://github.com/acme/a"))
	makeRepo(t, filepath.Join(base, "node_modules", "skipped"), originConfig("https://github.com/acme/skipped"))
	makeRepo(t, filepath.Join(base, "alpha", "nested"), originConfig("https://github.com/acme/nested"))
}

// TestDiscoverDepth: Five clones at depths 1 to 4
// return the four within the default depth 3 in sorted order, and five with
// --max-depth 4 (scan-engine §2.6 items 2 and 3).
func TestDiscoverDepth(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	fiveClones(t, base)

	tests := []struct {
		name     string
		maxDepth int
		want     []unitView
	}{
		{"default depth 3", DefaultMaxDepth, []unitView{
			{"github.com/acme/b", "x/y/gamma"},
			{"github.com/acme/c", "x/beta"},
			{"github.com/acme/d", "alpha"},
			{"github.com/acme/e", "zeta"},
		}},
		{"max-depth 4", 4, []unitView{
			{"github.com/acme/a", "x/y/z/delta"},
			{"github.com/acme/b", "x/y/gamma"},
			{"github.com/acme/c", "x/beta"},
			{"github.com/acme/d", "alpha"},
			{"github.com/acme/e", "zeta"},
		}},
		{"max-depth 1", 1, []unitView{
			{"github.com/acme/d", "alpha"},
			{"github.com/acme/e", "zeta"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := mustDiscover(t, MultiConfig{MaxDepth: tt.maxDepth}, base)
			if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("units\n got %v\nwant %v", got, tt.want)
			}
			if d.NoConfiguration {
				t.Error("NoConfiguration is true with units found")
			}
			for _, u := range d.Units {
				if u.Path != "" || u.GitDir != filepath.Join(u.Root, ".git") {
					t.Errorf("unit %s: Path %q GitDir %q", u.ID, u.Path, u.GitDir)
				}
			}
		})
	}
}

// TestDiscoverDuplicateID: Two clones of one remote are
// both reported, as id and id#2 in order of their root paths, with one
// duplicate_unit_id warning (scan-engine §2.6 item 3).
func TestDiscoverDuplicateID(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	makeRepo(t, filepath.Join(base, "work", "app"), originConfig("https://github.com/acme/app.git"))
	makeRepo(t, filepath.Join(base, "app"), originConfig("git@github.com:acme/app.git"))
	makeRepo(t, filepath.Join(base, "lib"), originConfig("https://github.com/acme/lib"))
	makeRepo(t, filepath.Join(base, "zz", "app"), originConfig("https://github.com/acme/app"))

	d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, base)
	want := []unitView{
		{"github.com/acme/app", "app"},
		{"github.com/acme/app#2", "work/app"},
		{"github.com/acme/app#3", "zz/app"},
		{"github.com/acme/lib", "lib"},
	}
	if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("units\n got %v\nwant %v", got, want)
	}
	wantDiags := []UnitDiagnostic{
		{Code: DiagDuplicateUnitID, Unit: "github.com/acme/app#2", Detail: "github.com/acme/app"},
		{Code: DiagDuplicateUnitID, Unit: "github.com/acme/app#3", Detail: "github.com/acme/app"},
	}
	if !reflect.DeepEqual(d.Diagnostics, wantDiags) {
		t.Errorf("diagnostics\n got %+v\nwant %+v", d.Diagnostics, wantDiags)
	}

	// Exactly two clones: one warning.
	base2 := tempRoot(t)
	makeRepo(t, filepath.Join(base2, "a"), originConfig("https://github.com/acme/app"))
	makeRepo(t, filepath.Join(base2, "b"), originConfig("https://github.com/acme/app"))
	d2 := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, base2)
	if got := viewUnits(t, base2, d2.Units); !reflect.DeepEqual(got, []unitView{{"github.com/acme/app", "a"}, {"github.com/acme/app#2", "b"}}) {
		t.Errorf("two clones: got %v", got)
	}
	if len(d2.Diagnostics) != 1 || d2.Diagnostics[0].Code != DiagDuplicateUnitID {
		t.Errorf("two clones: diagnostics %+v, want one duplicate_unit_id", d2.Diagnostics)
	}
}

// TestDiscoverDeduplicates: a root reached through two PATHs (one a symbolic
// link) is one unit; a PATH inside a work tree is that work tree's unit
// (scan-engine §2.6 items 1 and 3).
func TestDiscoverDeduplicates(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	makeRepo(t, filepath.Join(base, "repos", "app"), originConfig("https://github.com/acme/app"))
	mkdir(t, filepath.Join(base, "repos", "app", "src"))
	if err := os.Symlink(filepath.Join(base, "repos"), filepath.Join(base, "link")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, filepath.Join(base, "repos"), filepath.Join(base, "link"),
		filepath.Join(base, "repos", "app", "src"))
	want := []unitView{{"github.com/acme/app", "repos/app"}}
	if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("units\n got %v\nwant %v", got, want)
	}
	if len(d.Units) == 1 && d.Units[0].Path != "" {
		t.Errorf("de-duplicated unit keeps Path %q, want the whole work tree", d.Units[0].Path)
	}
	if len(d.Diagnostics) != 0 {
		t.Errorf("diagnostics %+v, want none", d.Diagnostics)
	}

	// A PATH inside a work tree alone: the unit of section 2.1 with its Path.
	d = mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, filepath.Join(base, "repos", "app", "src"))
	if len(d.Units) != 1 || d.Units[0].Path != "src" {
		t.Errorf("PATH inside a work tree: %+v", d.Units)
	}
}

// TestDiscoverSubmodules: the search does not enter a unit, except that the
// submodule directories of a found unit within the depth are units too.
func TestDiscoverSubmodules(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	parent := filepath.Join(base, "app")
	makeRepo(t, parent, originConfig("https://github.com/acme/app"))
	writeFile(t, filepath.Join(parent, ".gitmodules"),
		"[submodule \"lib\"]\n\tpath = libs/lib\n\turl = https://github.com/acme/lib\n"+
			"[submodule \"deep\"]\n\tpath = a/b/c/deep\n\turl = https://github.com/acme/deep\n"+
			"[submodule \"escape\"]\n\tpath = ../outside\n")
	for _, sub := range []struct{ name, dir, url string }{
		{"lib", "libs/lib", "https://github.com/acme/lib"},
		{"deep", "a/b/c/deep", "https://github.com/acme/deep"},
	} {
		modDir := filepath.Join(parent, ".git", "modules", sub.name)
		writeFile(t, filepath.Join(modDir, "config"), originConfig(sub.url))
		rel, err := filepath.Rel(filepath.Join(parent, filepath.FromSlash(sub.dir)), modDir)
		if err != nil {
			t.Fatalf("Rel: %v", err)
		}
		writeFile(t, filepath.Join(parent, filepath.FromSlash(sub.dir), ".git"), "gitdir: "+rel+"\n")
	}
	makeRepo(t, filepath.Join(base, "outside"), originConfig("https://github.com/acme/outside"))

	d := mustDiscover(t, MultiConfig{MaxDepth: 1}, base)
	want := []unitView{
		{"github.com/acme/app", "app"},
		{"github.com/acme/outside", "outside"},
	}
	if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("max-depth 1\n got %v\nwant %v", got, want)
	}

	d = mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, base)
	want = []unitView{
		{"github.com/acme/app", "app"},
		{"github.com/acme/lib", "app/libs/lib"},
		{"github.com/acme/outside", "outside"},
	}
	if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("default depth\n got %v\nwant %v", got, want)
	}

	d = mustDiscover(t, MultiConfig{MaxDepth: 5}, base)
	want = []unitView{
		{"github.com/acme/app", "app"},
		{"github.com/acme/deep", "app/a/b/c/deep"},
		{"github.com/acme/lib", "app/libs/lib"},
		{"github.com/acme/outside", "outside"},
	}
	if got := viewUnits(t, base, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("max-depth 5\n got %v\nwant %v", got, want)
	}
}

// TestSubmodulePaths: only a path key of a submodule section names a
// submodule, read with the syntax of git-config(1), and each path is listed
// once. A path that leaves the work tree is dropped.
func TestSubmodulePaths(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, content string
		want          []string
	}{
		{"section", "[submodule \"lib\"]\n\tpath = libs/lib\n\turl = https://example.com/acme/lib\n", []string{"libs/lib"}},
		{"sorted", "[submodule \"b\"]\npath = b\n[submodule \"a\"]\npath = a\n", []string{"a", "b"}},
		{"letter case", "[SubModule \"lib\"]\nPATH = lib\n", []string{"lib"}},
		{"deprecated header", "[submodule.lib]\npath = lib\n", []string{"lib"}},
		{"brackets and quotes in the name", "[submodule \"a]\\\"b\"]\npath = lib\n", []string{"lib"}},
		{"key on the header line", "[submodule \"lib\"] path = lib\n", []string{"lib"}},
		{"byte-order mark and CRLF", bom + "[submodule \"lib\"]\r\n\tpath = lib\r\n", []string{"lib"}},
		{"quoted value with a comment", "[submodule \"lib\"]\npath = \"my lib\" # note\n", []string{"my lib"}},
		{"key without a value", "[submodule \"lib\"]\nshallow\npath = lib\n", []string{"lib"}},
		{"path named twice", "[submodule \"a\"]\npath = lib\n[submodule \"b\"]\npath = ./lib/\n", []string{"lib"}},
		{"no section", "path = lib\n", nil},
		{"other section", "[core]\npath = lib\n", nil},
		{"section after a submodule", "[submodule \"a\"]\npath = a\n[other \"b\"]\npath = b\n", []string{"a"}},
		{"section name with a common prefix", "[submodules \"a\"]\npath = a\n", nil},
		{"submodule section without a name", "[submodule]\npath = a\n", nil},
		{"malformed header", "[submodule \"a\"]\npath = a\n[submodule b]\npath = b\n[submodule \"c\npath = c\n", []string{"a"}},
		{"commented header", "# [submodule \"a\"]\npath = a\n", nil},
		{"path in a continued value", "[submodule \"a\"]\nurl = x \\\npath = b\npath = a\n", []string{"a"}},
		{"unclosed quote", "[submodule \"a\"]\npath = \"a\n", nil},
		{"outside the work tree", "[submodule \"a\"]\npath = ../a\n[submodule \"b\"]\npath = /b\n[submodule \"c\"]\npath = .\n", nil},
		{"empty", "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := tempRoot(t)
			writeFile(t, filepath.Join(root, ".gitmodules"), tt.content)
			if diff := cmp.Diff(tt.want, submodulePaths(root)); diff != "" {
				t.Errorf("paths (-want +got):\n%s", diff)
			}
		})
	}
}

// TestParseSubmodulePathsHostile feeds every truncation of a .gitmodules file
// and every replacement of one byte by a character of the syntax: the parser
// returns, and each path is local, clean, /-separated and listed once.
func TestParseSubmodulePathsHostile(t *testing.T) {
	t.Parallel()
	seed := []byte(bom + "[submodule \"a\\\"b\"]\r\n\tpath = \"x/../y\" # c\n[submodule.c] path = d\\\n/e\n[core]\nurl = z\n")
	check := func(data []byte) {
		t.Helper()
		paths := parseSubmodulePaths(data)
		for i, p := range paths {
			local := filepath.FromSlash(p)
			if p == "." || !filepath.IsLocal(local) || filepath.ToSlash(filepath.Clean(local)) != p || i > 0 && paths[i-1] >= p {
				t.Fatalf("parseSubmodulePaths(%q) = %q", data, paths)
			}
		}
	}
	if diff := cmp.Diff([]string{"d/e", "y"}, parseSubmodulePaths(seed)); diff != "" {
		t.Fatalf("seed (-want +got):\n%s", diff)
	}
	for i := range seed {
		check(seed[:i])
		for _, c := range []byte("[]\"\\=#;./ \t\r\n\x00\xff") {
			data := bytes.Clone(seed)
			data[i] = c
			check(data)
		}
	}
	for _, s := range []string{"[", "]", "\"", "\\", "=", "path=", "[submodule \"", "[submodule \"a\"]path=../\n"} {
		check([]byte(strings.Repeat(s, 2000)))
	}
}

// TestDiscoverEmpty: A PATH with no work tree and no
// discovery file gives the package's "No agent configuration found" result,
// not an error (scan-engine §2.6 item 4). A PATH with no work tree but
// with a discovery file is not reported as empty (fail closed).
func TestDiscoverEmpty(t *testing.T) {
	t.Parallel()
	empty := tempRoot(t)
	d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, empty)
	if !d.NoConfiguration || !d.Complete || len(d.Units) != 0 || len(d.Diagnostics) != 0 {
		t.Errorf("empty directory: %+v, want NoConfiguration and nothing else", d)
	}
	// The line of ux §2.2 is produced for the empty directory, and only
	// for a discovery without units and diagnostics.
	if got := d.Message(); got != "No agent configuration found." {
		t.Errorf("empty directory: Message() = %q, want the line of ux.md §2.2", got)
	}
	if got := (Discovery{Units: []Unit{{ID: "local/a"}}}).Message(); got != "" {
		t.Errorf("discovery with a unit: Message() = %q, want none", got)
	}
	if got := (Discovery{Diagnostics: []UnitDiagnostic{{Code: DiagPermissionDenied}}}).Message(); got != "" {
		t.Errorf("discovery with a diagnostic: Message() = %q, want none", got)
	}

	// Directories without .git and skipped directories are not configuration.
	plain := tempRoot(t)
	mkdir(t, filepath.Join(plain, "a", "b"))
	writeFile(t, filepath.Join(plain, "a", "notes.txt"), "text\n")
	if d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, plain); !d.NoConfiguration || len(d.Units) != 0 {
		t.Errorf("plain directory: %+v, want NoConfiguration", d)
	}

	withConfig := tempRoot(t)
	writeFile(t, filepath.Join(withConfig, ".mcp.json"), "{}\n")
	d = mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, withConfig)
	if d.NoConfiguration {
		t.Fatal("a discovery file without a work tree is reported as no configuration")
	}
	want := []unitView{{"local/" + filepath.Base(withConfig), "."}}
	if got := viewUnits(t, withConfig, d.Units); !reflect.DeepEqual(got, want) {
		t.Errorf("discovery file without work tree\n got %v\nwant %v", got, want)
	}
}

// TestDiscoverWithoutWorkTree: a PATH that holds a discovery file but no work
// tree is one unit whose id follows the rule for a work tree without a remote,
// unsafe characters replaced, and whose GitDir is empty. Two such PATHs with
// one base name stay two units with different ids.
func TestDiscoverWithoutWorkTree(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	first, second := filepath.Join(base, "a", "my app@work"), filepath.Join(base, "b", "my app@work")
	for _, p := range []string{first, second} {
		writeFile(t, filepath.Join(p, ".mcp.json"), "{}\n")
	}
	d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, second, first)
	want := []Unit{
		{ID: "local/my_app_work", Root: first},
		{ID: "local/my_app_work#2", Root: second},
	}
	if diff := cmp.Diff(want, d.Units); diff != "" {
		t.Errorf("units (-want +got):\n%s", diff)
	}
	wantDiags := []UnitDiagnostic{{Code: DiagDuplicateUnitID, Unit: "local/my_app_work#2", Detail: "local/my_app_work"}}
	if diff := cmp.Diff(wantDiags, d.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestDiscoverReportsRefusedFile: a discovery file the walk refuses to read
// makes the PATH a unit, and the diagnostic that says why reaches the caller.
func TestDiscoverReportsRefusedFile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, content, code string }{
		{"binary", "{\x00}\n", DiagBinaryFile},
		{"invalid UTF-8", "{\"a\": \"\xff\"}\n", DiagInvalidUTF8},
		{"too large", "{\"a\": \"0123456789\"}\n", DiagFileTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			base := tempRoot(t)
			writeFile(t, filepath.Join(base, ".mcp.json"), tt.content)
			w, err := NewWalker(WalkConfig{MaxFileBytes: 12})
			if err != nil {
				t.Fatal(err)
			}
			d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth, Walker: w}, base)
			if len(d.Units) != 1 || d.NoConfiguration || !d.Complete {
				t.Errorf("discovery %+v, want one unit and a complete search", d)
			}
			want := []UnitDiagnostic{{Code: tt.code, Arg: 1, Path: ".mcp.json"}}
			if diff := cmp.Diff(want, d.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestMaxDepthUsage: --max-depth above 10 (and below
// 1) is a package usage error. CLI exit codes are tested in internal/cli.
func TestMaxDepthUsage(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 3, 10} {
		if err := CheckMaxDepth(n); err != nil {
			t.Errorf("CheckMaxDepth(%d) = %v, want nil", n, err)
		}
	}
	for _, n := range []int{11, 100, 0, -1} {
		if err := CheckMaxDepth(n); !errors.Is(err, ErrUsage) {
			t.Errorf("CheckMaxDepth(%d) = %v, want ErrUsage", n, err)
		}
	}
	base := tempRoot(t)
	makeRepo(t, filepath.Join(base, "app"), "")
	// 0 is not a hidden default: a --max-depth 0 passed straight through is
	// refused, as is 11.
	for _, n := range []int{11, 0} {
		d, err := Discover(context.Background(), []string{base}, MultiConfig{MaxDepth: n})
		if !errors.Is(err, ErrUsage) || len(d.Units) != 0 || d.NoConfiguration {
			t.Errorf("Discover with --max-depth %d = %+v, %v; want ErrUsage and no result", n, d, err)
		}
	}
}

// TestDiscoverWalkLimit: when the search or the walk of a PATH without a work
// tree stops at the entry limit, the discovery is marked incomplete, keeps
// the units found so far and is never "No agent configuration found".
func TestDiscoverWalkLimit(t *testing.T) {
	t.Parallel()
	t.Run("search", func(t *testing.T) {
		t.Parallel()
		base := tempRoot(t)
		makeRepo(t, filepath.Join(base, "a"), originConfig("https://example.com/acme/a"))
		for _, name := range []string{"b", "c", "d"} {
			mkdir(t, filepath.Join(base, "x", name))
		}
		makeRepo(t, filepath.Join(base, "x", "d", "late"), originConfig("https://example.com/acme/late"))
		// The root has 2 entries, x has 3: the limit of 4 stops at x.
		d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth, maxEntries: 4}, base)
		if d.Complete || d.NoConfiguration {
			t.Errorf("Complete %v NoConfiguration %v, want an incomplete discovery", d.Complete, d.NoConfiguration)
		}
		if got, want := viewUnits(t, base, d.Units), []unitView{{"example.com/acme/a", "a"}}; !reflect.DeepEqual(got, want) {
			t.Errorf("units\n got %v\nwant %v", got, want)
		}
		want := []UnitDiagnostic{{Code: DiagWalkLimitReached, Arg: 1, Path: "x", Detail: "entries"}}
		if diff := cmp.Diff(want, d.Diagnostics); diff != "" {
			t.Errorf("diagnostics (-want +got):\n%s", diff)
		}
	})
	t.Run("fallback walk", func(t *testing.T) {
		t.Parallel()
		base := tempRoot(t)
		for _, name := range []string{"f1", "f2", "f3", "f4", "f5", "f6"} {
			writeFile(t, filepath.Join(base, "d", name), "x\n")
		}
		w, err := NewWalker(WalkConfig{maxEntries: 3})
		if err != nil {
			t.Fatal(err)
		}
		d := mustDiscover(t, MultiConfig{MaxDepth: 1, Walker: w}, base)
		if d.Complete || d.NoConfiguration || d.Message() != "" {
			t.Errorf("Complete %v NoConfiguration %v Message %q, want an incomplete discovery", d.Complete, d.NoConfiguration, d.Message())
		}
		if len(d.Diagnostics) != 1 || d.Diagnostics[0].Code != DiagWalkLimitReached {
			t.Errorf("diagnostics %+v, want one walk_limit_reached", d.Diagnostics)
		}
	})
	t.Run("complete", func(t *testing.T) {
		t.Parallel()
		base := tempRoot(t)
		makeRepo(t, filepath.Join(base, "a"), originConfig("https://example.com/acme/a"))
		if d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, base); !d.Complete {
			t.Errorf("discovery within the limits is incomplete: %+v", d)
		}
	})
}

// TestDiscoverFailsClosed: a .git file without a gitdir line is an error,
// never a silently missing unit; a missing PATH is an error, never "No agent
// configuration found".
func TestDiscoverFailsClosed(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	writeFile(t, filepath.Join(base, "broken", ".git"), "not a gitdir line\n")
	if _, err := Discover(context.Background(), []string{base}, MultiConfig{MaxDepth: DefaultMaxDepth}); err == nil {
		t.Error("broken .git file: no error")
	}
	if d, err := Discover(context.Background(), []string{filepath.Join(base, "missing")}, MultiConfig{MaxDepth: DefaultMaxDepth}); err == nil || d.NoConfiguration {
		t.Errorf("missing PATH = %+v, %v; want an error", d, err)
	}
	if _, err := Discover(context.Background(), nil, MultiConfig{MaxDepth: DefaultMaxDepth}); !errors.Is(err, ErrUsage) {
		t.Errorf("no PATH: %v, want ErrUsage", err)
	}
}

// TestDiscoverUnreadable never treats a directory it cannot enumerate as
// evidence of absent configuration, including when the fallback walk is empty.
func TestDiscoverUnreadable(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		blocked   string
		exclude   bool
		withRepo  bool
		maxDepth  int
		wantUnits int
	}{
		{name: "PATH", blocked: ".", wantUnits: 1},
		{name: "child", blocked: "blocked", wantUnits: 1},
		{name: "search only", blocked: "blocked", exclude: true},
		{name: "fallback only", blocked: "a/blocked", maxDepth: 1, wantUnits: 1},
		{name: "readable sibling", blocked: "blocked", withRepo: true, wantUnits: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			base := tempRoot(t)
			blocked := filepath.Join(base, filepath.FromSlash(tt.blocked))
			mkdir(t, blocked)
			if tt.withRepo {
				makeRepo(t, filepath.Join(base, "app"), originConfig("https://example.com/acme/app"))
			}
			// Retain search permission so .git lookup succeeds, but enumeration fails.
			permtest.DenyListing(t, blocked)
			if _, err := os.ReadDir(blocked); !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("fixture must deny directory reads: %v", err)
			}
			cfg := MultiConfig{MaxDepth: tt.maxDepth}
			if cfg.MaxDepth == 0 {
				cfg.MaxDepth = DefaultMaxDepth
			}
			if tt.exclude {
				var err error
				cfg.Walker, err = NewWalker(WalkConfig{ExcludePaths: []string{tt.blocked}})
				if err != nil {
					t.Fatal(err)
				}
			}
			d, err := Discover(context.Background(), []string{base}, cfg)
			if err != nil {
				// Opening an unreadable PATH itself may fail before enumeration.
				if tt.blocked != "." || !errors.Is(err, fs.ErrPermission) || d.NoConfiguration {
					t.Fatalf("Discover = %+v, %v", d, err)
				}
				return
			}
			if d.NoConfiguration {
				t.Error("unreadable directory reported as no configuration")
			}
			if len(d.Units) != tt.wantUnits {
				t.Errorf("units = %d, want %d", len(d.Units), tt.wantUnits)
			}
			want := []UnitDiagnostic{{Code: DiagPermissionDenied, Arg: 1, Path: tt.blocked}}
			if diff := cmp.Diff(want, d.Diagnostics); diff != "" {
				t.Errorf("diagnostics (-want +got):\n%s", diff)
			}
		})
	}
}

// TestDiscoverDiagnosticArg: with several PATHs a diagnostic names the PATH
// its path is relative to; one about units of all PATHs names none.
func TestDiscoverDiagnosticArg(t *testing.T) {
	t.Parallel()
	var bases []string
	for range 3 {
		base := tempRoot(t)
		makeRepo(t, filepath.Join(base, "a"), originConfig("https://example.com/acme/app"))
		bases = append(bases, base)
	}
	for _, base := range bases[1:] {
		for _, name := range []string{"b", "c", "d"} {
			mkdir(t, filepath.Join(base, "x", name))
		}
	}
	d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth, maxEntries: 4}, bases...)
	want := []UnitDiagnostic{
		{Code: DiagWalkLimitReached, Arg: 2, Path: "x", Detail: "entries"},
		{Code: DiagWalkLimitReached, Arg: 3, Path: "x", Detail: "entries"},
		{Code: DiagDuplicateUnitID, Unit: "example.com/acme/app#2", Detail: "example.com/acme/app"},
		{Code: DiagDuplicateUnitID, Unit: "example.com/acme/app#3", Detail: "example.com/acme/app"},
	}
	if diff := cmp.Diff(want, d.Diagnostics); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// listingFS records how many entries the search asks for in each directory
// and runs before ahead of each listing.
type listingFS struct {
	walkFS
	asked  map[string]int
	before func(name string)
}

func (f listingFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	f.asked[name] = n
	if f.before != nil {
		f.before(name)
	}
	return f.walkFS.ReadDir(name, n)
}

func searchFS(t *testing.T, base string) listingFS {
	t.Helper()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return listingFS{walkFS: rootFS{root}, asked: map[string]int{}}
}

// TestSearchBoundsListing: a directory is listed up to one entry more than
// the rest of the entry limit, never in full, and one that exceeds the limit
// gives no unit, whatever the order of its listing.
func TestSearchBoundsListing(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	mkdir(t, filepath.Join(base, "x"))
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		makeRepo(t, filepath.Join(base, "x", name), "")
	}
	fsys := searchFS(t, base)
	var diags []UnitDiagnostic
	units, err := search(context.Background(), fsys, base, DefaultMaxDepth, 4, &diags)
	if err != nil || len(units) != 0 {
		t.Errorf("search = %v, %v; want no unit and no error", units, err)
	}
	if diff := cmp.Diff(map[string]int{".": 5, "x": 4}, fsys.asked); diff != "" {
		t.Errorf("entries asked for (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]UnitDiagnostic{{Code: DiagWalkLimitReached, Path: "x", Detail: "entries"}}, diags); diff != "" {
		t.Errorf("diagnostics (-want +got):\n%s", diff)
	}
}

// TestSearchStaysInPath: a symbolic link to a directory is not followed, and
// a directory replaced by a link out of the PATH during the search is an
// error, never a listing of the link's target.
func TestSearchStaysInPath(t *testing.T) {
	t.Parallel()
	outside := tempRoot(t)
	makeRepo(t, filepath.Join(outside, "app"), "")
	base := tempRoot(t)
	mkdir(t, filepath.Join(base, "x"))
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if d := mustDiscover(t, MultiConfig{MaxDepth: DefaultMaxDepth}, base); len(d.Units) != 0 {
		t.Errorf("units %+v through a symbolic link, want none", d.Units)
	}

	fsys := searchFS(t, base)
	fsys.before = func(name string) {
		if name != "x" {
			return
		}
		if err := os.Remove(filepath.Join(base, "x")); err != nil {
			t.Errorf("Remove: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(base, "x")); err != nil {
			t.Errorf("Symlink: %v", err)
		}
	}
	var diags []UnitDiagnostic
	if units, err := search(context.Background(), fsys, base, DefaultMaxDepth, MaxWalkEntries, &diags); err == nil {
		t.Errorf("search = %+v with diagnostics %+v, want an error", units, diags)
	}
}

// TestWalkUnitsStopsAfterFailure: a failed unit cancels the units after it
// and no further unit starts; the units before it run on, so the error is
// that of the first failing unit in unit order.
func TestWalkUnitsStopsAfterFailure(t *testing.T) {
	t.Parallel()
	units := make([]Unit, 10)
	for i := range units {
		units[i] = Unit{ID: string(rune('a' + i))}
	}
	errFirst, errSecond := errors.New("first"), errors.New("second")
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int64
		var firstCanceled, thirdCanceled atomic.Bool
		failSecond, finishFirst := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := walkUnits(context.Background(), units, 3, func(ctx context.Context, u Unit) (WalkResult, error) {
				started.Add(1)
				switch u.ID {
				case "a":
					<-finishFirst
					firstCanceled.Store(ctx.Err() != nil)
					return WalkResult{}, errFirst
				case "b":
					<-failSecond
					return WalkResult{}, errSecond
				}
				<-ctx.Done()
				thirdCanceled.Store(true)
				return WalkResult{}, ctx.Err()
			})
			done <- err
		}()
		synctest.Wait()
		close(failSecond)
		synctest.Wait()
		if !thirdCanceled.Load() {
			t.Error("the unit after the failed one was not cancelled")
		}
		close(finishFirst)
		if err := <-done; !errors.Is(err, errFirst) {
			t.Errorf("error %v, want the first in unit order", err)
		}
		if firstCanceled.Load() {
			t.Error("the unit before the failed one was cancelled")
		}
		if got := started.Load(); got != 3 {
			t.Errorf("%d units started, want 3", got)
		}
	})
}

// TestWalkUnits: units are walked with at most min(GOMAXPROCS, 8)
// goroutines (scan-engine §1.2 item 1); results stay in unit order and the
// first error in unit order is returned.
func TestWalkUnits(t *testing.T) {
	t.Parallel()
	units := make([]Unit, 40)
	for i := range units {
		units[i] = Unit{ID: string(rune('a' + i%26)), Root: string(rune('A' + i%26))}
	}
	limit := min(runtime.GOMAXPROCS(0), 8)
	if WalkConcurrency() != limit {
		t.Errorf("WalkConcurrency() = %d, want %d", WalkConcurrency(), limit)
	}
	// Walkers block on a barrier. synctest.Wait returns only when every
	// goroutine of the bubble is blocked, so without the bound all 40 walkers
	// would be inside walk at that point; with it, exactly limit are.
	synctest.Test(t, func(t *testing.T) {
		var active atomic.Int64
		release := make(chan struct{})
		type outcome struct {
			res []WalkResult
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			res, err := WalkUnits(context.Background(), units, func(_ context.Context, u Unit) (WalkResult, error) {
				active.Add(1)
				<-release
				active.Add(-1)
				return WalkResult{FilesExamined: int(u.ID[0]), Complete: true}, nil
			})
			done <- outcome{res, err}
		}()
		for released := 0; released < len(units); released++ {
			synctest.Wait()
			want := int64(min(limit, len(units)-released))
			if got := active.Load(); got != want {
				t.Fatalf("after %d releases: %d walkers active, want %d", released, got, want)
			}
			release <- struct{}{}
		}
		o := <-done
		if o.err != nil {
			t.Fatalf("WalkUnits: %v", o.err)
		}
		if len(o.res) != len(units) {
			t.Fatalf("%d results for %d units", len(o.res), len(units))
		}
		for i, r := range o.res {
			if r.FilesExamined != int(units[i].ID[0]) {
				t.Errorf("result %d belongs to another unit", i)
			}
		}
	})

	errA, errB := errors.New("a"), errors.New("b")
	_, err := WalkUnits(context.Background(), units[:3], func(_ context.Context, u Unit) (WalkResult, error) {
		switch u.ID {
		case "b":
			return WalkResult{}, errA
		case "c":
			return WalkResult{}, errB
		}
		return WalkResult{Complete: true}, nil
	})
	if !errors.Is(err, errA) {
		t.Errorf("error %v, want the first in unit order", err)
	}
}
