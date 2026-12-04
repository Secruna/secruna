// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"cmp"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// TestPropertyKeyOrder: permuting, duplicating and (for headers) re-casing the environment and
// header names never changes the identity.
func TestPropertyKeyOrder(t *testing.T) {
	t.Parallel()
	rng := newPermuter(9, 2026)
	for _, v := range loadVectors(t).LaunchID {
		e, c := v.entry()
		keys := []string{"DEBUG", "API_URL", "a", "Z", "é", "LOG_LEVEL"}
		e.EnvKeys = append(append([]string{}, e.EnvKeys...), keys...)
		e.HeaderKeys = append(append([]string{}, e.HeaderKeys...), "X-Team", "accept", "Authorization")
		base, err := LaunchID(e, c)
		if err != nil {
			t.Fatalf("%s: LaunchID: %v", v.ID, err)
		}
		for i := range 50 {
			p := e
			p.EnvKeys = shuffled(rng, e.EnvKeys)
			p.HeaderKeys = shuffled(rng, e.HeaderKeys)
			if i%2 == 1 {
				p.EnvKeys = append(p.EnvKeys, p.EnvKeys[0])
				p.HeaderKeys = append(p.HeaderKeys, strings.ToUpper(p.HeaderKeys[0]))
			}
			got, err := LaunchID(p, c)
			if err != nil {
				t.Fatalf("%s permutation %d: %v", v.ID, i, err)
			}
			if got.ID != base.ID || string(got.Canonical) != string(base.Canonical) {
				t.Fatalf("%s permutation %d: id %s, want %s", v.ID, i, got.ID, base.ID)
			}
		}
	}
}

// permuter is a deterministic SplitMix64 sequence for test permutations: it replaces
// math/rand, so no gosec suppression is needed. It is not used for anything but test order.
type permuter struct{ state uint64 }

func newPermuter(seed, stream uint64) *permuter {
	return &permuter{state: seed ^ stream*0x9e3779b97f4a7c15}
}

func (p *permuter) next() uint64 {
	p.state += 0x9e3779b97f4a7c15
	z := p.state
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// shuffled returns in ordered by one random key per element, a uniform permutation.
func shuffled(p *permuter, in []string) []string {
	type keyed struct {
		k uint64
		s string
	}
	ks := make([]keyed, 0, len(in))
	for _, s := range in {
		ks = append(ks, keyed{p.next(), s})
	}
	slices.SortStableFunc(ks, func(a, b keyed) int { return cmp.Compare(a.k, b.k) })
	out := make([]string, 0, len(in))
	for _, k := range ks {
		out = append(out, k.s)
	}
	return out
}

// importWalk follows every import inside module from start and reports each package of the
// module that imports a forbidden package, and each import from outside the module and outside
// the standard library (it cannot be inspected, so it fails closed). Only the standard-library
// packages currently used for identity computation are leaves. Their APIs still need inspection:
// for example, fmt reaches os internally and this import check cannot distinguish its calls.
func importWalk(start, module string, importsOf func(pkg string) ([]string, error)) ([]string, error) {
	// Unknown standard-library imports fail closed too: packages such as archive/zip and
	// debug/elf expose file-opening functions without being named os or io/fs.
	stdlibLeaves := map[string]bool{
		"bytes": true, "crypto/sha256": true, "encoding": true, "encoding/json": true,
		"errors": true, "fmt": true, "math": true, "reflect": true, "regexp": true,
		"slices": true, "strconv": true, "strings": true, "unicode": true,
		"unicode/utf16": true, "unicode/utf8": true,
	}
	var bad []string
	seen := map[string]bool{}
	queue := []string{start}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		imps, err := importsOf(pkg)
		if err != nil {
			return nil, err
		}
		for _, imp := range imps {
			switch {
			case imp == module || strings.HasPrefix(imp, module+"/"):
				queue = append(queue, imp)
			case strings.Contains(strings.SplitN(imp, "/", 2)[0], "."):
				bad = append(bad, pkg+" imports "+imp+" from outside the module")
			case !stdlibLeaves[imp]:
				bad = append(bad, pkg+" imports "+imp)
			}
		}
	}
	return bad, nil
}

// sourceImports returns the imports of the non-test Go files in dir.
func sourceImports(dir string) ([]string, error) {
	return sourceImportsFS(os.DirFS(dir), ".")
}

func sourceImportsFS(source fs.FS, dir string) ([]string, error) {
	files, err := fs.ReadDir(source, dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	var out []string
	sources := 0
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file := strings.TrimPrefix(dir+"/"+name, "./")
		raw, err := fs.ReadFile(source, file)
		if err != nil {
			return nil, err
		}
		af, err := parser.ParseFile(fset, file, raw, parser.ImportsOnly)
		if err != nil {
			return nil, err
		}
		sources++
		for _, imp := range af.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			out = append(out, path)
		}
	}
	if sources == 0 {
		return nil, errors.New("no source files in " + dir)
	}
	return out, nil
}

// TestPropertyNoFileSystem rejects unreviewed imports throughout the
// module's dependency graph. This static check does not inspect standard-library internals or
// inject a failing file system into LaunchID; the §8.2 API has no file-system parameter.
// The second assertion checks lexical normalisation of paths without creating them.
func TestPropertyNoFileSystem(t *testing.T) {
	t.Parallel()
	gomod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindSubmatch(gomod)
	if m == nil {
		t.Fatal("no module line in go.mod")
	}
	module := string(m[1])
	const self = "pkg/mcpid"
	walked := 0
	bad, err := importWalk(module+"/"+self, module, func(pkg string) ([]string, error) {
		walked++
		return sourceImports("../../" + strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/"))
	})
	if err != nil {
		t.Fatalf("walk imports: %v", err)
	}
	for _, b := range bad {
		t.Error(b)
	}
	if walked < 2 {
		t.Fatalf("walked %d packages; the walk did not reach the module's dependencies", walked)
	}
	got, err := LaunchID(Entry{
		Command: "/nonexistent.test/a/./b/../bin/server",
		Args:    []string{"/nonexistent.test/ws/x/../y", "../up/./z"},
	}, Context{Home: "/nonexistent.test", Workspace: "/nonexistent.test/ws"})
	if err != nil {
		t.Fatalf("LaunchID: %v", err)
	}
	const want = `{"args":["<workspace>/y","../up/z"],"cmd":"server","cmd_dir":"<home>/a/bin","env_keys":[],"t":"stdio"}`
	if string(got.Canonical) != want {
		t.Errorf("canonical\n got %s\nwant %s", got.Canonical, want)
	}
}

// TestImportWalkCatchesTransitive: the walk fails when a forbidden import sits one module package
// away, when a dependency comes from outside the module, and when a package cannot be read.
func TestImportWalkCatchesTransitive(t *testing.T) {
	t.Parallel()
	const mod = "example.com/m"
	graph := map[string][]string{
		mod + "/pkg/mcpid":  {"strings", mod + "/pkg/canon"},
		mod + "/pkg/canon":  {"fmt", mod + "/pkg/helper"},
		mod + "/pkg/helper": {"os"},
	}
	importsOf := func(p string) ([]string, error) {
		imps, ok := graph[p]
		if !ok {
			return nil, errors.New("unreadable " + p)
		}
		return imps, nil
	}
	bad, err := importWalk(mod+"/pkg/mcpid", mod, importsOf)
	if err != nil || len(bad) != 1 || bad[0] != mod+"/pkg/helper imports os" {
		t.Errorf("transitive os: bad %q err %v", bad, err)
	}
	graph[mod+"/pkg/helper"] = []string{"github.com/x/fsutil"}
	if bad, _ := importWalk(mod+"/pkg/mcpid", mod, importsOf); len(bad) != 1 {
		t.Errorf("outside import: bad %q", bad)
	}
	graph[mod+"/pkg/helper"] = []string{mod + "/pkg/missing"}
	if _, err := importWalk(mod+"/pkg/mcpid", mod, importsOf); err == nil {
		t.Error("unreadable package: no error")
	}
}

// TestImportWalkRejectsIndirectIO covers standard-library entry points that can reach files
// or sockets without an explicit os or net import in a module package.
func TestImportWalkRejectsIndirectIO(t *testing.T) {
	t.Parallel()
	const mod = "example.com/m"
	for _, imp := range []string{"crypto/x509", "mime", "os/user", "time/tzdata", "net/rpc", "net/http/httputil", "log", "flag"} {
		t.Run(imp, func(t *testing.T) {
			bad, err := importWalk(mod+"/pkg/mcpid", mod, func(pkg string) ([]string, error) {
				if pkg == mod+"/pkg/mcpid" {
					return []string{mod + "/pkg/helper"}, nil
				}
				return []string{imp}, nil
			})
			if err != nil || len(bad) != 1 || bad[0] != mod+"/pkg/helper imports "+imp {
				t.Fatalf("indirect I/O import: bad %q err %v", bad, err)
			}
		})
	}
}

// TestImportWalkRejectsUnreviewedStdlib covers file-opening entry points omitted from
// the original deny list, both directly and through an in-module dependency.
func TestImportWalkRejectsUnreviewedStdlib(t *testing.T) {
	t.Parallel()
	const mod = "example.com/m"
	for _, imp := range []string{"archive/zip", "debug/elf", "debug/macho", "debug/pe", "debug/buildinfo", "go/build", "go/parser", "testing", "unknownstdlib"} {
		for _, viaHelper := range []bool{false, true} {
			t.Run(imp+"/helper="+strconv.FormatBool(viaHelper), func(t *testing.T) {
				start := mod + "/pkg/mcpid"
				caller := start
				if viaHelper {
					caller = mod + "/pkg/canon"
				}
				bad, err := importWalk(start, mod, func(pkg string) ([]string, error) {
					if pkg != caller {
						return []string{caller}, nil
					}
					return []string{imp}, nil
				})
				if err != nil || len(bad) != 1 || bad[0] != caller+" imports "+imp {
					t.Fatalf("unreviewed stdlib import: bad %q err %v", bad, err)
				}
			})
		}
	}
}

// TestSourceImportWalk exercises the source reader as well as the graph traversal.
// In particular, an I/O import in canon must be detected without changing mcpid's imports.
func TestSourceImportWalk(t *testing.T) {
	t.Parallel()
	const module = "example.com/m"
	for _, imp := range []string{"os", "io/fs", "syscall", "os/exec", "net"} {
		t.Run(imp, func(t *testing.T) {
			files := fstest.MapFS{
				"pkg/mcpid/launch.go": {Data: []byte("package mcpid\nimport \"example.com/m/pkg/canon\"\n")},
				"pkg/canon/canon.go":  {Data: []byte("package canon\nimport " + strconv.Quote(imp) + "\n")},
			}
			bad, err := importWalk(module+"/pkg/mcpid", module, func(pkg string) ([]string, error) {
				return sourceImportsFS(files, strings.TrimPrefix(pkg, module+"/"))
			})
			if err != nil || len(bad) != 1 || bad[0] != module+"/pkg/canon imports "+imp {
				t.Fatalf("transitive source import: bad %q err %v", bad, err)
			}
		})
	}
}

type failingSourceFS struct{ calls int }

func (f *failingSourceFS) Open(string) (fs.File, error) {
	f.calls++
	return nil, fs.ErrPermission
}

// TestSourceImportWalkFailsClosed checks the static guard's filesystem, not LaunchID:
// unavailable source must never be interpreted as a dependency with no I/O imports.
func TestSourceImportWalkFailsClosed(t *testing.T) {
	t.Parallel()
	files := &failingSourceFS{}
	_, err := importWalk("example.com/m/pkg/mcpid", "example.com/m", func(string) ([]string, error) {
		return sourceImportsFS(files, "pkg/mcpid")
	})
	if !errors.Is(err, fs.ErrPermission) || files.calls != 1 {
		t.Fatalf("denied filesystem: calls %d err %v", files.calls, err)
	}
	for name, files := range map[string]fstest.MapFS{
		"empty":         {},
		"no Go sources": {"README.md": {Data: []byte("No implementation")}},
		"only tests":    {"launch_test.go": {Data: []byte("package mcpid")}},
		"unparseable":   {"launch.go": {Data: []byte("not Go")}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := sourceImportsFS(files, "."); err == nil {
				t.Fatal("uninspectable package accepted")
			}
		})
	}
}
