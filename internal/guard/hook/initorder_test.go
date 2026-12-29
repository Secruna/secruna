// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const modulePath = "github.com/secruna/secruna"

// initAllowList is the reviewed list of guard-runtime §2.1 rule 3: the
// standard-library packages on the hook's import graph that declare init().
// Outside the standard library only the pinned prototype exceptions below are allowed. Adding an entry is
// a review decision: say what the init() does and why the hook can afford it.
func initAllowList() []string {
	return []string{
		"go.yaml.in/yaml/v3",
		"github.com/santhosh-tekuri/jsonschema/v6",
		"golang.org/x/text/internal/catmsg",
		"golang.org/x/text/internal/language/compact",
		"golang.org/x/text/internal/number",
		"golang.org/x/text/language",
		// The session record (guard-runtime §5: a JSON file named by SHA-256 of the
		// conversation id). None of these inits reads a file, starts a goroutine or allocates
		// more than a few table entries.
		"context",                         // closes the one channel that every already-cancelled context shares
		"crypto/internal/fips140",         // reads the fips140 GODEBUG setting into two booleans
		"crypto/internal/fips140/aes",     // names the CPU implementation; its self-test runs only in FIPS mode
		"crypto/internal/fips140/aes/gcm", // as aes
		"crypto/internal/fips140/check",   // returns at once unless FIPS mode is on
		"crypto/internal/fips140/drbg",    // self-test that runs only in FIPS mode
		"crypto/internal/fips140/hmac",    // self-test that runs only in FIPS mode
		"crypto/internal/fips140/sha256",  // names the CPU implementation; its self-test runs only in FIPS mode
		"crypto/internal/fips140/sha3",    // as sha256
		"crypto/internal/fips140/sha512",  // as sha256
		"crypto/sha256",                   // registers SHA-224 and SHA-256 in the table of crypto.Hash
		"encoding/json",                   // hands five functions to the shared JSON internals (version 2 bridge)
		"encoding/json/v2",                // hands one option look-up function to the shared JSON internals

		"internal/bytealg", // sets the substring-search cut-over length from the CPU feature bits
		"internal/godebug", // registers the GODEBUG update callbacks with the runtime
		"os",               // fills os.Args from the runtime (Windows: splits the command line)
		"regexp",           // fills a 16-byte array of QuoteMeta's metacharacter bitmask; no I/O, no allocation
		"runtime",          // the start-up of the Go runtime itself
		"sync",             // registers the pool clean-up with the collector; checks one struct size
		"syscall",          // unix: reads and raises the soft limit of open files; sets the execve wrapper
	}
}

// Project decision: a deliberate prototype gate exception under SDL §3.5.
// The same source initialisers are selected on all five release platforms; the graph test
// checks each platform and pins versions. Remove these exceptions before external release.
// YAML builds scalar/tag lookup tables and caches a reflection type. JSON Schema compiles
// its embedded draft 4/6/7/2019/2020 schemas and vocabularies (loader.go serves these locally).
// x/text builds message handlers, compact language tags, decimal scales and language aliases.
// These allocate local tables, including regexp compilation in schema initialisation; no
// goroutine, child process, filesystem lookup or network request is started by these inits.
// Startup cost belongs in the profiling and the reference-machine evidence.
func auditedInitializers() map[string]string {
	return map[string]string{
		"go.yaml.in/yaml/v3":                          "v3.0.6",
		"github.com/santhosh-tekuri/jsonschema/v6":    "v6.0.3",
		"golang.org/x/text/internal/catmsg":           "v0.44.0",
		"golang.org/x/text/internal/language/compact": "v0.44.0",
		"golang.org/x/text/internal/number":           "v0.44.0",
		"golang.org/x/text/language":                  "v0.44.0",
	}
}

// forbiddenOnHookGraph lists what the fast path must never link through the
// hook package (guard-runtime §2.1 rule 2, tech-stack §11 row 3).
func forbiddenOnHookGraph() []string {
	return []string{
		"net/http",
		"github.com/spf13/cobra",
		"go.yaml.in/yaml",
		modulePath + "/internal/cli",
		modulePath + "/internal/scan",
	}
}

// releasePlatforms are the platforms of tech-stack §4. The graph is listed
// for each, so that the result does not depend on the machine running the test.
func releasePlatforms() [][2]string {
	return [][2]string{
		{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"},
	}
}

// goCommand runs go offline: GOTOOLCHAIN=local and GOPROXY=off refuse a toolchain or
// module download, so a go on PATH that is not the toolchain running this test fails
// instead of fetching one (a toolchain switch puts its own go first on PATH).
func goCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Env = append(cmd.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off")

	return cmd
}

type listedPackage struct {
	ImportPath string
	Dir        string
	Standard   bool
	GoFiles    []string
	CgoFiles   []string
	Module     *struct{ Version string }
}

// importGraph returns the package in dir and its transitive imports for one platform.
func importGraph(t *testing.T, dir, goos, goarch string) []listedPackage {
	t.Helper()

	cmd := goCommand(t, "list", "-deps", "-json=ImportPath,Dir,Standard,GoFiles,CgoFiles,Module", dir)
	cmd.Env = append(cmd.Env, "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s (%s/%s): %v: %s", dir, goos, goarch, err, stderr.String())
	}

	var pkgs []listedPackage

	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("go list output: %v", err)
		}

		pkgs = append(pkgs, p)
		if version, audited := auditedInitializers()[p.ImportPath]; audited && (p.Module == nil || p.Module.Version != version) {
			t.Fatalf("initializer exception %s no longer matches audited version %s", p.ImportPath, version)
		}
	}

	if len(pkgs) == 0 {
		t.Fatalf("go list %s (%s/%s): no package", dir, goos, goarch)
	}

	return pkgs
}

// declaresInit reports whether a Go source file declares a package-level init().
func declaresInit(t *testing.T, path string) bool {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" {
			return true
		}
	}

	return false
}

// initCalls returns the calls that the package-level var initialisers of a Go
// source file make when the package is initialised, as "file:line callee"
// (guard-runtime §2.1 rule 3: regular-expression compilation or decoding of
// an embedded rule pack in a var declaration runs as early as an init()). A
// call inside a function literal does not run at initialisation and is not
// reported. A type conversion is syntactically a call and is reported too; the
// allow-list then names it.
func initCalls(t *testing.T, path string) []string {
	t.Helper()

	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var calls []string

	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}

		for _, spec := range gen.Specs {
			for _, value := range spec.(*ast.ValueSpec).Values {
				ast.Inspect(value, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.FuncLit:
						return false
					case *ast.CallExpr:
						pos := fset.Position(n.Pos())
						calls = append(calls, fmt.Sprintf("%s:%d %s", filepath.Base(pos.Filename), pos.Line, callee(n.Fun)))
					}

					return true
				})
			}
		}
	}

	return calls
}

// callee renders the function of a call: "name", "pkg.Name" or the node type.
func callee(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return callee(f.X) + "." + f.Sel.Name
	case *ast.IndexExpr:
		return callee(f.X)
	default:
		return fmt.Sprintf("%T", fun)
	}
}

// cheapInitCalls are the callees that a package-level var initialiser of this
// module may call: errors.New allocates one small value; sync.OnceValues only
// wraps a function that runs on first use, not at initialisation. Adding an
// entry is a review decision, as for initAllowList.
func cheapInitCalls() []string {
	return []string{
		"errors.New",
		"sync.OnceValues",
	}
}

// initWorkBaseline pins the package-level initialiser work of this module that
// existed when the check was added: "file callee" and the
// number of such calls in the file. The entries marked "hook graph" run on
// every hook call. Each is follow-up debt: move the compilation behind
// sync.OnceValue in the owning package and delete the entry. Never add one.
func initWorkBaseline() map[string]int {
	const (
		mcpid  = modulePath + "/pkg/mcpid/"
		policy = modulePath + "/pkg/policy/"
		scan   = modulePath + "/internal/scan/"
		must   = " regexp.MustCompile"
	)

	return map[string]int{
		mcpid + "coordinates.go" + must:              7,  // hook graph
		mcpid + "launchers.go" + must:                1,  // hook graph
		mcpid + "normalise.go" + must:                13, // hook graph
		policy + "parse.go" + must:                   4,  // hook graph
		modulePath + "/internal/cli/scan.go" + must:  1,
		scan + "baseline/suppress.go" + must:         3,
		scan + "parse/model_docs.go" + must:          1,
		scan + "parse/model_gha_step.go" + must:      4,
		scan + "parse/model_gha_workflow.go" + must:  2,
		scan + "parse/model_permission.go" + must:    1,
		scan + "parse/yaml.go" + must:                1,
		scan + "report/deterministic.go" + must:      1,
		scan + "rules/detect_gha_checkout.go" + must: 5,
		scan + "rules/select.go" + must:              1,
		scan + "rules/validate.go" + must:            1,
		scan + "versions/parse.go" + must:            1,
	}
}

// initWorkInModule counts the calls that package-level var initialisers of
// this module's packages make outside cheapInitCalls, per "file callee", for
// the package in dir and its imports on every release platform. Packages
// outside the module are covered by the init() check and the audited
// exceptions.
func initWorkInModule(t *testing.T, dir string) map[string]int {
	t.Helper()

	found := map[string]bool{}

	for _, platform := range releasePlatforms() {
		for _, pkg := range importGraph(t, dir, platform[0], platform[1]) {
			if pkg.Standard || !strings.HasPrefix(pkg.ImportPath, modulePath+"/") {
				continue
			}

			for _, name := range slices.Concat(pkg.GoFiles, pkg.CgoFiles) {
				for _, call := range initCalls(t, filepath.Join(pkg.Dir, name)) {
					if !slices.Contains(cheapInitCalls(), call[strings.LastIndexByte(call, ' ')+1:]) {
						found[pkg.ImportPath+"/"+call] = true // file:line callee; the platforms share files
					}
				}
			}
		}
	}

	counts := map[string]int{}

	for call := range found {
		file, rest, _ := strings.Cut(call, ":")
		_, name, _ := strings.Cut(rest, " ")
		counts[file+" "+name]++
	}

	return counts
}

// initGraph is what TestInitOrder reads from the import graph of one package
// over every release platform.
type initGraph struct {
	packages  []string // every import path, sorted
	withInit  []string // import paths that declare init(), sorted
	nonStdlib map[string]bool
}

func loadInitGraph(t *testing.T, dir string) initGraph {
	t.Helper()

	all, with, graph := map[string]bool{}, map[string]bool{}, initGraph{nonStdlib: map[string]bool{}}
	parsed := map[string]bool{}

	for _, platform := range releasePlatforms() {
		for _, pkg := range importGraph(t, dir, platform[0], platform[1]) {
			all[pkg.ImportPath] = true

			if !pkg.Standard {
				graph.nonStdlib[pkg.ImportPath] = true
			}

			for _, name := range slices.Concat(pkg.GoFiles, pkg.CgoFiles) {
				path := filepath.Join(pkg.Dir, name)

				declares, seen := parsed[path]
				if !seen {
					declares = declaresInit(t, path)
					parsed[path] = declares
				}

				if declares {
					with[pkg.ImportPath] = true
				}
			}
		}
	}

	for path := range all {
		graph.packages = append(graph.packages, path)
	}

	for path := range with {
		graph.withInit = append(graph.withInit, path)
	}

	slices.Sort(graph.packages)
	slices.Sort(graph.withInit)

	return graph
}

// violations returns the packages that declare init() and are not allowed:
// every package outside the standard library, and every standard-library
// package that is not on the allow-list.
func (g initGraph) violations(allow []string) []string {
	var out []string

	for _, path := range g.withInit {
		_, audited := auditedInitializers()[path]
		if (g.nonStdlib[path] && !audited) || !slices.Contains(allow, path) {
			out = append(out, path)
		}
	}

	return out
}

// binaryDir is package main of the secruna binary, relative to this package.
const binaryDir = "../../../cmd/secruna"

// binaryMainImports is the reviewed list of what package main of the secruna
// binary imports. Go links and initialises every package of the binary before
// main() runs, so a new import there (net/http, a YAML module, anything with
// package-level work) is paid by every hook call (tech-stack §11 row 3).
func binaryMainImports() []string {
	return []string{
		"context",
		"fmt",
		"github.com/secruna/secruna/internal/cli",
		"github.com/secruna/secruna/internal/guard/hook",
		"io",
		"os",
	}
}

// binarySlowPathInitAllowList pins the packages that declare init() and are
// linked into the binary only for the slow path (internal/cli and what it
// imports). One binary serves both paths (FR-3.5), so Go runs these inits on
// the fast path too; the list makes every addition a review decision until the
// startup cost is measured (profiling and reference-machine evidence).
func binarySlowPathInitAllowList() []string {
	return []string{
		// Standard library: TLS, HTTP and X.509 for the control client and the MCP server.
		"crypto/internal/fips140/bigmod",
		"crypto/internal/fips140/hkdf",
		"crypto/internal/fips140/nistec",
		"crypto/internal/fips140/tls12",
		"crypto/internal/fips140/tls13",
		"crypto/md5",
		"crypto/sha1",
		"crypto/sha3",
		"crypto/sha512",
		"crypto/tls/internal/fips140tls",
		"crypto/x509",
		"encoding/gob",
		"flag",
		// Third party, Linux Secret Service backend of the device key (go.mod pins v5.2.2); reviewed:
		// init() detects the byte order and registers transport constructors without calling them; no
		// connection, secret load or process launch. It runs before hook dispatch on every call and takes
		// about 0.005 ms and 14 allocations (GODEBUG=inittrace=1, linux/amd64 developer machine).
		"github.com/godbus/dbus/v5",
		// Third party: MCP SDK and its JSON Schema and JSON packages; TOML parser of Scan.
		"github.com/google/jsonschema-go/jsonschema",
		"github.com/modelcontextprotocol/go-sdk/internal/mcpgodebug",
		"github.com/modelcontextprotocol/go-sdk/mcp",
		"github.com/pelletier/go-toml/v2/unstable",
		"github.com/segmentio/encoding/json",
		// Third party, Linux Secret Service client (go.mod pins v0.2.8); reviewed: init() assigns the
		// provider value only; no connection, secret load or process launch. It runs before hook dispatch;
		// the same trace reports 0 ms and no allocation.
		"github.com/zalando/go-keyring",
		"golang.org/x/sys/cpu",
		// Standard library: networking, logging, templates.
		"internal/routebsd",
		"log",
		"log/slog",
		"mime",
		"net",
		"net/http",
		"net/http/internal/http2",
		"text/template/parse",
		"vendor/golang.org/x/sys/cpu",
		"vendor/golang.org/x/text/secure/bidirule",
	}
}

// directImports lists the non-test imports of the package in dir, sorted.
func directImports(t *testing.T, dir string) []string {
	t.Helper()

	cmd := goCommand(t, "list", "-f", "{{range .Imports}}{{.}}\n{{end}}", dir)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v: %s", dir, err, stderr.String())
	}

	imports := strings.Fields(string(out))
	slices.Sort(imports)

	return imports
}

// unexpectedDirectImports returns the imports that are not on binaryMainImports.
func unexpectedDirectImports(imports []string) []string {
	var out []string

	for _, path := range imports {
		if !slices.Contains(binaryMainImports(), path) {
			out = append(out, path)
		}
	}

	return out
}

// slowPathInitializers returns the packages of the binary graph that declare
// init() and are not on the hook graph, sorted.
func slowPathInitializers(binary, hookGraph initGraph) []string {
	out := []string{}

	for _, path := range binary.withInit {
		if !slices.Contains(hookGraph.withInit, path) {
			out = append(out, path)
		}
	}

	return out
}

// TestInitOrder is the structure test of guard-runtime §2.1 rule 3: no
// package on the import graph of internal/guard/hook declares an init() outside
// the reviewed standard-library allow-list, and the graph holds no CLI, YAML,
// Scan or HTTP package (tech-stack §11 row 3).
func TestInitOrder(t *testing.T) {
	t.Parallel()

	t.Run("hook graph declares no init outside the allow-list", func(t *testing.T) {
		t.Parallel()

		graph := loadInitGraph(t, ".")

		if got := graph.violations(initAllowList()); len(got) != 0 {
			t.Errorf("packages on the hook import graph that declare init() and are not on the allow-list:\n  %s",
				strings.Join(got, "\n  "))
		}

		// A stale entry would let a later import in without a review.
		for _, allowed := range initAllowList() {
			if !slices.Contains(graph.withInit, allowed) {
				t.Errorf("allow-list entry %q is not a package with init() on the hook import graph; remove it", allowed)
			}
		}

		for _, pkg := range graph.packages {
			for _, forbidden := range forbiddenOnHookGraph() {
				if pkg == "go.yaml.in/yaml/v3" && forbidden == "go.yaml.in/yaml" {
					continue
				} // Exact audited path only; other YAML packages remain forbidden.
				if pkg == forbidden || strings.HasPrefix(pkg, forbidden+"/") {
					t.Errorf("the hook import graph contains %q (forbidden: %q)", pkg, forbidden)
				}
			}
		}
	})

	t.Run("binary links nothing with init beyond the hook graph and the reviewed slow path", func(t *testing.T) {
		t.Parallel()

		if got := unexpectedDirectImports(directImports(t, binaryDir)); len(got) != 0 {
			t.Errorf("package main of the secruna binary imports %q beyond its reviewed list; Go initialises "+
				"every linked package before main() dispatches the hook (tech-stack.md §11 row 3)", got)
		}

		hookGraph := loadInitGraph(t, ".")
		binary := loadInitGraph(t, binaryDir)

		got := slowPathInitializers(binary, hookGraph)
		if want := binarySlowPathInitAllowList(); !slices.Equal(got, want) {
			t.Errorf("packages with init() linked into the binary outside the hook graph:\n  got  %q\n  want %q\n"+
				"a new entry is a review decision (tech-stack.md §11 row 3); a missing one is a stale entry",
				got, want)
		}
	})

	t.Run("no package-level initialiser of the module does work on the binary graph", func(t *testing.T) {
		t.Parallel()

		// The binary graph contains the hook graph, so this covers the fast path
		// and also internal/cli: a cobra tree built in a package-level var would
		// be built before main() dispatches the hook.
		if diff := cmp.Diff(initWorkBaseline(), initWorkInModule(t, binaryDir)); diff != "" {
			t.Errorf("package-level var initialisers that call more than %q (guard-runtime.md §2.1 rule 3) "+
				"differ from the pinned baseline (-baseline +found); a new one is init work on every hook "+
				"call, a missing one is a stale entry:\n%s", cheapInitCalls(), diff)
		}
	})

	t.Run("a package-level initialiser that does work is reported", func(t *testing.T) {
		t.Parallel()

		want := map[string]int{modulePath + "/internal/guard/hook/testdata/initorder/varwork/varwork.go regexp.MustCompile": 1}
		if diff := cmp.Diff(want, initWorkInModule(t, "./testdata/initorder/varwork")); diff != "" {
			t.Errorf("initWorkInModule (-want +got):\n%s", diff)
		}
	})

	t.Run("the graph is listed offline with the running toolchain", func(t *testing.T) {
		t.Parallel()

		cmd := goCommand(t, "version")
		for _, pin := range []string{"GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off"} {
			key, _, _ := strings.Cut(pin, "=")
			effective := ""
			for _, kv := range cmd.Env {
				if strings.HasPrefix(kv, key+"=") {
					effective = kv // the last entry wins
				}
			}
			if effective != pin {
				t.Errorf("the effective %s of the go command is not %s", key, pin)
			}
		}

		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go version: %v", err)
		}
		if fields := strings.Fields(string(out)); len(fields) < 3 || fields[2] != runtime.Version() {
			t.Errorf("go version = %q, want the toolchain running this test, %s", out, runtime.Version())
		}
	})

	t.Run("an import added to package main of the binary is reported", func(t *testing.T) {
		t.Parallel()

		imports := append(slices.Clone(binaryMainImports()), "net/http")
		if got := unexpectedDirectImports(imports); !slices.Equal(got, []string{"net/http"}) {
			t.Errorf("unexpectedDirectImports = %q, want [net/http]", got)
		}
	})

	t.Run("a package with init added to the imports is reported", func(t *testing.T) {
		t.Parallel()

		graph := loadInitGraph(t, "./testdata/initorder/withinit")
		want := []string{modulePath + "/internal/guard/hook/testdata/initorder/dep"}

		if got := graph.violations(initAllowList()); !slices.Equal(got, want) {
			t.Errorf("violations = %q, want %q", got, want)
		}
	})

	t.Run("a package outside the standard library is refused even when listed", func(t *testing.T) {
		t.Parallel()

		graph := loadInitGraph(t, "./testdata/initorder/withinit")
		dep := modulePath + "/internal/guard/hook/testdata/initorder/dep"

		if got := graph.violations(append(initAllowList(), dep)); !slices.Equal(got, []string{dep}) {
			t.Errorf("violations = %q, want the fixture package although it was put on the allow-list", got)
		}
	})
}
