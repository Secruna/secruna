// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed" // the allow-list of rule R3
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/build/constraint"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/tools/repo-checks/boundary"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	rootModule  = "github.com/secruna/secruna"
	timeout     = 10 * time.Minute // per child process (go list, git, make gen)
	maxOutput   = 256 << 20        // bytes read from one child process
	waitDelay   = 5 * time.Second  // wait for the output of the children that a stopped or ended child process leaves
	maxHeader   = 64 << 10         // bytes of a Go file read for its build constraints
	maxMakefile = 1 << 20          // bytes of the Makefile that R10 reads for the generated set
	maxLines    = 20               // lines that a message of the check writes to stderr
	maxR1File   = 8 << 20          // bytes of a file that R1 reads: the limit of the boundary check
	maxLineLen  = 4 << 10          // bytes of one line of a message; the rest is cut
	maxCopyFile = 64 << 20         // bytes of one file that R10 copies
	maxCopy     = 1 << 30          // bytes of all files that R10 copies
)

// pkgThirdParty lists the third-party modules that pkg/* may import (rule R3).
//
//go:embed pkg-thirdparty.txt
var pkgThirdParty string

// Regenerator runs the code generators in dir, a copy of the work tree at root that lies outside it.
type Regenerator func(ctx context.Context, root, dir string) error

// Main runs the check on the work tree in the current directory. Without flags, rule SEC-7 checks the key sets of
// the release build. The flag -tags names the build tags of another build, and -mode dev marks it a development
// build, whose test keys are named and do not fail (the default, -mode release, fails on them).
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("structure", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	tags := flags.String("tags", "", "")
	mode := flags.String("mode", "release", "")

	message := ""

	switch err := flags.Parse(args); {
	case err != nil || *mode != "release" && *mode != "dev":
		message = "structure: usage: structure [-tags <tag>[,<tag>...]] [-mode release|dev]"
	case flags.NArg() > 0:
		message = "structure: takes no arguments"
	}

	if message != "" {
		_, _ = fmt.Fprintln(stderr, message)

		return kit.ExitCannotRun
	}

	return RunBuild(ctx, ".", Build{Tags: *tags, Dev: *mode == "dev"}, makeGen, stdout, stderr)
}

// Run is RunBuild for the release build: no build tags, and a test key fails rule SEC-7.
func Run(ctx context.Context, root string, regenerate Regenerator, stdout, stderr io.Writer) int {
	return RunBuild(ctx, root, Build{}, regenerate, stdout, stderr)
}

// RunBuild checks the tree at root and prints, per rule, each violation and a summary line; regenerate is make gen
// for rule R10, and build is the build whose embedded key sets rule SEC-7 checks. Exit code 0: every rule holds;
// 1: a violation; 2: the graph cannot be loaded or R10 cannot run, so nothing was checked; 3: the output failed.
func RunBuild(ctx context.Context, root string, build Build, regenerate Regenerator, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	abs, err := filepath.Abs(root)
	redact := redactor(abs)

	if err == nil {
		abs, err = filepath.EvalSymlinks(abs) // the walk of the tree and the go command must agree on the path
	}

	var results []result
	if err == nil {
		results, err = inspect(ctx, abs, build, regenerate)
	}

	code := kit.ExitClean
	if err != nil { // inspect then returns no result
		code = kit.ExitCannotRun
		errOut.Printf("structure: %s\n", cut(redact(err.Error())))
	}

	for _, res := range results {
		summary := res.ok
		if len(res.violations) > 0 {
			code = kit.ExitViolation
			summary = fmt.Sprintf("FAIL, %d violations: %s", len(res.violations), res.text)
		}

		for _, line := range append(res.violations, summary) {
			out.Printf("%s: %s\n", res.id, cut(redact(line)))
		}
	}

	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}

// redactor returns a function that replaces the work tree, the temporary directory and the home directory in a
// message, each also in its form with symbolic links resolved. Where two match at one position, the replacer takes
// the first in argument order, so the work tree wins over the temporary or home directory that holds it.
func redactor(tree string) func(string) string {
	home, _ := os.UserHomeDir()

	var pairs []string

	for _, p := range [][2]string{{tree, "<work tree>"}, {os.TempDir(), "<temp>"}, {home, "~"}} {
		resolved, _ := filepath.EvalSymlinks(p[0])
		for _, path := range []string{resolved, p[0]} {
			if len(path) > 1 { // never the empty path or the file-system root
				pairs = append(pairs, path, p[1])
			}
		}
	}

	return strings.NewReplacer(pairs...).Replace
}

// cut shortens every line of a message to maxLineLen bytes, at the start of a character, and says how many bytes it
// left out: one line of a child process's stderr can be as long as maxOutput. It runs after redaction, so that it
// never splits a path that redaction would strip.
func cut(message string) string {
	lines := strings.Split(message, "\n")

	for i, line := range lines {
		if len(line) > maxLineLen {
			end := maxLineLen
			for end > 0 && !utf8.RuneStart(line[end]) {
				end--
			}

			lines[i] = fmt.Sprintf("%s ... (%d bytes cut)", line[:end], len(line)-end)
		}
	}

	return strings.Join(lines, "\n")
}

// result is the outcome of one rule: its violations, or the line saying that it holds.
type result struct {
	id, text, ok string
	violations   []string
}

func inspect(ctx context.Context, root string, build Build, regenerate Regenerator) ([]result, error) {
	if build.Tags != "" && !validTags.MatchString(build.Tags) {
		return nil, errors.New("-tags takes build tags separated by commas")
	}
	// Refuse before any child process: git's tool lookup creates xcrun_db in
	// TMPDIR on Darwin even when no generation or compilation takes place.
	if _, err := temporaryDirectory(root); err != nil {
		return nil, err
	}

	listed, err := allowList(pkgThirdParty)
	if err != nil {
		return nil, err
	}

	files, modules, err := treeFiles(root)
	if err != nil {
		return nil, err
	}

	graphs, err := loadAll(ctx, root, "")

	// Rule SEC-7 reads the key sets of one build: the release build, or the build with the tags asked for.
	keyGraphs := graphs
	if err == nil && build.Tags != "" {
		keyGraphs, err = loadAll(ctx, root, " with tags "+build.Tags)
		graphs = append(graphs, keyGraphs...)
	}

	// A file behind a sabotage tag, the tag of the test keys (SEC-7) or a test-suite tag (integration, e2e) is built
	// in a further set of graphs, loaded with the tags.
	if tags := sabotageTags(root, unbuilt(files, graphs)); err == nil && tags != "" {
		var tagged []*graph

		tagged, err = loadAll(ctx, root, " with tags "+tags)
		graphs = append(graphs, tagged...)
	}

	if err != nil {
		return nil, err
	}

	// What no graph builds, no rule checked; go list ./... skips a package that the build constraints exclude.
	if missed := unbuilt(files, graphs); len(missed) > 0 {
		return nil, fmt.Errorf("%d Go files are in no import graph that the check loads (another build tag, platform or module), "+
			"so no rule was checked:%s", len(missed), quote(missed))
	}

	gen, err := checkGenerated(ctx, root, regenerate)
	if err != nil {
		return nil, err
	}

	results := append([]result{checkPlatform(root, slices.Concat(files, modules))}, evaluate(graphs, rules(listed))...)

	return append(results, gen, checkBuildKeys(ctx, root, build, keyGraphs), checkWriters(root, files)), nil
}

// loadAll loads the graphs of the host and the three supported platforms; suffix is "" or " with tags <tag>,...".
func loadAll(ctx context.Context, root, suffix string) ([]*graph, error) {
	// The host is the platform this binary was built for: make and go run build it for the host.
	platforms := slices.Compact(slices.Sorted(slices.Values([]string{
		runtime.GOOS + "/" + runtime.GOARCH, "darwin/arm64", "linux/amd64", "windows/amd64",
	})))
	graphs, errs := make([]*graph, len(platforms)), make([]error, len(platforms))

	var wg sync.WaitGroup
	for i := range platforms {
		platforms[i] += suffix
		wg.Go(func() { graphs[i], errs[i] = load(ctx, root, platforms[i]) })
	}

	wg.Wait()

	// One message quotes the problems of the first platform that fails, and names every platform that fails.
	var failed []string
	for i, err := range errs {
		if err != nil {
			failed = append(failed, platforms[i])
		}
	}

	if first := slices.IndexFunc(errs, func(err error) bool { return err != nil }); first >= 0 {
		return nil, fmt.Errorf("the import graph cannot be loaded on %s, so no rule was checked; on %s:%w",
			strings.Join(failed, ", "), platforms[first], errs[first])
	}

	return graphs, nil
}

// treeFiles returns, in walk order, the Go files and the module files (go.mod, go.work) in the tree that the go
// command does not skip (testdata, names that start with "." or "_"), relative to root with slashes. Those of a
// module nested in the tree are in as well: a package of it that no graph reaches fails as unbuilt; one that a replace
// directive brings in is built as a dependency, so its non-test files are checked, and its test files, which no graph
// builds, fail as unbuilt.
func treeFiles(root string) (files, modules []string, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel, _ := filepath.Rel(root, path)
		name := d.Name()
		skip := rel != "." && (name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_"))

		switch {
		case d.IsDir() && skip:
			return filepath.SkipDir
		case !d.IsDir() && !skip && strings.HasSuffix(name, ".go"):
			files = append(files, filepath.ToSlash(rel))
		case !d.IsDir() && !skip && (name == "go.mod" || name == "go.work"):
			modules = append(modules, filepath.ToSlash(rel))
		}

		return nil
	})

	return files, modules, err
}

// unbuilt returns, in their order, the files that no graph builds.
func unbuilt(files []string, graphs []*graph) []string {
	var missed []string

	for _, file := range files {
		if !slices.ContainsFunc(graphs, func(g *graph) bool { return g.files[file] }) {
			missed = append(missed, file)
		}
	}

	return missed
}

// developerTag reports whether tag is a build tag of the opt-in developer tests that the check also loads, one per
// line:
//   - release: the release catalogue test;
//   - updatevectors: the regeneration of the bundle test vectors;
//   - netns: the network-namespace test of guard status, opt-in until the egress gate covers it;
//   - keychain_os: the OS keychain round-trip, to run in CI on macOS and Windows.
//
// The list is fixed; a tag that is not on it is not loaded, so its file stays unbuilt and fails the check.
func developerTag(tag string) bool {
	switch tag {
	case "release", "updatevectors", "netns", "keychain_os":
		return true
	default:
		return false
	}
}

// sabotageTags returns the sabotage build tags (sabotage_*) that the build constraints of the files name, and the
// tag of the test keys (SEC-7), the test-suite tags integration and e2e, the
// tags race and selfscanlabel and the developer tags if they name them, joined for -tags. Only these tags are loaded: any
// other tag leaves its file unbuilt, which fails the check.
func sabotageTags(root string, files []string) string {
	var tags []string

	for _, file := range files {
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			continue // the file stays unbuilt
		}

		head, _ := io.ReadAll(io.LimitReader(f, maxHeader))
		_ = f.Close()

		for line := range strings.Lines(string(head)) {
			if expr, err := constraint.Parse(strings.TrimSpace(line)); err == nil {
				expr.Eval(func(tag string) bool { // Eval visits every tag
					if strings.HasPrefix(tag, "sabotage_") || slices.Contains(loadedTags(), tag) || developerTag(tag) {
						tags = append(tags, tag)
					}

					return false
				})
			}
		}
	}

	return strings.Join(slices.Compact(slices.Sorted(slices.Values(tags))), ",")
}

// loadedTags lists the tags other than sabotage_* whose files are loaded in a further set of graphs. race is the
// tag that go test -race sets (make test, G4); its files are test code as any other. selfscanlabel is the tag of
// the label-gate test of the self-scan check, run by its own CI step.
func loadedTags() []string {
	return []string{testKeysTag, "integration", "e2e", "race", "selfscanlabel"}
}

// quote returns the entries, sorted and without duplicates, as indented lines for a message. With the first line
// of the message and the line that counts what is left out, the message has at most maxLines lines.
func quote(entries []string) string {
	lines := strings.Split(strings.Join(slices.Compact(slices.Sorted(slices.Values(entries))), "\n"), "\n")
	if len(lines) > maxLines-2 {
		lines = append(lines[:maxLines-2], fmt.Sprintf("and %d more lines", len(lines)-(maxLines-2)))
	}

	return "\n  " + strings.Join(lines, "\n  ")
}

// allowList parses pkg-thirdparty.txt: "<module path> [tests] # tech-stack.md §2.2: <row>" per line, where "tests"
// admits the module in test code only and the row starts with the module path; a line that starts with "#" is a
// comment. Any other line is an error, so a malformed list never allows a module. "tech-stack.md §2.2" is the id of
// the table of pinned modules in the design notes, which are kept outside this repository; the list cites it as an
// id, not as a path. The result maps each listed module to whether it is for tests only.
func allowList(text string) (map[string]bool, error) {
	listed := map[string]bool{}

	for line := range strings.Lines(text) {
		module, comment, _ := strings.Cut(line, "#")
		fields := strings.Fields(module)
		row, named := strings.CutPrefix(strings.TrimSpace(comment), "tech-stack.md §2.2: ")

		switch {
		case len(fields) == 0: // a comment or an empty line
		case len(fields) > 2 || len(fields) == 2 && fields[1] != "tests" || !named ||
			row != fields[0] && !strings.HasPrefix(row, fields[0]+" "):
			return nil, fmt.Errorf("pkg-thirdparty.txt: a line not in the format of its header: %q", strings.TrimSpace(line))
		default:
			if _, twice := listed[fields[0]]; twice { // neither line may widen or narrow the other
				return nil, fmt.Errorf("pkg-thirdparty.txt: a module on two lines: %q", fields[0])
			}

			listed[fields[0]] = len(fields) == 2
		}
	}

	return listed, nil
}

// graph is the import graph of the module on one platform. Its nodes include the test variants of packages,
// whose import paths have the form "p [p.test]".
type graph struct {
	platform  string
	imports   map[string][]string // sorted
	standard  map[string]bool
	module    map[string]string   // the module path of a package outside the standard library
	files     map[string]bool     // the Go files built, relative to the tree with slashes
	allEmbeds map[string]bool     // non-test embeds anywhere in the tree, including outside pkg/sign
	embeds    map[string]bool     // the files that non-test code under pkg/sign embeds, relative to the tree (SEC-7)
	dir       map[string]string   // the directory of a package in the tree, relative to it with slashes
	rootTops  map[string]bool     // the top directories of the tree that hold a package of the module
	root      string              // the tree
	goFiles   map[string][]string // the non-test Go files of a package in the tree, relative to it with slashes
}

// listedPackage is the part of a package that go list -json reports and the check reads.
type listedPackage struct {
	ImportPath, Name, Dir string
	Standard, Incomplete  bool
	Module                *struct {
		Path string
		Main bool
	}
	Error      *struct{ Err string }
	DepsErrors []*struct{ Err string }

	GoFiles, TestGoFiles, XTestGoFiles, Imports, InvalidGoFiles, EmbedFiles []string
}

// load lists the module at the root of the tree on one platform, "<GOOS>/<GOARCH>[ with tags <tag>,...]", with
// GOWORK=off, so that no workspace file, in the tree or above it, adds a module (a tree without go.mod fails). Any
// problem that go list reports fails the load, and nothing is downloaded: a module that is not in the module cache
// fails. GOPRIVATE and GONOPROXY would send a module past GOPROXY=off to a direct fetch, and an empty variable falls
// back to the go env file, so the file is off as well.
func load(ctx context.Context, root, platform string) (*graph, error) {
	g := &graph{
		platform: platform, root: root, goFiles: map[string][]string{},
		imports: map[string][]string{}, standard: map[string]bool{}, module: map[string]string{}, files: map[string]bool{},
		dir: map[string]string{}, rootTops: map[string]bool{}, embeds: map[string]bool{}, allEmbeds: map[string]bool{},
	}
	goos, rest, _ := strings.Cut(platform, "/")
	goarch, tags, _ := strings.Cut(rest, " with tags ")
	env := []string{
		"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0",
		"GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=readonly",
		"GOENV=off", "GOPRIVATE=", "GONOPROXY=",
	}

	var problems []string

	out, err := goList(ctx, root, env, "-e", "-deps", "-test", "-tags="+tags,
		"-json=ImportPath,Name,Dir,Standard,GoFiles,TestGoFiles,XTestGoFiles,Imports,Incomplete,InvalidGoFiles,"+
			"EmbedFiles,Module,Error,DepsErrors", "./...")

	for dec := json.NewDecoder(bytes.NewReader(out)); err == nil && dec.More(); {
		var p listedPackage
		if err = dec.Decode(&p); err != nil {
			break
		}

		for _, e := range append(p.DepsErrors, p.Error) {
			if e != nil {
				problems = append(problems, p.ImportPath+": "+e.Err)
			}
		}

		if len(p.InvalidGoFiles) > 0 || p.Incomplete && p.Error == nil && len(p.DepsErrors) == 0 {
			problems = append(problems, p.ImportPath+": incomplete: "+strings.Join(p.InvalidGoFiles, ", "))
		}

		// The test main that go test synthesises lives in the build cache, not in the tree; it imports
		// testing/internal/testdeps, which reaches os/exec.
		if p.Name == "main" && strings.HasSuffix(p.ImportPath, ".test") && len(p.GoFiles) == 1 && filepath.IsAbs(p.GoFiles[0]) {
			continue
		}

		if rel, err := filepath.Rel(root, p.Dir); err == nil && (rel == "." || filepath.IsLocal(rel)) {
			g.dir[p.ImportPath] = filepath.ToSlash(rel)
			if top, _, _ := strings.Cut(filepath.ToSlash(rel), "/"); rel != "." && p.Module != nil && p.Module.Path == rootModule {
				g.rootTops[top] = true
			}

			for _, file := range p.GoFiles {
				g.goFiles[p.ImportPath] = append(g.goFiles[p.ImportPath], filepath.ToSlash(filepath.Join(rel, file)))
			}

			// go list reports the test files of every package, but -test builds only those of the main module; a
			// module nested in the tree and brought in by a replace directive is not one.
			built := p.GoFiles
			if p.Module != nil && p.Module.Main {
				built = slices.Concat(p.GoFiles, p.TestGoFiles, p.XTestGoFiles)
			}

			for _, file := range built {
				g.files[filepath.ToSlash(filepath.Join(rel, file))] = true
			}

			for _, file := range p.EmbedFiles {
				g.allEmbeds[filepath.ToSlash(filepath.Join(rel, file))] = true
			}
			if dir := filepath.ToSlash(rel); dir == signDir || strings.HasPrefix(dir, signDir+"/") {
				for _, file := range p.EmbedFiles { // of the non-test files only
					g.embeds[filepath.ToSlash(filepath.Join(rel, file))] = true
				}
			}
		}

		g.imports[p.ImportPath] = slices.Sorted(slices.Values(p.Imports))
		g.standard[p.ImportPath] = p.Standard

		if p.Module != nil {
			g.module[p.ImportPath] = p.Module.Path
		}
	}

	if err != nil { // a failure of go list as a whole leaves no package, so its stderr is the only problem
		problems = append(problems, err.Error()) // the tree is stripped below
	}

	if len(problems) == 0 {
		return g, nil
	}

	// The test variants of a package can repeat a problem; quote drops the duplicates.
	return nil, errors.New(strings.ReplaceAll(quote(problems), root+string(filepath.Separator), ""))
}

// limits bound one child process (go list, git, make gen): its run time and the bytes it may write on each of stdout and stderr.
type limits struct {
	time   time.Duration
	output int
}

type limitsKey struct{}

// withLimits returns a context whose child processes run within l instead of timeout and maxOutput.
func withLimits(ctx context.Context, l limits) context.Context {
	return context.WithValue(ctx, limitsKey{}, l)
}

// limitsOf returns the limits that withLimits put in ctx, or timeout and maxOutput.
func limitsOf(ctx context.Context) limits {
	if l, ok := ctx.Value(limitsKey{}).(limits); ok {
		return l
	}

	return limits{time: timeout, output: maxOutput}
}

// goList runs go list in dir with the variables env added, within the limits of ctx.
func goList(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
	return child(ctx, dir, func(environ []string) []string { return append(environ, env...) },
		"go", append([]string{"list"}, args...)...)
}

// child runs a child process in dir within the limits of ctx, in the environment that env makes of the inherited
// one, and returns its stdout. An error carries the last lines of its stderr in the order the process wrote them,
// where it names the cause: at most maxLines-3 and a line that counts the earlier ones, so that quote keeps them all
// under the first line of the message. Processes that the child leaves behind can hold its output open: after
// waitDelay the check stops waiting for them, and that is an error too.
func child(ctx context.Context, dir string, env func([]string) []string, name string, args ...string) ([]byte, error) {
	l := limitsOf(ctx)

	ctx, cancel := context.WithTimeout(ctx, l.time)
	defer cancel()

	stdout, stderr := capped{max: l.output}, capped{max: l.output}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = dir, &stdout, &stderr, waitDelay
	cmd.Env = env(cmd.Environ())

	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(stderr.buf.String()), "\n")
		if keep := maxLines - 3; len(lines) > keep+1 {
			lines = append([]string{fmt.Sprintf("(%d earlier lines left out)", len(lines)-keep)}, lines[len(lines)-keep:]...)
		}

		return nil, fmt.Errorf("%s %s: %w: %s", name, args[0], err, strings.Join(lines, "\n"))
	}

	return stdout.buf.Bytes(), nil
}

// capped is a buffer that fails a write beyond max bytes, and with it the child process. The buffer is a named
// field: embedded, its ReadFrom would be promoted, and io.Copy would call it instead of Write.
type capped struct {
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		return 0, errors.New("output exceeds the limit")
	}

	return c.buf.Write(p)
}

// rule is an import-graph rule of the design notes (tech-stack.md §3.3, kept outside this repository): from each
// source package, every import chain that reaches a target and passes no stop package is a violation. If set, edges returns further violations, found on single import edges.
type rule struct {
	id, text, sources string
	source            func(g *graph, id string) bool
	stop              func(id string) bool
	target            func(g *graph, from, to string) bool
	edges             func(g *graph) []string
}

// pkgPath is the package of a node; only an external test package, "p_test [p.test]", counts as p: a package whose
// path merely ends in "_test" is itself.
func pkgPath(id string) string {
	path, variant, _ := strings.Cut(id, " [")
	if p := strings.TrimSuffix(path, "_test"); variant == p+".test]" {
		return p
	}

	return path
}

// isTest reports whether a node is the test variant of its package, "p [p.test]" or "p_test [p.test]". A package
// that is only recompiled for the test of another, "q [p.test]", is not.
func isTest(id string) bool { return strings.HasSuffix(id, " ["+pkgPath(id)+".test]") }

func within(id string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool {
		return pkgPath(id) == p || strings.HasPrefix(pkgPath(id), p+"/")
	})
}

// inRoot is a package of the module, or of a module nested in a top directory of the tree that holds packages of
// the module (internal/, cmd/, pkg/, tools/) and brought in by a replace directive, whatever its module path.
func inRoot(g *graph, id string) bool {
	top, _, _ := strings.Cut(g.dir[id], "/")

	return within(id, rootModule) || g.rootTops[top]
}

func inPkg(id string) bool { return within(id, rootModule+"/pkg") }

// network reports a network package of rules R4 and R5: net, every standard-library package
// that imports net in this graph (so crypto/tls, crypto/x509, net/textproto, log/syslog and any later one; a
// package that reaches net only through another is caught at that one), and golang.org/x/net/....
func network(g *graph, _, to string) bool {
	return pkgPath(to) == "net" || within(to, "golang.org/x/net") || g.standard[to] && slices.Contains(g.imports[to], "net")
}

// exempt is a package that rule R5 lets reach the network, with the packages that may import it.
type exempt struct {
	pkg           string
	importers     []string
	testImporters []string
}

// exemptImporters is the column "Imported by" of the package table of the design notes (tech-stack.md §3.1) for
// the three packages that rule R5 exempts. The design notes are kept outside this repository,
// so this table is now the source of the rule. A sub-package of an exempt package has the importers of its package.
// Besides the scan engine, only the test variant of the Scan v0.2 acceptance package may import introspect: it
// drives introspect.Run end to end against a fixture server on loopback. No non-test code may import it there.
func exemptImporters() []exempt {
	scan, cli := rootModule+"/internal/scan/", rootModule+"/internal/cli"

	return []exempt{
		{scan + "feed", []string{scan + "engine", cli}, nil},
		{scan + "github", []string{scan + "engine"}, nil},
		{scan + "introspect", []string{scan + "engine"}, []string{rootModule + "/test/acceptance/scan-v02"}},
	}
}

// controlclientImporters is the column "Imported by" of the package table of the design notes (tech-stack.md §3.1)
// for internal/controlclient, the package through which rule R4 lets the hook reach the network; like
// exemptImporters, it is now the source of the rule. R4 stops its walk at controlclient wherever it meets it, so
// this table is what keeps the route to it direct (controlclient is "reached only from" the hook). A sub-package
// has the importers of its package. The egress tests exercise the real client with an injected transport;
// only their test variants may import it, not the egress tool itself.
func controlclientImporters() []exempt {
	return []exempt{{
		rootModule + "/internal/controlclient",
		[]string{rootModule + "/internal/guard/hook", rootModule + "/internal/cli"},
		[]string{rootModule + "/tools/repo-checks/egress"},
	}}
}

// misimported returns a function that returns each import edge in g into a package of table (or a sub-package of
// one) from a package that is neither in that package nor one of its importers. Test variants count as their package.
func misimported(table []exempt) func(g *graph) []string {
	return func(g *graph) []string {
		var found []string

		for from, imports := range g.imports {
			for _, to := range imports {
				for _, e := range table {
					if within(to, e.pkg) && !within(from, e.pkg) && !slices.Contains(e.importers, pkgPath(from)) &&
						(!isTest(from) || !slices.Contains(e.testImporters, pkgPath(from))) {
						found = append(found, fmt.Sprintf("%s -> %s, which only %s may import (tech-stack.md §3.1)",
							pkgPath(from), pkgPath(to), strings.Join(e.importers, ", ")))
					}
				}
			}
		}

		return found
	}
}

func rules(listed map[string]bool) []rule {
	hook, controlclient, scan := rootModule+"/internal/guard/hook", rootModule+"/internal/controlclient", rootModule+"/internal/scan"
	isExempt := func(id string) bool {
		return slices.ContainsFunc(exemptImporters(), func(e exempt) bool { return within(id, e.pkg) })
	}

	return []rule{{
		id:      "R3",
		text:    "pkg/* imports no internal/*, net/http, os/exec, database/sql or, directly, an unlisted third-party module",
		sources: rootModule + "/pkg/*", source: func(_ *graph, id string) bool { return inPkg(id) },
		target: func(g *graph, from, to string) bool {
			switch {
			case g.standard[to]:
				return pkgPath(to) == "os/exec" || within(to, "net/http", "database/sql")
			case inPkg(to):
				return false
			case inRoot(g, to): // internal/, cmd/, tools/ and modules nested there
				return true
			}
			// A module that pkg-thirdparty.txt does not list, or lists for tests only and the non-test code of
			// pkg/* imports. The dependencies of a listed module are reviewed by the dependency process (make
			// deps); the banned packages are checked through them. A package without module information
			// is not listed.
			testOnly, ok := listed[g.module[to]]

			return inPkg(from) && (!ok || testOnly && !isTest(from))
		},
	}, {
		id: "R4", text: "internal/guard/hook reaches a network package only through internal/controlclient, which only " +
			"the importers of tech-stack.md §3.1 import",
		sources: hook, source: func(_ *graph, id string) bool { return pkgPath(id) == hook }, target: network,
		stop: func(id string) bool { return within(id, controlclient) }, edges: misimported(controlclientImporters()),
	}, {
		id: "R5", text: "internal/scan/* reaches a network package only through github, introspect or feed, which only " +
			"the importers of tech-stack.md §3.1 import",
		sources: scan + "/*", source: func(_ *graph, id string) bool { return within(id, scan) && !isExempt(id) },
		stop: isExempt, target: network, edges: misimported(exemptImporters()),
	}, {
		// The hook starts secruna sync with os.StartProcess by the absolute path of applied.json; os/exec, which
		// holds exec.LookPath and the start by a relative name, is not reachable from the code that ships, and no
		// other process start is named in it (starts.go).
		id: "SEC-36", text: "the non-test code of internal/guard/hook reaches no os/exec (exec.LookPath, start by relative name) " +
			"and names a process start only in " + spawnFunc,
		sources: hook, source: func(_ *graph, id string) bool { return pkgPath(id) == hook && !isTest(id) },
		target: func(_ *graph, _, to string) bool { return pkgPath(to) == "os/exec" }, edges: startsOutsideSpawn(hook),
	}}
}

// evaluate applies every rule to every graph. A rule that finds no source package in a graph checked nothing,
// which is a violation, not a pass.
func evaluate(graphs []*graph, rules []rule) []result {
	results := make([]result, 0, len(rules))

	for _, r := range rules {
		found, sources := map[string][]string{}, map[string]bool{}

		for _, g := range graphs {
			var chains []string

			n := 0

			for id := range g.imports {
				if r.source(g, id) {
					n++
					sources[pkgPath(id)] = true
					chains = append(chains, walk(g, r, id)...)
				}
			}

			if n == 0 {
				chains = []string{"no package of " + r.sources + " in the import graph, so the rule checked nothing,"}
			}

			if r.edges != nil {
				chains = append(chains, r.edges(g)...)
			}

			for _, chain := range chains { // a package and its test variant can give the same chain
				found[chain] = append(found[chain], g.platform)
			}
		}

		res := result{
			id: r.id, text: r.text,
			ok: fmt.Sprintf("ok, %d packages of %s checked: %s", len(sources), r.sources, r.text),
		}

		for chain, platforms := range found {
			res.violations = append(res.violations, chain+" on "+strings.Join(slices.Compact(slices.Sorted(slices.Values(platforms))), ", "))
		}

		slices.Sort(res.violations)
		results = append(results, res)
	}

	return results
}

// walk returns, for each target that src reaches, the shortest import chain to it. The imports are sorted, so
// the chain does not depend on map order.
func walk(g *graph, r rule, src string) []string {
	parent, reported, queue := map[string]string{src: ""}, map[string]bool{}, []string{src}

	var chains []string

	for ; len(queue) > 0; queue = queue[1:] {
		from := queue[0]

		for _, to := range g.imports[from] {
			_, seen := parent[to]

			switch {
			case r.target(g, from, to):
				if !reported[pkgPath(to)] {
					reported[pkgPath(to)] = true
					chain := pkgPath(to)

					for id := from; id != ""; id = parent[id] {
						chain = pkgPath(id) + " -> " + chain
					}

					chains = append(chains, chain)
				}
			case !seen && (r.stop == nil || !r.stop(to)):
				parent[to] = from
				queue = append(queue, to)
			}
		}
	}

	return chains
}

// platformText is the text of rule R1.
const platformText = "no Go file, go.mod or go.work references the platform repository or the former ee module"

// checkPlatform runs rule R1 on files, the Go files (tests included) and the module files (go.mod, go.work) of the
// tree relative to root: none references the platform repository, which holds the private code (Control) since the
// split of the repository (ADR 0030), or the module path that this code had while it lived in this tree. The import
// graph cannot see such a reference once the code is gone, so the rule reads the text: an import, a require or
// replace directive, a go:generate line or a string all count. The patterns are those of the boundary check
// (tools/repo-checks/boundary), and so are its exact exemptions for pattern definitions, documentation and planted
// test inputs. A file that cannot be read
// within maxR1File bytes is a violation: what it references is unknown.
func checkPlatform(root string, files []string) result {
	var problems []string

	checked := 0

	for _, file := range files {
		if boundary.Classify(file) == boundary.Skip {
			continue
		}

		checked++

		content, err := readFile(filepath.Join(root, filepath.FromSlash(file)), maxR1File)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v, so what it references is unknown", file, err))

			continue
		}

		problems = append(problems, boundary.Find(file, boundary.Modules, content)...)
	}

	return result{
		id: "R1", text: platformText, violations: problems,
		ok: fmt.Sprintf("ok, %d files checked: %s", checked, platformText),
	}
}

// readFile returns the content of the file name, or an error that carries no content when it cannot be opened or
// read within limit bytes.
func readFile(name string, limit int) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", errors.New("it cannot be opened")
	}

	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	_ = f.Close()

	if err != nil || len(data) > limit {
		return "", fmt.Errorf("it cannot be read within %d bytes", limit)
	}

	return string(data), nil
}

// generatedSet reads the generated set of G17 from the recipe of the Makefile target "generated", the paths of all
// its lines "git diff --exit-code -- <paths>", so that R10 and the target never drift. A git diff in any other form
// is an error, and so is a second rule for the target: make runs the last recipe, so the set would depend on which
// one R10 reads. The recipes of the prerequisites are not read.
func generatedSet(makefile string) ([]string, error) {
	text := "\n" + strings.ReplaceAll(makefile, "\r\n", "\n")
	if strings.Count(text, "\ngenerated:") > 1 {
		return nil, errors.New("R10: the Makefile defines the target generated (G17) more than once, so the generated set is ambiguous")
	}

	_, recipe, _ := strings.Cut(text, "\ngenerated:")

	var set []string

	for _, line := range strings.Split(recipe, "\n")[1:] { // the first line is the rest of the target line
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue // neither ends a recipe for make
		} else if !strings.HasPrefix(line, "\t") {
			break
		}

		command := strings.TrimLeft(line, "\t @")
		if !strings.Contains(command, "git diff") || strings.HasPrefix(command, "echo ") && !strings.ContainsAny(command, ";&|") {
			continue
		}

		paths, ok := strings.CutPrefix(command, "git diff --exit-code -- ")
		fields := strings.Fields(strings.ReplaceAll(paths, "'", ""))

		if !ok || len(fields) == 0 || strings.ContainsAny(paths, "$`\\\"|&;<>()#") {
			return nil, errors.New(`R10: a git diff in the recipe of the Makefile target generated (G17) is not of the form ` +
				`"git diff --exit-code -- <paths>" without variables and shell operators, so the generated set is unknown`)
		}

		set = append(set, fields...)
	}

	if len(set) == 0 {
		return nil, errors.New(`R10: the Makefile target generated (G17) has no recipe line "git diff --exit-code -- <paths>", ` +
			"so the generated set is unknown")
	}

	return set, nil
}

// checkGenerated runs rule R10: the files git lists, and ignored files of the generated set, are copied as they are
// on disk to a directory outside the work tree; make gen runs there, and every copied file whose bytes it changed or
// that it deleted, and every file it created that git lists, is a violation. A new file outside the generated set
// that the tree's own .gitignore matches is build output and none. With no file of the generated set in the tree, the rule holds without a run.
func checkGenerated(ctx context.Context, root string, regenerate Regenerator) (result, error) {
	res := result{id: "R10", text: "generated files are unchanged after make gen", ok: "no generated files yet"}

	var makefile []byte

	f, err := os.Open(filepath.Join(root, "Makefile"))
	if err == nil {
		makefile, err = io.ReadAll(io.LimitReader(f, maxMakefile+1))
		err = errors.Join(err, f.Close())
	}

	if err == nil && len(makefile) > maxMakefile {
		err = fmt.Errorf("larger than %d bytes", maxMakefile)
	}

	if err != nil {
		return res, fmt.Errorf("R10: reading the Makefile: %w", err)
	}

	paths, err := generatedSet(string(makefile))
	if err != nil {
		return res, err
	}

	// No core.excludesFile: the ignore file of the user who runs the check must not hide a file from it.
	list := func(dir string, args ...string) ([]string, error) {
		out, err := run(ctx, dir, "git", append([]string{
			"-c", "core.excludesFile=", "ls-files", "-z", "--others", "--exclude-standard",
		}, args...)...)

		return kit.SplitNUL(out), err
	}

	// A file of the generated set that .gitignore matches counts as well; the tool
	// caches under .cache/ hold other modules' files, never the tree's.
	ignored := append([]string{"--ignored", "--", ":(exclude,top).cache"}, paths...)

	entries, err := list(root, "--cached", "-v")
	generated, genErr := list(root, append([]string{"--cached", "--"}, paths...)...)
	hiddenGenerated, ignErr := list(root, ignored...)

	switch {
	case errors.Join(err, genErr, ignErr) != nil:
		return res, fmt.Errorf("R10: listing the files: %w", errors.Join(err, genErr, ignErr))
	case len(entries) == 0:
		return res, fmt.Errorf("R10: %w", kit.ErrNoFiles)
	}

	generated = append(generated, hiddenGenerated...)

	var files, hidden []string

	for _, entry := range entries { // "<tag> <path>"; a lower-case tag is assume-unchanged, S skip-worktree
		if len(entry) < 3 || entry[1] != ' ' {
			return res, fmt.Errorf("R10: unparsable git ls-files entry %q", entry)
		} else if unicode.IsLower(rune(entry[0])) || entry[0] == 'S' {
			hidden = append(hidden, entry[2:])
		}

		files = append(files, entry[2:])
	}

	if len(hidden) > 0 {
		return res, fmt.Errorf("R10: assume-unchanged or skip-worktree hides changes to: %s", strings.Join(hidden, ", "))
	}

	files = append(files, hiddenGenerated...)

	if len(generated) == 0 {
		return res, nil
	}
	if regenerate == nil {
		return res, errors.New("R10: generated files and no generator")
	}

	temp, err := temporaryDirectory(root)
	if err != nil {
		return res, err
	}

	temp, err = os.MkdirTemp(temp, "repo-checks-structure-")
	if err != nil {
		return res, fmt.Errorf("R10: %w", err)
	}

	defer func() { _ = os.RemoveAll(temp) }()

	dir := filepath.Join(temp, "tree")
	if err := copyFiles(root, dir, files); err != nil {
		return res, fmt.Errorf("R10: copying the work tree: %w", err)
	}

	tree, err := os.OpenRoot(dir)
	if err != nil {
		return res, fmt.Errorf("R10: %w", err)
	}

	defer func() { _ = tree.Close() }()

	// The baseline is the bytes of the copy, not its index or what git status reports after its filters: make gen
	// can change the index, and a clean filter or core.autocrlf hides a change of line endings.
	baseline := map[string]string{}

	for _, name := range files {
		if state, err := fileState(tree, name); err == nil {
			baseline[name] = state
		} else if !errors.Is(err, fs.ErrNotExist) { // a file git lists but that is deleted from disk is not copied
			return res, fmt.Errorf("R10: %w", err)
		}
	}

	for _, args := range [][]string{{"init", "-q"}, {"add", "-A", "-f"}} { // -f: a tracked file that .gitignore matches
		if _, err := run(ctx, dir, "git", args...); err != nil {
			return res, fmt.Errorf("R10: %w", err)
		}
	}

	// make gen gets the work tree's BIN and module cache, so it could write there: a change of the work tree outside
	// .cache/ and .git/ (which the go command and git write to) is refused.
	before, err := treeState(root)
	if err != nil {
		return res, fmt.Errorf("R10: %w", err)
	}

	if err := regenerate(ctx, root, dir); err != nil {
		return res, fmt.Errorf("R10: %w", err)
	}

	after, err := treeState(root)
	if err != nil {
		return res, fmt.Errorf("R10: %w", err)
	}

	var written []string

	for path, state := range after { // edited or created
		if before[path] != state {
			written = append(written, path)
		}
	}

	for path := range before { // deleted
		if _, ok := after[path]; !ok {
			written = append(written, path)
		}
	}

	if slices.Sort(written); len(written) > 0 {
		return res, fmt.Errorf("R10: make gen wrote into the work tree: %s", strings.Join(written, ", "))
	}

	for _, name := range slices.Sorted(maps.Keys(baseline)) { // modified or deleted
		state, err := fileState(tree, name)

		switch {
		case errors.Is(err, fs.ErrNotExist):
			res.violations = append(res.violations, "make gen changes the tree: deleted "+name)
		case err != nil:
			return res, fmt.Errorf("R10: %w", err)
		case state != baseline[name]:
			res.violations = append(res.violations, "make gen changes the tree: modified "+name)
		}
	}

	// Created: a file that git lists in the copy now, ignored files of the generated set too, that was not copied.
	listed, err := list(dir, "--cached")
	listedGenerated, genErr := list(dir, ignored...)

	if err = errors.Join(err, genErr); err != nil {
		return res, fmt.Errorf("R10: listing the copy after make gen: %w", err)
	}

	for _, name := range slices.Compact(slices.Sorted(slices.Values(append(listed, listedGenerated...)))) {
		if _, copied := baseline[name]; !copied {
			res.violations = append(res.violations, "make gen changes the tree: created "+name)
		}
	}

	res.ok = fmt.Sprintf("ok, %d generated files unchanged after make gen", len(generated))

	return res, nil
}

// fileState is what R10 compares before and after make gen for the file name under tree: the target of a symbolic
// link, the type of anything else that is not a regular file, and the executable bit and the content digest of a
// regular file.
func fileState(tree *os.Root, name string) (string, error) {
	path := filepath.FromSlash(name)

	info, err := tree.Lstat(path)

	switch {
	case err != nil:
		return "", err
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := tree.Readlink(path)

		return "link " + target, err
	case !info.Mode().IsRegular():
		return "type " + info.Mode().Type().String(), nil
	}

	file, err := tree.Open(path)
	if err != nil {
		return "", err
	}

	sum := sha256.New() // read as a stream: make gen can leave a file of any size
	_, err = io.Copy(sum, file)

	return fmt.Sprintf("file %t %x", info.Mode()&0o100 != 0, sum.Sum(nil)), errors.Join(err, file.Close())
}

// temporaryDirectory refuses an in-tree temporary directory before any child
// process can write there, including tools used to load the import graphs.
func temporaryDirectory(root string) (string, error) {
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", fmt.Errorf("R10: %w", err)
	}

	if inside, err := inTree(root, temp); err != nil {
		return "", fmt.Errorf("R10: the temporary directory %s: %w", temp, err)
	} else if inside {
		return "", fmt.Errorf("R10: the temporary directory %s lies inside the work tree; make gen never runs there", temp)
	}

	return temp, nil
}

// inTree reports whether dir is the work tree root or lies under it. It compares file identity, not spelling, for
// each ancestor of dir (with symbolic links resolved), so another case or a firmlink on darwin is still inside.
func inTree(root, dir string) (bool, error) {
	tree, err := os.Stat(root)

	for err == nil {
		var info fs.FileInfo
		if info, err = os.Stat(dir); err == nil && os.SameFile(tree, info) {
			return true, nil
		} else if err == nil && filepath.Dir(dir) == dir {
			return false, nil
		}

		dir = filepath.Dir(dir)
	}

	return false, err
}

// treeState maps every entry under root, ignored ones too, except .cache/ and .git/ at the top, to its type, mode,
// size and modification time (a directory to its mode only). A listing error is an error, never an empty state.
func treeState(root string) (map[string]string, error) {
	state := map[string]string{}

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(root, path)

		switch rel = filepath.ToSlash(rel); {
		case err != nil:
			return err
		case rel == ".cache" || rel == ".git": // .git is a file in a linked work tree
			if entry.IsDir() {
				return fs.SkipDir
			}

			return nil
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}

		if state[rel] = info.Mode().String(); !entry.IsDir() {
			state[rel] += fmt.Sprintf(" %d %d", info.Size(), info.ModTime().UnixNano())
		}

		return nil
	})

	return state, err
}

// copyFiles copies the files as they are on disk into the new directory dir, keeping the permission bits, the
// modification times and symbolic links; a file that git lists but that is deleted from disk stays absent. A file
// larger than maxCopyFile, or files larger than maxCopy together, are refused before anything is copied.
func copyFiles(root, dir string, files []string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}

	src, err := os.OpenRoot(root)
	if err != nil {
		return err
	}

	defer func() { _ = src.Close() }()

	total := int64(0)

	for _, name := range files {
		info, err := src.Lstat(filepath.FromSlash(name))
		if err != nil || !info.Mode().IsRegular() {
			continue // the loop below decides on it
		}

		if total += info.Size(); info.Size() > maxCopyFile {
			return fmt.Errorf("%s: larger than %d bytes", name, maxCopyFile)
		} else if total > maxCopy {
			return fmt.Errorf("the files are larger than %d bytes together", maxCopy)
		}
	}

	dst, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}

	defer func() { _ = dst.Close() }()

	for _, name := range files {
		path := filepath.FromSlash(name)

		info, err := src.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err == nil {
			err = dst.MkdirAll(filepath.Dir(path), 0o700)
		}

		var target string

		switch {
		case err != nil:
		case info.Mode()&fs.ModeSymlink != 0: // make gen could write through a link out of the copy
			if target, err = src.Readlink(path); err == nil && leaves(path, target) {
				err = errors.New("a symbolic link whose target is absolute or outside the tree")
			} else if err == nil {
				err = dst.Symlink(target, path)
			}
		case !info.Mode().IsRegular():
			err = errors.New("not a regular file")
		default: // the modification time too: a timestamp rule of make gen must not see a newer copy than its tool
			if err = copyFile(src, dst, path, info.Mode().Perm()); err == nil {
				err = dst.Chtimes(path, info.ModTime(), info.ModTime())
			}
		}

		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	return nil
}

// copyFile copies the regular file path from src to dst as a stream. A file that has grown beyond maxCopyFile since
// copyFiles read its size is refused.
func copyFile(src, dst *os.Root, path string, perm fs.FileMode) error {
	in, err := src.Open(path)
	if err != nil {
		return err
	}

	defer func() { _ = in.Close() }()

	out, err := dst.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}

	n, err := io.Copy(out, io.LimitReader(in, maxCopyFile+1))
	if err == nil && n > maxCopyFile {
		err = fmt.Errorf("larger than %d bytes", maxCopyFile)
	}

	return errors.Join(err, out.Close())
}

// leaves reports whether a symbolic link at path (relative to the tree) with target points outside the tree: an
// absolute or rooted target, one on a volume, or one that climbs out through "..".
func leaves(path, target string) bool {
	return filepath.IsAbs(target) || filepath.VolumeName(target) != "" || strings.HasPrefix(filepath.ToSlash(target), "/") ||
		!filepath.IsLocal(filepath.Join(filepath.Dir(path), target))
}

// makeGen runs "make gen" in the copy dir with the pinned tools and the module cache of the work tree at root.
// GOPROXY=off and GOFLAGS=-mod=readonly: nothing is downloaded, and a module that is not in the cache fails R10.
// GOPRIVATE, GONOPROXY and the go env file would send a module past GOPROXY=off to a direct fetch, so they are off.
//
// This is no sandbox. Other tools get a proxy on a closed local port, and npm and pnpm their offline mode, but a
// generator that ignores these variables still reaches the network. The go command may extract a module or write a
// lock file in the module cache, which is the one place of the work tree that make gen writes to by design.
func makeGen(ctx context.Context, root, dir string) error {
	args := []string{
		"gen", "BIN=" + filepath.Join(root, "bin"),
		"GOMODCACHE=" + filepath.Join(root, ".cache", "go-mod"), "GOPROXY=off", "GOFLAGS=-mod=readonly",
		"GOENV=off", "GOPRIVATE=", "GONOPROXY=",
		"npm_config_offline=true", "COREPACK_ENABLE_NETWORK=0", "NO_PROXY=", "no_proxy=",
	}

	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		args = append(args, name+"=http://127.0.0.1:9")
	}

	_, err := run(ctx, dir, "make", args...)

	return err
}

// run runs a child process in dir within the limits of ctx, without the git variables that would point git at
// another repository, index or work tree.
func run(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}

	return child(ctx, dir, func(environ []string) []string { return childEnv(environ, abs) }, name, args...)
}

// childEnv is environ for a child process in the absolute directory dir, without any git variable: not only GIT_DIR,
// GIT_INDEX_FILE and GIT_WORK_TREE, but also the object, common-directory and configuration variables,
// which redirect writes or change what git reports in the same way. GIT_CEILING_DIRECTORIES is the parent of dir, so
// git finds no repository above dir.
func childEnv(environ []string, dir string) []string {
	environ = slices.DeleteFunc(environ, func(variable string) bool {
		return strings.HasPrefix(strings.ToUpper(variable), "GIT_")
	})

	return append(environ, "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
}
