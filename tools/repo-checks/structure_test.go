// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

// Rule R3 and the no-network rule for the Guard packages (NFR-3.2; the import rules and the Guard
// classification rules 1 and 2 of the design notes, which are kept outside this repository), as the linters of
// .golangci.yaml enforce them in make lint. Each test runs the pinned
// golangci-lint with the configuration of the work tree on a fixture tree outside it; a missing tool fails the test.

// workTree is the root of the work tree, seen from this package.
const workTree = "../.."

// modulePath is the module of the work tree and of the fixtures.
const modulePath = "github.com/secruna/secruna"

// guardPackages are the Guard packages (pkg/policy, action, classify, chain, event, sign) and the three of the
// Guard classification (action, classify, secrets).
func guardPackages() []string {
	return []string{"action", "chain", "classify", "event", "policy", "secrets", "sign"}
}

// lintBase is a clean module: every Guard package and an internal package, with what the rules must not flag.
// pkg/policy imports net/url, which does not import net; pkg/classify has a method named init; internal/ reads the
// clock, which only pkg/* may not; a test file of pkg/sign imports net and net/http, which only non-test files may not.
// The modules golang.org/x/net and github.com/jackc/pgx/v5 are local stand-ins under xnet/ and pgx/, so that the
// fixture resolves them offline.
func lintBase() map[string]string {
	files := map[string]string{
		"go.mod": "module github.com/secruna/secruna\n\ngo 1.27.0\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.0.0\n" +
			"\tgolang.org/x/net v0.0.0\n)\n\nreplace (\n\tgithub.com/jackc/pgx/v5 => ./pgx\n\tgolang.org/x/net => ./xnet\n)\n",
		"pgx/go.mod":       "module github.com/jackc/pgx/v5\n\ngo 1.27.0\n",
		"pgx/doc.go":       "// Package pgx is a fixture.\npackage pgx\n",
		"xnet/go.mod":      "module golang.org/x/net\n\ngo 1.27.0\n",
		"xnet/html/doc.go": "// Package html is a fixture.\npackage html\n",
		"pkg/sign/net_test.go": "package sign\n\nimport (\n\t_ \"net\"      // fixture: allowed in a test file\n" +
			"\t_ \"net/http\" // fixture: allowed in a test file\n)\n",
		"internal/platform/paths/paths.go": "// Package paths is a fixture.\npackage paths\n\nimport \"time\"\n\n" +
			"// Stamp returns the current time.\nfunc Stamp() int64 { return time.Now().Unix() }\n",
		"pkg/policy/host.go": "package policy\n\nimport \"net/url\"\n\n// Host returns the host of u.\n" +
			"func Host(u *url.URL) string { return u.Host }\n",
		"pkg/classify/table.go": "package classify\n\n// Table is a fixture.\ntype Table struct{ n int }\n\n" +
			"func (t *Table) init() { t.n = 1 }\n\n// New returns a table.\nfunc New() *Table {\n\tt := &Table{}\n\tt.init()\n\n\treturn t\n}\n",
	}

	for _, p := range guardPackages() {
		files["pkg/"+p+"/doc.go"] = "// Package " + p + " is a fixture.\npackage " + p + "\n"
	}

	return files
}

// violation is a file added to the base and the finding that must name it: a line of the linter output that starts
// with the file and contains every text.
type violation struct {
	file, content string
	texts         []string
}

func blankImport(pkg, path string) string {
	return "package " + pkg + "\n\nimport _ \"" + path + "\" // fixture: a banned import\n"
}

// violations lists the negative controls: each is a file that the configuration must reject.
func violations() []violation {
	const (
		r3      = "is not allowed from list 'r3-pkg-is-pure': R3: pkg/* imports no "
		network = "is not allowed from list 'r3-guard-packages-no-network': R3 (NFR-3.2): the Guard packages import no network package"
		inits   = "don't use `init` function (gochecknoinits)"
		globals = "work is a global variable (gochecknoglobals)"
		clock   = "use of `time.Now` forbidden because \"pkg: time is passed in, never read from the clock\" (forbidigo)"
	)

	vs := []violation{
		{"pkg/policy/leak.go", blankImport("policy", "net/http"), []string{"import 'net/http' " + r3 + "net/http (depguard)"}},
		{"pkg/action/leak.go", blankImport("action", "os/exec"), []string{"import 'os/exec' " + r3 + "os/exec (depguard)"}},
		{"pkg/chain/leak.go", blankImport("chain", "database/sql"), []string{"import 'database/sql' " + r3 + "database driver (depguard)"}},
		{
			"pkg/chain/pgx.go", blankImport("chain", "github.com/jackc/pgx/v5"),
			[]string{"import 'github.com/jackc/pgx/v5' " + r3 + "database driver (depguard)"},
		},
		{
			"pkg/event/leak.go", blankImport("event", "github.com/secruna/secruna/internal/platform/paths"),
			[]string{r3 + "internal/* (depguard)"},
		},
		{"pkg/sign/tls.go", blankImport("sign", "crypto/tls"), []string{"import 'crypto/tls' " + network}},
		{"pkg/sign/x509.go", blankImport("sign", "crypto/x509"), []string{"import 'crypto/x509' " + network}},
		{"pkg/secrets/smtp.go", blankImport("secrets", "net/smtp"), []string{"import 'net/smtp' " + network}},
		{"pkg/classify/rpc.go", blankImport("classify", "net/rpc/jsonrpc"), []string{"import 'net/rpc/jsonrpc' " + network}},
		{"pkg/action/mail.go", blankImport("action", "net/mail"), []string{"import 'net/mail' " + network}},
		{"pkg/policy/syslog.go", blankImport("policy", "log/syslog"), []string{"import 'log/syslog' " + network}},
		{"pkg/chain/textproto.go", blankImport("chain", "net/textproto"), []string{"import 'net/textproto' " + network}},
		{"pkg/event/expvar.go", blankImport("event", "expvar"), []string{"import 'expvar' " + network}},
		{"pkg/secrets/multipart.go", blankImport("secrets", "mime/multipart"), []string{"import 'mime/multipart' " + network}},
		{"pkg/classify/html.go", blankImport("classify", "golang.org/x/net/html"), []string{"import 'golang.org/x/net/html' " + network}},
		{
			"pkg/policy/clock.go", "package policy\n\nimport \"time\"\n\n// Now reads the clock.\nfunc Now() time.Time { return time.Now() }\n",
			[]string{clock},
		},
		{"pkg/classify/init_test.go", "package classify_test\n\nfunc init() {}\n", []string{inits}},
	}

	for _, p := range guardPackages() {
		vs = append(vs, violation{"pkg/" + p + "/net.go", blankImport(p, "net"), []string{"import 'net' " + network}})
	}

	for _, p := range []string{"action", "classify", "secrets"} { // Guard classification rule 2: no work at start-up
		vs = append(vs,
			violation{"pkg/" + p + "/init.go", "package " + p + "\n\nfunc init() {}\n", []string{inits}},
			violation{
				"pkg/" + p + "/global.go",
				"package " + p + "\n\nvar work = compute()\n\nfunc compute() int { return len(\"fixture\") }\n\n" +
					"// Work is a fixture.\nfunc Work() int { return work }\n",
				[]string{globals},
			})
	}

	return vs
}

// writeTree writes the files into a new directory and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()

	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(files[name]), 0o600)); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// lint writes the files and the configuration into a new directory and runs the pinned golangci-lint there, offline;
// the configuration sits at the root of the fixture, so that its paths resolve as they do in the work tree. It
// uses a fresh analysis cache so the result is evidence for this run, even when make supplies a shared cache.
// It returns the exit code and the output. A linter that does not start fails the test.
func lint(t *testing.T, config string, files map[string]string) (int, string) {
	t.Helper()

	tool, err := filepath.Abs(filepath.Join(workTree, "bin", "golangci-lint"))
	if err != nil {
		t.Fatal(err)
	}

	files = maps.Clone(files)
	files[".golangci.yaml"] = config
	dir := writeTree(t, files)

	var out bytes.Buffer

	cmd := exec.CommandContext(t.Context(), tool, "run", "--allow-parallel-runners", "--output.text.colors=false", "./...")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=readonly",
		"GOLANGCI_LINT_CACHE="+t.TempDir())

	err = cmd.Run()
	t.Logf("golangci-lint with a fresh analysis cache:\n%s", out.String())

	var exit *exec.ExitError

	switch {
	case err == nil:
		return 0, out.String()
	case errors.As(err, &exit) && exit.ExitCode() == 1: // 1: issues found; anything else: the linter did not run
		return 1, out.String()
	}

	t.Fatalf("golangci-lint did not run (run make setup): %v\n%s", err, out.String())

	return 0, ""
}

// config returns the configuration of the work tree.
func config(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(workTree, ".golangci.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// caught reports whether a line of the output starts with the file of v and contains every text of v.
func caught(out string, v violation) bool {
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, v.file+":") && !slices.ContainsFunc(v.texts, func(s string) bool { return !strings.Contains(line, s) }) {
			return true
		}
	}

	return false
}

// withViolations returns the base with every violation added.
func withViolations() map[string]string {
	files := lintBase()
	for _, v := range violations() {
		files[v.file] = v.content
	}

	return files
}

// TestLintBaseIsClean is the false-positive control: on the clean base the configuration reports nothing.
func TestLintBaseIsClean(t *testing.T) {
	t.Parallel()

	if code, out := lint(t, config(t), lintBase()); code != 0 {
		t.Errorf("the clean base fails golangci-lint (exit %d):\n%s", code, out)
	}
}

// TestLintRejectsGuardPackagesThatImportNetworkOrDeclareInit rejects an import
// of net/http, os/exec, database/sql or internal/* into pkg/* (R3), of a network package into a Guard package, an
// init function or a computed package-level variable in pkg/action, pkg/classify or pkg/secrets, and a call of time.Now in pkg/*, each named with its file.
func TestLintRejectsGuardPackagesThatImportNetworkOrDeclareInit(t *testing.T) {
	t.Parallel()

	code, out := lint(t, config(t), withViolations())
	if code != 1 {
		t.Errorf("golangci-lint exit code %d, want 1", code)
	}

	for _, v := range violations() {
		if !caught(out, v) {
			t.Errorf("%s: no finding with %q", v.file, v.texts)
		}
	}

	if t.Failed() {
		t.Logf("golangci-lint output:\n%s", out)
	}
}

// broken returns the configuration with depguard, gochecknoinits and gochecknoglobals switched off and the time.Now ban renamed.
func broken(t *testing.T, config string) string {
	t.Helper()

	for _, edit := range [][2]string{
		{"\n    - depguard\n", "\n"},
		{"\n    - gochecknoinits\n", "\n"},
		{"\n    - gochecknoglobals\n", "\n"},
		{"pattern: ^time\\.Now$", "pattern: ^time\\.Never$"},
	} {
		if !strings.Contains(config, edit[0]) {
			t.Fatalf("the negative control cannot break the configuration: %q is not in .golangci.yaml", edit[0])
		}

		config = strings.Replace(config, edit[0], edit[1], 1)
	}

	return config
}

// TestLintNegativeControlBrokenConfigCatchesNothing is the test of the test: with the four rules switched off, the
// same tree yields none of the findings, so each one comes from its rule and not from another linter.
func TestLintNegativeControlBrokenConfigCatchesNothing(t *testing.T) {
	t.Parallel()

	_, out := lint(t, broken(t, config(t)), withViolations())

	for _, v := range violations() {
		if caught(out, v) {
			t.Errorf("%s: found with the rules switched off, so the finding does not prove the rule", v.file)
		}
	}

	if strings.Contains(out, "typecheck") {
		t.Errorf("the fixture does not compile, so no linter saw it:\n%s", out)
	}
}

const (
	// pureRule is the depguard rule of .golangci.yaml that keeps every package under pkg/ pure.
	pureRule = "r3-pkg-is-pure"
	// guardRule is the depguard rule of .golangci.yaml that bans network packages from the Guard packages.
	guardRule = "r3-guard-packages-no-network"
)

// depguardRule is the part of a depguard rule that the tests read.
type depguardRule struct {
	Files []string `yaml:"files"`
	Deny  []struct {
		Pkg string `yaml:"pkg"`
	} `yaml:"deny"`
}

// depguardRules returns the depguard rules of a configuration by name.
func depguardRules(t *testing.T, config string) map[string]depguardRule {
	t.Helper()

	var parsed struct {
		Linters struct {
			Settings struct {
				Depguard struct {
					Rules map[string]depguardRule `yaml:"rules"`
				} `yaml:"depguard"`
			} `yaml:"settings"`
		} `yaml:"linters"`
	}

	if err := yaml.Unmarshal([]byte(config), &parsed); err != nil {
		t.Fatalf(".golangci.yaml: %v", err)
	}

	return parsed.Linters.Settings.Depguard.Rules
}

// TestGuardRuleNamesEveryGuardPackage compares the files entries of the no-network rule with the Guard packages.
// TestGuardPackagesReachNoNetworkPackage proves that those packages exist, so a renamed package fails one of the two.
func TestGuardRuleNamesEveryGuardPackage(t *testing.T) {
	t.Parallel()

	want := []string{"!$test"}
	for _, p := range guardPackages() {
		want = append(want, "**/pkg/"+p+"/**")
	}

	diff := func(config string) string {
		return cmp.Diff(want, slices.Sorted(slices.Values(depguardRules(t, config)[guardRule].Files)))
	}

	if d := diff(config(t)); d != "" {
		t.Errorf("files of %s (-want +got):\n%s", guardRule, d)
	}

	if diff(strings.Replace(config(t), "**/pkg/classify/**", "**/pkg/classifier/**", 1)) == "" {
		t.Error("negative control: a renamed entry is not noticed")
	}
}

// TestPureRuleCoversEveryPublicPackage pins the files entries of the rule for pkg/*: every package under pkg/, and test
// files as the only exemption.
func TestPureRuleCoversEveryPublicPackage(t *testing.T) {
	t.Parallel()

	diff := func(config string) string {
		return cmp.Diff([]string{"!$test", "**/pkg/**"}, slices.Sorted(slices.Values(depguardRules(t, config)[pureRule].Files)))
	}

	if d := diff(config(t)); d != "" {
		t.Errorf("files of %s (-want +got):\n%s", pureRule, d)
	}

	if diff(strings.Replace(config(t), `["**/pkg/**", "!$test"]`, `["**/pkg/**", "!$test", "!**/pkg/mcpid/**"]`, 1)) == "" {
		t.Error("negative control: an added exemption is not noticed")
	}
}

// platforms are the operating systems whose import graphs the tests load.
func platforms() []string { return []string{"darwin", "linux", "windows"} }

// tagSets returns the values of -tags with which the tests load the packages under pkg/ in dir: none, and all the tags
// that the build constraints of their non-test files name. The platform tags are left out: go list sets them itself.
func tagSets(t *testing.T, dir string) []string {
	t.Helper()

	platform := append(platforms(), "unix", "amd64", "arm64", "cgo", "gc")
	tags := map[string]bool{}

	err := filepath.WalkDir(filepath.Join(dir, "pkg"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}

		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments|parser.PackageClauseOnly)
		if err != nil {
			return err
		}

		for _, group := range file.Comments {
			for _, comment := range group.List {
				if !constraint.IsGoBuild(comment.Text) {
					continue
				}

				expr, err := constraint.Parse(comment.Text)
				if err != nil {
					return err
				}

				expr.Eval(func(tag string) bool { // Eval visits every tag
					if !slices.Contains(platform, tag) && !strings.HasPrefix(tag, "go1.") {
						tags[tag] = true
					}

					return false
				})
			}
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(tags) == 0 {
		return []string{""}
	}

	return []string{"", strings.Join(slices.Sorted(maps.Keys(tags)), ",")}
}

// dependencies returns, for each package that matches pattern in dir and has a non-test Go file, every package it
// reaches in a build with tags. It runs offline; a go list that fails or lists nothing fails the test.
func dependencies(t *testing.T, dir, goos, tags, pattern string) map[string][]string {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), "go", "list", "-tags="+tags, "-f",
		"{{if .GoFiles}}{{.ImportPath}}{{range .Deps}} {{.}}{{end}}{{end}}", pattern)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &stdout, &stderr
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off",
		"GOFLAGS=-mod=readonly")

	if err := cmd.Run(); err != nil {
		t.Fatalf("go list %s on %s: %v\n%s", pattern, goos, err, stderr.String())
	}

	deps := map[string][]string{}

	for line := range strings.Lines(stdout.String()) {
		if fields := strings.Fields(line); len(fields) > 0 {
			deps[fields[0]] = fields[1:]
		}
	}

	if len(deps) == 0 {
		t.Fatalf("go list %s on %s lists no package", pattern, goos)
	}

	return deps
}

// guardProblems names each Guard package that is missing from the module in dir, and each package at or below one
// that reaches net or golang.org/x/net, directly or through any other package, in a build with any of the tagSets.
func guardProblems(t *testing.T, dir, goos string) []string {
	t.Helper()

	var problems []string

	for _, tags := range tagSets(t, dir) {
		problems = append(problems, guardProblemsWith(t, dir, goos, tags)...)
	}

	slices.Sort(problems)

	return slices.Compact(problems)
}

func guardProblemsWith(t *testing.T, dir, goos, tags string) []string {
	t.Helper()

	var problems []string

	deps := dependencies(t, dir, goos, tags, "./pkg/...")

	for _, p := range guardPackages() {
		base := modulePath + "/pkg/" + p
		if _, ok := deps[base]; !ok {
			problems = append(problems, "pkg/"+p+" is missing")
		}

		for _, id := range slices.Sorted(maps.Keys(deps)) {
			if id != base && !strings.HasPrefix(id, base+"/") {
				continue
			}

			for _, dep := range deps[id] {
				if dep == "net" || strings.HasPrefix(dep+"/", "golang.org/x/net/") {
					problems = append(problems, strings.TrimPrefix(id, modulePath+"/")+" reaches "+dep)
				}
			}
		}
	}

	return problems
}

// TestGuardPackagesReachNoNetworkPackage closes what depguard, which sees direct imports only, leaves open: no Guard
// package of the work tree reaches a network package through another package, and every Guard package exists.
func TestGuardPackagesReachNoNetworkPackage(t *testing.T) {
	t.Parallel()

	for _, goos := range platforms() {
		if problems := guardProblems(t, workTree, goos); len(problems) > 0 {
			t.Errorf("on %s:\n%s", goos, strings.Join(problems, "\n"))
		}
	}
}

// TestGuardProblemsNegativeControl is the test of the test: a route through pkg/canon, a route in a subpackage and a
// renamed Guard package are each reported, and the clean base is not.
func TestGuardProblemsNegativeControl(t *testing.T) {
	t.Parallel()

	files := lintBase()
	if problems := guardProblems(t, writeTree(t, files), "linux"); len(problems) > 0 {
		t.Errorf("the clean base has problems: %q", problems)
	}

	files["pkg/canon/canon.go"] = blankImport("canon", "net")
	files["pkg/action/route.go"] = blankImport("action", modulePath+"/pkg/canon")
	files["pkg/sign/keysets/keysets.go"] = blankImport("keysets", "golang.org/x/net/html")
	files["pkg/chainlink/doc.go"] = "// Package chainlink is a fixture.\npackage chainlink\n"
	files["pkg/event/tagged.go"] = "//go:build fixturetag\n\n" + blankImport("event", "crypto/x509")
	delete(files, "pkg/chain/doc.go")

	want := []string{
		"pkg/action reaches net",
		"pkg/chain is missing",
		"pkg/event reaches net",
		"pkg/sign/keysets reaches golang.org/x/net/html",
	}
	if diff := cmp.Diff(want, guardProblems(t, writeTree(t, files), "linux")); diff != "" {
		t.Errorf("problems (-want +got):\n%s", diff)
	}
}

// allowedSyscalls are the names of package syscall that a Guard package may use: a flag and an error number, no call.
func allowedSyscalls() []string { return []string{"ENOTDIR", "O_NONBLOCK"} }

// sourcePackage is the part of a package that go list -json reports and nativeProblems reads.
type sourcePackage struct {
	ImportPath, Dir string
	Standard        bool

	GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles, SwigFiles, SwigCXXFiles, SysoFiles []string
}

// nativeProblems names what the import graph cannot show in a Guard package of the module in dir, and in every package
// outside the standard library that one reaches: cgo, assembly and other files that are not Go, an import of unsafe
// (which go:linkname needs), and a use of package syscall beyond allowedSyscalls. It also names each init function of
// the three packages of Guard classification rule 2, which the linter sees on the platform it runs on only. It loads a
// build with each of the tagSets.
func nativeProblems(t *testing.T, dir, goos, goarch string) []string {
	t.Helper()

	var problems []string

	for _, tags := range tagSets(t, dir) {
		problems = append(problems, nativeProblemsWith(t, dir, goos, goarch, tags)...)
	}

	slices.Sort(problems)

	return slices.Compact(problems)
}

func nativeProblemsWith(t *testing.T, dir, goos, goarch, tags string) []string {
	t.Helper()

	args := []string{"list", "-tags=" + tags, "-deps", "-json=ImportPath,Dir,Standard,GoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles," +
		"FFiles,SFiles,SwigFiles,SwigCXXFiles,SysoFiles"}
	for _, p := range guardPackages() {
		args = append(args, "./pkg/"+p+"/...")
	}

	var stdout, stderr bytes.Buffer

	// With CGO_ENABLED=0 go list leaves a file that imports "C" out, so cgo is on; go list compiles nothing.
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &stdout, &stderr
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=1", "GOWORK=off", "GOPROXY=off",
		"GOFLAGS=-mod=readonly")

	if err := cmd.Run(); err != nil {
		t.Fatalf("go list on %s/%s: %v\n%s", goos, goarch, err, stderr.String())
	}

	var problems []string

	checked := 0

	for dec := json.NewDecoder(&stdout); dec.More(); {
		var p sourcePackage
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}

		if p.Standard {
			continue
		}

		name := strings.TrimPrefix(p.ImportPath, modulePath+"/")

		for _, file := range slices.Concat(p.CgoFiles, p.CFiles, p.CXXFiles, p.MFiles, p.HFiles, p.FFiles, p.SFiles,
			p.SwigFiles, p.SwigCXXFiles, p.SysoFiles) {
			problems = append(problems, name+"/"+file+" is native code")
		}

		noInit := slices.ContainsFunc([]string{"action", "classify", "secrets"}, func(pkg string) bool {
			return strings.HasPrefix(name+"/", "pkg/"+pkg+"/")
		})

		for _, file := range p.GoFiles {
			checked++

			for _, use := range nativeUses(t, filepath.Join(p.Dir, file), noInit) {
				problems = append(problems, name+"/"+file+" "+use)
			}
		}
	}

	if checked == 0 {
		t.Fatalf("no Go file of a Guard package on %s/%s, so nothing was checked", goos, goarch)
	}

	return problems
}

// nativeUses returns what one Go file does that nativeProblems reports. A dot import of syscall is reported as a
// whole, because its names cannot be told from those of the package.
func nativeUses(t *testing.T, path string, noInit bool) []string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	var uses []string

	local := map[string]bool{} // the names under which the file imports syscall

	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}

		switch {
		case imported == "unsafe":
			uses = append(uses, "imports unsafe")
		case imported == "syscall" && spec.Name == nil:
			local["syscall"] = true
		case imported == "syscall" && spec.Name.Name == ".":
			uses = append(uses, "dot-imports syscall")
		case imported == "syscall":
			local[spec.Name.Name] = true
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if noInit && n.Recv == nil && n.Name.Name == "init" {
				uses = append(uses, "declares init")
			}
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && local[x.Name] && !slices.Contains(allowedSyscalls(), n.Sel.Name) {
				uses = append(uses, "uses syscall."+n.Sel.Name)
			}
		}

		return true
	})

	return uses
}

// TestGuardPackagesHoldNoNativeCode closes what an import rule leaves open: a socket opened through package syscall,
// cgo or assembly imports no network package.
func TestGuardPackagesHoldNoNativeCode(t *testing.T) {
	t.Parallel()

	for _, goos := range platforms() {
		for _, goarch := range []string{"amd64", "arm64"} {
			if problems := nativeProblems(t, workTree, goos, goarch); len(problems) > 0 {
				t.Errorf("on %s/%s:\n%s", goos, goarch, strings.Join(problems, "\n"))
			}
		}
	}
}

// TestNativeProblemsNegativeControl is the test of the test: each way around the import rules is reported, also in a
// package that a Guard package reaches and in a file of another platform, and the clean base with the allowed names of
// syscall and a method named init is not.
func TestNativeProblemsNegativeControl(t *testing.T) {
	t.Parallel()

	files := lintBase()
	files["pkg/action/flags.go"] = "package action\n\nimport \"syscall\"\n\n// Flags is a fixture.\n" +
		"func Flags() (int, error) { return syscall.O_NONBLOCK, syscall.ENOTDIR }\n"

	if problems := nativeProblems(t, writeTree(t, files), "linux", "amd64"); len(problems) > 0 {
		t.Errorf("the clean base has problems: %q", problems)
	}

	files["pkg/action/socket.go"] = "package action\n\nimport sys \"syscall\"\n\n// Socket is a fixture.\n" +
		"func Socket() (int, error) { return sys.Socket(sys.AF_INET, sys.SOCK_STREAM, 0) }\n"
	files["pkg/chain/dot.go"] = "package chain\n\nimport . \"syscall\"\n\n// Pid is a fixture.\nfunc Pid() int { return Getpid() }\n"
	files["pkg/classify/init_windows.go"] = "package classify\n\nfunc init() {}\n"
	files["pkg/event/event.go"] = blankImport("event", modulePath+"/pkg/canon")
	files["pkg/canon/canon.go"] = blankImport("canon", "unsafe")
	files["pkg/policy/cgo.go"] = "package policy\n\nimport \"C\"\n"
	files["pkg/sign/sock_arm64.s"] = "// fixture\n"
	files["pkg/secrets/tagged.go"] = "//go:build fixturetag\n\npackage secrets\n\nfunc init() {}\n"

	dir := writeTree(t, files)
	everywhere := []string{
		"pkg/secrets/tagged.go declares init",
		"pkg/action/socket.go uses syscall.AF_INET",
		"pkg/action/socket.go uses syscall.SOCK_STREAM",
		"pkg/action/socket.go uses syscall.Socket",
		"pkg/canon/canon.go imports unsafe",
		"pkg/chain/dot.go dot-imports syscall",
		"pkg/policy/cgo.go is native code",
	}

	for _, tc := range []struct{ goos, goarch, more string }{
		{"linux", "arm64", "pkg/sign/sock_arm64.s is native code"},
		{"windows", "amd64", "pkg/classify/init_windows.go declares init"},
	} {
		want := slices.Sorted(slices.Values(append(slices.Clone(everywhere), tc.more)))
		if diff := cmp.Diff(want, nativeProblems(t, dir, tc.goos, tc.goarch)); diff != "" {
			t.Errorf("problems on %s/%s (-want +got):\n%s", tc.goos, tc.goarch, diff)
		}
	}
}

// undenied returns the packages of the standard library that reach net on goos and that no entry of deny matches. An
// entry matches as in depguard: a prefix, or the whole path if it ends in "$". Internal and vendored packages, which
// no other module can import, are left out.
func undenied(t *testing.T, goos string, deny []string) []string {
	t.Helper()

	var open []string

	for id, deps := range dependencies(t, workTree, goos, "", "std") {
		if id != "net" && !slices.Contains(deps, "net") || strings.HasPrefix(id, "vendor/") ||
			slices.Contains(strings.Split(id, "/"), "internal") {
			continue
		}

		if !slices.ContainsFunc(deny, func(entry string) bool {
			exact, whole := strings.CutSuffix(entry, "$")

			return whole && id == exact || !whole && strings.HasPrefix(id, entry)
		}) {
			open = append(open, id)
		}
	}

	slices.Sort(open)

	return open
}

// TestGuardRuleDeniesEveryStandardNetworkPackage recomputes the list of the configuration from the toolchain in use,
// so that a package that a later Go release adds, or that starts to import net, fails here.
func TestGuardRuleDeniesEveryStandardNetworkPackage(t *testing.T) {
	t.Parallel()

	var deny []string

	rules := depguardRules(t, config(t))
	for _, name := range []string{pureRule, guardRule} {
		for _, d := range rules[name].Deny {
			deny = append(deny, d.Pkg)
		}
	}

	for _, goos := range platforms() {
		if open := undenied(t, goos, deny); len(open) > 0 {
			t.Errorf("on %s the configuration does not deny %q", goos, open)
		}
	}

	without := slices.DeleteFunc(slices.Clone(deny), func(entry string) bool { return entry == "expvar$" })
	if diff := cmp.Diff([]string{"expvar"}, undenied(t, "linux", without)); diff != "" {
		t.Errorf("negative control: the list without expvar (-want +got):\n%s", diff)
	}
}
