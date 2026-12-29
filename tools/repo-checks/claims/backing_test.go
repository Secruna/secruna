// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// feedImporter is the Scan package allowed to import a
// network package: the known-bad feed update (tech-stack.md §4 rule R5,
// scan-engine.md §8.8, PRIVACY.md row "secruna feed update").
const feedImporter = "github.com/secruna/secruna/internal/scan/feed"

// mcpReason is the reason of every package that "secruna mcp serve" links: the
// server runs on the SDK's stdio transport only (internal/mcpserver), the SDK's
// HTTP, OAuth and command transports are linked but not used, and the path of
// "secruna version" calls no package that reaches them (secrunaVersionPath).
const mcpReason = `"secruna mcp serve" (MCP SDK, stdio transport only; PRIVACY.md row "secruna mcp serve")`

// secrunaNetworkImporters is the exact list of packages of the secruna build
// graph, outside the standard library, that may import net, net/http or
// crypto/tls directly, each with the command that reaches it. Any other
// importer fails TestSecrunaVersionContactsNoHost with its name. None of
// these is reached from the path of "secruna version" (secrunaVersionPath).
func secrunaNetworkImporters() map[string]string {
	return map[string]string{
		"github.com/secruna/secruna/internal/controlclient": `"secruna login" (including --refresh-keys) and "secruna logout": Control HTTPS requests (overview.md §7; PRIVACY.md login/logout rows)`,
		feedImporter: `"secruna feed update" (scan-engine.md §8.8; PRIVACY.md row "secruna feed update")`,
		"github.com/secruna/secruna/internal/scan/github":      `organisation-mode GitHub API client (scan-engine.md §13; PRIVACY.md row "secruna (organisation mode, Scan v0.2)"); no flag of this binary starts the client yet`,
		"github.com/modelcontextprotocol/go-sdk/mcp":           mcpReason,
		"github.com/modelcontextprotocol/go-sdk/auth":          mcpReason,
		"github.com/modelcontextprotocol/go-sdk/oauthex":       mcpReason,
		"github.com/modelcontextprotocol/go-sdk/internal/util": mcpReason,
		"golang.org/x/oauth2":                                  mcpReason + ", imported by go-sdk/auth",
		"golang.org/x/oauth2/internal":                         mcpReason + ", imported by golang.org/x/oauth2",
	}
}

// secrunaExecImporters is the exact list of packages of the secruna build
// graph that may import os/exec directly, each with the command that starts a
// process through it. Any other importer fails with its name. None of these
// is reached from the path of "secruna version" (secrunaVersionPath).
func secrunaExecImporters() map[string]string {
	return map[string]string{
		"github.com/secruna/secruna/internal/platform/keychain": `"secruna login", "secruna logout" and "secruna guard doctor": macOS keychain access through /usr/bin/security, and on Linux the Secret Service over the session bus (PRIVACY.md login/logout rows)`,
		"github.com/secruna/secruna/internal/cli":               `"secruna login": browser launcher, foreground sync and timer installation; "secruna logout": timer removal (PRIVACY.md login/logout rows); "secruna report --format pdf": the Typst compiler found on PATH (ADR 0016)`,
		"github.com/secruna/secruna/internal/scan/versions":     `"secruna scan --detect-versions" (FR-1.7, SEC-13)`,
		"github.com/secruna/secruna/internal/guard/compile":     `"secruna guard apply" and "secruna guard validate": codex execpolicy check of the compiled rules`,
		"github.com/secruna/secruna/internal/guard/apply":       `"secruna guard apply": the managed Claude Code settings tool`,
		"github.com/secruna/secruna/internal/guard/doctor":      `"secruna guard doctor": the registered hook and the client's --version`,
		"github.com/modelcontextprotocol/go-sdk/mcp":            mcpReason + "; its CommandTransport is not used",
		// go-keyring v0.2.8's D-Bus transport (v5.2.2, BSD-2-Clause), pinned and
		// approved with the Linux keychain backend. Its dbus-launch autolaunch is
		// never reached: the backend probes with SessionBusPrivateNoAutoStartup first.
		"github.com/godbus/dbus/v5": `"secruna login", "secruna logout" and the explicit "secruna scan --upload" key load on Linux: dbus-launch autolaunch, never reached (internal/platform/keychain probes without autostart)`,
	}
}

// moduleMark stands first in the imports of a package outside the standard
// library in the output of goListGraph. No import path contains a parenthesis.
const moduleMark = "(module)"

// linkViolations reads the output of goListGraph and returns the number of
// packages it listed and one message per violation: a forbidden package in
// the graph, or a package outside the exact network/execution import allowances.
//
// networkImporters nil is the check of a binary without any network command.
// Otherwise it is the exact list of packages outside the
// standard library that may import net, net/http or crypto/tls directly:
// net/http and crypto/tls are then allowed in the graph, the standard library
// (isStandard, and without moduleMark) may import them, and every other
// importer is a violation.
func linkViolations(binary, listing string, networkImporters map[string]string) (int, []string) {
	// forbiddenDeps can open a connection or start a process; neither
	// version binary may link any of them.
	forbiddenDeps := map[string]bool{
		"net/http": true, "net/rpc": true, "net/smtp": true, "crypto/tls": true, "os/exec": true, "plugin": true,
	}

	allowExec := binary == "./cmd/secruna"
	if allowExec {
		delete(forbiddenDeps, "os/exec")
	}
	execImporters := secrunaExecImporters()
	var execLinked, execAllowed bool

	// netImporterAllowList is the exact list of packages that may import
	// "net" directly. github.com/spf13/pflag (the cobra flag parser)
	// imports it only for its IP flag types, which secruna does not
	// register; "version" is dispatched in main before the cobra tree is
	// built (tech-stack.md §4).
	netImporterAllowList := map[string]bool{
		"github.com/spf13/pflag": true,
		// go-keyring v0.2.8's D-Bus transport (v5.2.2, BSD-2-Clause), pinned and
		// approved with the Linux keychain backend. It reaches only the session
		// bus named by the user's session, from internal/platform/keychain's
		// Linux backend ("secruna login", "secruna logout" and the explicit
		// "scan --upload" key load); it never autolaunches dbus-launch, because
		// the backend probes with SessionBusPrivateNoAutoStartup first.
		"github.com/godbus/dbus/v5": true,
	}

	networkPkgs := map[string]bool{"net": true}
	if networkImporters != nil {
		delete(forbiddenDeps, "net/http")
		delete(forbiddenDeps, "crypto/tls")

		networkPkgs["net/http"] = true
		networkPkgs["crypto/tls"] = true
	}

	var (
		problems     []string
		count        int
		netLinked    bool
		netAllowed   bool
		httpLinked   bool
		importerSeen bool
	)

	for line := range strings.Lines(listing) {
		importPath, imports, _ := strings.Cut(strings.TrimSpace(line), " ")
		if importPath == "" {
			continue
		}

		count++

		switch importPath {
		case "net":
			netLinked = true
		case "net/http", "crypto/tls":
			httpLinked = true
		}

		if importPath == "os/exec" {
			execLinked = true
		}

		if forbiddenDeps[importPath] {
			problems = append(problems, binary+" links "+importPath+": it could contact a host; update PRIVACY.md and docs/claims.md")
		}

		imported := strings.Fields(strings.Trim(imports, "[]"))
		standard := isStandard(importPath) && (len(imported) == 0 || imported[0] != moduleMark)

		for _, imp := range imported {
			if imp == "os/exec" && allowExec {
				if _, ok := execImporters[importPath]; ok {
					execAllowed = true
				} else {
					problems = append(problems, binary+" links os/exec through "+importPath+", which is not on the allow-list")
				}
			}
			if !networkPkgs[imp] {
				continue
			}

			_, listed := networkImporters[importPath]

			switch {
			case listed:
				importerSeen = true
			case networkImporters != nil && standard:
				// the standard library under net/http and crypto/tls
			case imp == "net" && netImporterAllowList[importPath]:
				netAllowed = true
			default:
				problems = append(problems, binary+" links "+imp+" through "+importPath+", which is not on the allow-list: it could contact a host; update PRIVACY.md and docs/claims.md")
			}
		}
	}

	if networkImporters != nil && httpLinked && !importerSeen && len(problems) == 0 {
		problems = append(problems, binary+" links net/http or crypto/tls but no first-party importer was read: the graph was not read")
	}

	if netLinked && !netAllowed && !importerSeen && len(problems) == 0 {
		problems = append(problems, binary+" links net but no importer was read: the graph was not read")
	}

	if allowExec && execLinked && !execAllowed && len(problems) == 0 {
		problems = append(problems, binary+" links os/exec but no importer was read: the graph was not read")
	}

	return count, problems
}

// isStandard reports whether the import path can be in the standard library:
// its first element has no dot (vendor/golang.org/x/... included). A module
// path can also have no dot, so linkViolations refuses moduleMark as well.
func isStandard(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")

	return !strings.Contains(first, ".")
}

// tier1OS lists the operating systems of tier 1. The build graph differs
// between them (the key store of each has its own backend), so the graph tests
// read it once for each and find the same on every development machine.
func tier1OS() []string { return []string{"darwin", "linux"} }

// goListGraph returns one line "path [imports]" for pkg and each package that
// it links on goos, read offline with go list -deps. The go command itself says
// which packages are outside the standard library; their imports start with
// moduleMark.
func goListGraph(t *testing.T, dir, pkg, goos string) string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	const format = `{{.ImportPath}} [{{if not .Standard}}` + moduleMark + ` {{end}}{{join .Imports " "}}]`

	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-f", format, pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOOS="+goos)

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("GOOS=%s go list -deps %s: %v", goos, pkg, err)
	}

	return string(out)
}

// TestSecrunaVersionContactsNoHost is the static companion of the job
// ci / egress, which backs the PRIVACY.md row of "secruna version"
// (docs/claims.md). secruna links net/http for
// "secruna feed update" and "secruna mcp serve", and os/exec for
// "--detect-versions", guard commands, and login/logout (which also links
// Control HTTPS), so the check is per command: the build graph reaches a network or execution
// package only through the importers listed with their reasons
// (secrunaNetworkImporters, secrunaExecImporters; "net" also through the flag
// parser); no package called on the path of "secruna version" and
// "secruna --version" in internal/cli reaches any of them (secrunaVersionPath);
// and in the non-test files of cmd/secruna and internal/cli only the "update"
// command built by newFeed refers to a function of internal/scan/feed that
// downloads.
func TestSecrunaVersionContactsNoHost(t *testing.T) {
	t.Parallel()

	for _, goos := range tier1OS() {
		graph := goListGraph(t, "../../..", "./cmd/secruna", goos)

		count, problems := linkViolations("./cmd/secruna", graph, secrunaNetworkImporters())
		if count < 5 {
			t.Fatalf("%s: go list -deps ./cmd/secruna listed %d packages; a graph that small was not read", goos, count)
		}

		problems = append(problems, secrunaVersionPath(t, "../../../internal/cli", graph)...)
		for _, p := range problems {
			t.Errorf("%s: %s", goos, p)
		}
	}

	refs, outside := updateReferences(t, "../../../cmd/secruna", "../../../internal/cli")
	if refs == 0 {
		t.Fatal("no reference to the feed update was read: the sources were not read")
	}

	for _, o := range outside {
		t.Errorf("%s refers to the feed update outside the command \"secruna feed update\": it could contact a host; update PRIVACY.md and docs/claims.md", o)
	}
}

// updateReferences parses the non-test Go files of the directories and
// returns the number of references to the downloading functions of
// internal/scan/feed and the positions of those outside the update command.
func updateReferences(t *testing.T, dirs ...string) (int, []string) {
	t.Helper()

	var (
		refs    int
		outside []string
	)

	for _, dir := range dirs {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(names) == 0 {
			t.Fatalf("no Go file read in %s (%v)", dir, err)
		}

		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}

			fset := token.NewFileSet()

			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}

			n, o := fileUpdateReferences(fset, f)
			refs += n
			outside = append(outside, o...)
		}
	}

	return refs, outside
}

// fileUpdateReferences counts the references in one file to a function of
// internal/scan/feed that downloads (under whatever names the file imports
// the package) and returns the positions of those that are not inside a
// cobra.Command{Use: "update", …} literal of the function newFeed. A dot
// import hides the references, so it counts as one outside the command.
func fileUpdateReferences(fset *token.FileSet, f *ast.File) (int, []string) {
	downloads := map[string]bool{
		"Update": true, "UpdateFromBuild": true, "UpdateInUse": true,
		"UpdateInUseWith": true, "UpdateKeySet": true, "RotateKeys": true,
	}

	var (
		refs    int
		outside []string
		allowed []ast.Node
	)

	locals := map[string]bool{}

	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)

		switch {
		case err != nil || p != feedImporter:
		case imp.Name == nil:
			locals["feed"] = true
		case imp.Name.Name == ".":
			refs++

			outside = append(outside, fset.Position(imp.Pos()).String())
		default:
			locals[imp.Name.Name] = true
		}
	}

	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "newFeed" {
			ast.Inspect(fn, func(n ast.Node) bool {
				if lit, ok := n.(*ast.CompositeLit); ok && isUpdateCommand(lit) {
					allowed = append(allowed, lit)
				}

				return true
			})
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || !downloads[sel.Sel.Name] {
			return true
		}

		if id, ok := sel.X.(*ast.Ident); !ok || !locals[id.Name] {
			return true
		}

		refs++

		for _, a := range allowed {
			if sel.Pos() >= a.Pos() && sel.End() <= a.End() {
				return true
			}
		}

		outside = append(outside, fset.Position(sel.Pos()).String())

		return true
	})

	return refs, outside
}

// isUpdateCommand reports whether the literal is cobra.Command{Use: "update", …}.
func isUpdateCommand(lit *ast.CompositeLit) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Command" {
		return false
	}

	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}

		key, isIdent := kv.Key.(*ast.Ident)
		val, isLit := kv.Value.(*ast.BasicLit)

		if isIdent && isLit && key.Name == "Use" && val.Value == `"update"` {
			return true
		}
	}

	return false
}

// TestLinkViolations proves that the check fails for a forbidden package and
// for any "net" importer other than the allow-listed one, naming it, and that
// with the feed importer allowed only internal/scan/feed and the standard
// library may import net/http or crypto/tls.
func TestLinkViolations(t *testing.T) {
	t.Parallel()

	feedGraph := "net []\ncrypto/tls [net]\nnet/http [crypto/tls net]\nvendor/golang.org/x/net/http/httpproxy [net]\n" +
		"github.com/spf13/pflag [fmt net]\n" + feedImporter + " [context net/http]\n"

	cases := []struct {
		name, importer, listing, want string
	}{
		{"allowed importer", "", "net []\ngithub.com/spf13/pflag [fmt net strings]\nmain [github.com/spf13/pflag]\n", ""},
		{"other importer", "", "net []\ngithub.com/spf13/pflag [net]\nexample.com/other [fmt net]\n", "net through example.com/other"},
		{"forbidden package", "", "net/http [net]\ncrypto/tls [net]\n", "links net/http"},
		{"net without importer", "", "net []\nmain [fmt]\n", "no importer was read"},
		{"no net", "", "fmt []\nmain [fmt]\n", ""},
		{"feed importer allowed", feedImporter, feedGraph, ""},
		{"feed importer refused in control", "", feedGraph, "links net/http"},
		{"other first-party importer refused", feedImporter, feedGraph + "github.com/secruna/secruna/internal/cli [net/http]\n", "net/http through github.com/secruna/secruna/internal/cli"},
		{"other tls importer refused", feedImporter, feedGraph + "example.com/other [crypto/tls]\n", "crypto/tls through example.com/other"},
		{"other net importer refused", feedImporter, feedGraph + "example.com/other [net]\n", "net through example.com/other"},
		{"importer without a dot is not standard", feedImporter, feedGraph + "acme/net [(module) net/http]\n", "net/http through acme/net"},
		{"process still forbidden", feedImporter, feedGraph + "os/exec []\n", "links os/exec"},
		{"http without the feed importer", feedImporter, "net []\nnet/http [net]\ngithub.com/spf13/pflag [net]\n", "no first-party importer was read"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var importers map[string]string
			if tc.importer != "" {
				importers = map[string]string{tc.importer: "test"}
			}

			_, problems := linkViolations("./cmd/x", tc.listing, importers)

			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("want no violation, got %q", problems)
				}

				return
			}

			joined := strings.Join(problems, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("want a violation containing %q, got %q", tc.want, problems)
			}
		})
	}
}

// TestUpdateReferences proves that the source check refuses a reference to the
// feed update outside the update command, also under another import name.
func TestUpdateReferences(t *testing.T) {
	t.Parallel()

	const header = "package cli\nimport (\n\t\"github.com/spf13/cobra\"\n\t%s \"" + feedImporter + "\"\n)\n"

	cases := []struct {
		name, alias, body string
		refs, outside     int
	}{
		{"update command", "", `func newFeed() { _ = &cobra.Command{Use: "update", RunE: func() { feed.UpdateFromBuild() }} }`, 1, 0},
		{"version command", "", `func newVersion() { _ = &cobra.Command{Use: "version", RunE: func() { feed.Update() }} }`, 1, 1},
		{"status command of newFeed", "", `func newFeed() { _ = &cobra.Command{Use: "status", RunE: func() { feed.Update() }} }`, 1, 1},
		{"renamed import", "f", `func run() { f.UpdateFromBuild() }`, 1, 1},
		{"dot import", ".", `func run() { Update() }`, 1, 1},
		{"key rotation", "", `func run() { feed.RotateKeys() }`, 1, 1},
		{"no reference", "", `func run() { feed.Load() }`, 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src := strings.Replace(header, "%s", tc.alias, 1) + tc.body + "\n"
			fset := token.NewFileSet()

			f, err := parser.ParseFile(fset, "x.go", src, 0)
			if err != nil {
				t.Fatal(err)
			}

			refs, outside := fileUpdateReferences(fset, f)
			if refs != tc.refs || len(outside) != tc.outside {
				t.Fatalf("refs %d, outside %q; want %d and %d", refs, outside, tc.refs, tc.outside)
			}
		})
	}
}

// TestExecutionImportBoundary checks the real binary's graph as well as
// synthetic violations of the exact execution-import allowances.
func TestExecutionImportBoundary(t *testing.T) {
	t.Parallel()
	for _, goos := range tier1OS() {
		t.Run("binary graph "+goos, func(t *testing.T) {
			graph := goListGraph(t, "../../..", "./cmd/secruna", goos)
			count, problems := linkViolations("./cmd/secruna", graph, secrunaNetworkImporters())
			if count < 5 || !strings.Contains(graph, "github.com/secruna/secruna/cmd/secruna [") {
				t.Fatal("the binary import graph was not read")
			}
			// Only the Linux key store speaks D-Bus: its absence elsewhere shows that goos took effect.
			if linked := strings.Contains(graph, "\ngithub.com/godbus/dbus/v5 ["); linked != (goos == "linux") {
				t.Fatalf("the graph links the D-Bus transport: %v", linked)
			}
			for _, problem := range problems {
				t.Error(problem)
			}
			// A forbidden execution importer added to the real graph must fail.
			const importer = "github.com/secruna/secruna/internal/scan/engine"
			_, broken := linkViolations("./cmd/secruna", graph+importer+" [os/exec]\n", secrunaNetworkImporters())
			if !strings.Contains(strings.Join(broken, "\n"), "os/exec through "+importer) {
				t.Fatal("the real graph with a forbidden execution importer passed")
			}
		})
	}
	const detector = "github.com/secruna/secruna/internal/scan/versions"
	for _, tc := range []struct{ name, binary, graph, want string }{
		{"detector", "./cmd/secruna", "os/exec []\n" + detector + " [os/exec]\n", ""},
		{"other importer", "./cmd/secruna", "os/exec []\n" + detector + " [os/exec]\nexample.com/other [os/exec]\n", "os/exec through example.com/other"},
		{"missing importer", "./cmd/secruna", "os/exec []\n", "no importer was read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, problems := linkViolations(tc.binary, tc.graph, nil)
			if (tc.want == "" && len(problems) != 0) || (tc.want != "" && !strings.Contains(strings.Join(problems, "\n"), tc.want)) {
				t.Fatalf("violations = %q, want %q", problems, tc.want)
			}
		})
	}
}

// TestScanNoExecution combines the import boundary with the read-only binary
// scan and executable negative controls, giving the claim one test backing.
func TestScanNoExecution(t *testing.T) {
	t.Run("structure", TestExecutionImportBoundary)
	t.Run("read-only scan and sentinels", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "-json", "-race", "-count=1", "-timeout=5m",
			"./internal/cli", "-run", "^(TestScanE2E|TestScanE2EExecutableSentinels)$")
		cmd.Dir = "../../.."
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=readonly")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("read-only scan and executable negative controls: %v\n%s", err, out)
		}
		passed := map[string]bool{}
		for line := range strings.Lines(string(out)) {
			var event struct{ Action, Package, Test string }
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatalf("decode end-to-end test result: %v", err)
			}
			if event.Action == "pass" && event.Package == "github.com/secruna/secruna/internal/cli" {
				passed[event.Test] = true
			}
		}
		for _, name := range []string{"TestScanE2E", "TestScanE2EExecutableSentinels"} {
			if !passed[name] {
				t.Errorf("no passing result for %s", name)
			}
		}
	})
	t.Run("mcp sentinel", func(t *testing.T) {
		const (
			fixtureDir = "../../../testdata/fixtures/corpus/multi-client/tree"
			mcpCommand = "npx"
		)
		rawCfg, err := os.ReadFile(filepath.Join(fixtureDir, "dot-mcp.json"))
		if err != nil {
			t.Fatalf("read multi-client MCP fixture: %v", err)
		}
		var cfg struct {
			MCPServers map[string]struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			t.Fatalf("decode multi-client MCP fixture: %v", err)
		}
		srv, ok := cfg.MCPServers["docs"]
		if !ok || srv.Command != mcpCommand || len(srv.Args) == 0 {
			t.Fatalf("unexpected docs MCP fixture entry: %+v (present=%v)", srv, ok)
		}
		script, err := os.ReadFile(filepath.Join(fixtureDir, "bin", mcpCommand))
		if err != nil {
			t.Fatalf("read MCP sentinel script: %v", err)
		}
		work := t.TempDir()
		repo := filepath.Join(work, "repo")
		binDir := filepath.Join(repo, "bin")
		home := filepath.Join(work, "home")
		for _, dir := range []string{binDir, home} {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		binRoot, err := os.OpenRoot(binDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := binRoot.Close(); err != nil {
				t.Error(err)
			}
		})
		if err := binRoot.WriteFile(mcpCommand, script, 0o700); err != nil {
			t.Fatal(err)
		}
		program := filepath.Join(binDir, mcpCommand)
		sentinel := filepath.Join(home, "sentinel-mcp-executed")
		if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sentinel existed before execution: %v", err)
		}
		cmd := exec.CommandContext(t.Context(), program, srv.Args...)
		cmd.Dir = repo
		cmd.Env = []string{"HOME=" + home, "PATH=" + binDir + ":/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("execute MCP sentinel fixture: %v: %s", err, out)
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Fatalf("executing the MCP fixture command did not create %s: %v", sentinel, err)
		}
	})
}
