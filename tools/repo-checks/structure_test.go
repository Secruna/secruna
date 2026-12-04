// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Rule R3 and the no-network rule for the Guard packages (NFR-3.2; the import rules and the Guard
// classification rules 1 and 2 of the design notes, which are kept outside this repository), as the linters of
// .golangci.yaml enforce them in make lint. Each test runs the pinned
// golangci-lint with the configuration of the work tree on a fixture tree outside it; a missing tool fails the test.

// workTree is the root of the work tree, seen from this package.
const workTree = "../.."

// guardPackages are the Guard packages (pkg/policy, action, classify, chain, event, sign) and the three of the
// Guard classification (action, classify, secrets).
func guardPackages() []string {
	return []string{"action", "chain", "classify", "event", "policy", "secrets", "sign"}
}

// lintBase is a clean module: every Guard package and an internal package, with what the rules must not flag.
// pkg/policy imports net/url, which does not import net; pkg/classify has a method named init; internal/ reads the
// clock, which only pkg/* may not.
func lintBase() map[string]string {
	files := map[string]string{
		"go.mod": "module github.com/secruna/secruna\n\ngo 1.27.0\n",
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
		clock   = "use of `time.Now` forbidden because \"pkg: time is passed in, never read from the clock\" (forbidigo)"
	)

	vs := []violation{
		{"pkg/policy/leak.go", blankImport("policy", "net/http"), []string{"import 'net/http' " + r3 + "net/http (depguard)"}},
		{"pkg/action/leak.go", blankImport("action", "os/exec"), []string{"import 'os/exec' " + r3 + "os/exec (depguard)"}},
		{"pkg/chain/leak.go", blankImport("chain", "database/sql"), []string{r3 + "database driver (depguard)"}},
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
		{
			"pkg/policy/clock.go", "package policy\n\nimport \"time\"\n\n// Now reads the clock.\nfunc Now() time.Time { return time.Now() }\n",
			[]string{clock},
		},
	}

	for _, p := range guardPackages() {
		vs = append(vs, violation{"pkg/" + p + "/net.go", blankImport(p, "net"), []string{"import 'net' " + network}})
	}

	for _, p := range []string{"action", "classify", "secrets"} { // Guard classification rule 2: no init
		vs = append(vs, violation{"pkg/" + p + "/init.go", "package " + p + "\n\nfunc init() {}\n", []string{inits}})
	}

	return vs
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

	dir := t.TempDir()
	files = maps.Clone(files)
	files[".golangci.yaml"] = config

	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(files[name]), 0o600)); err != nil {
			t.Fatal(err)
		}
	}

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
// init function in pkg/action, pkg/classify or pkg/secrets, and a call of time.Now in pkg/*, each named with its file.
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

// broken returns the configuration with depguard and gochecknoinits switched off and the time.Now ban renamed.
func broken(t *testing.T, config string) string {
	t.Helper()

	for _, edit := range [][2]string{
		{"\n    - depguard\n", "\n"},
		{"\n    - gochecknoinits\n", "\n"},
		{"pattern: ^time\\.Now$", "pattern: ^time\\.Never$"},
	} {
		if !strings.Contains(config, edit[0]) {
			t.Fatalf("the negative control cannot break the configuration: %q is not in .golangci.yaml", edit[0])
		}

		config = strings.Replace(config, edit[0], edit[1], 1)
	}

	return config
}

// TestLintNegativeControlBrokenConfigCatchesNothing is the test of the test: with the three rules switched off, the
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
