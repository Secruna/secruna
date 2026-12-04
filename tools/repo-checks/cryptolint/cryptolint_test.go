// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cryptolint

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// SEC-6: each rule fails on its negative control under testdata/, and the clean control passes. The
// fixtures are copied into a module outside the work tree, together with pkg/sign/types.go of the work tree, so that
// the rules see the real Token, Nonce and MAC types.

// workTree is the root of the work tree, seen from this package.
const workTree = "../../.."

// fixtureEnv makes the go command and the linter resolve the fixture module offline and without the workspace.
func fixtureEnv() []string { return []string{"GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=readonly"} }

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// fixture writes a module with the given cases of testdata/ under internal/fixture/<case>/ and returns its root. The
// module replaces the unlisted cryptography module with the stub of testdata/stub/circl.
func fixture(t *testing.T, extra map[string]string, cases ...string) string {
	t.Helper()

	files := map[string]string{
		".golangci.yaml": readFile(t, filepath.Join(workTree, ".golangci.yaml")),
		"go.mod": "module github.com/secruna/secruna\n\ngo 1.27.0\n\nrequire github.com/cloudflare/circl v1.6.1\n\n" +
			"replace github.com/cloudflare/circl => ./third_party/circl\n",
		"third_party/circl/go.mod":              "module github.com/cloudflare/circl\n\ngo 1.27.0\n",
		"third_party/circl/sign/ed448/ed448.go": readFile(t, filepath.Join("testdata", "stub", "circl", "sign", "ed448", "ed448.go")),
		"pkg/sign/doc.go":                       "// Package sign is a fixture with the types of the work tree.\npackage sign\n",
		"pkg/sign/types.go":                     readFile(t, filepath.Join(workTree, "pkg", "sign", "types.go")),
	}

	for name, content := range extra {
		files[name] = content
	}

	for _, c := range cases {
		entries, err := os.ReadDir(filepath.Join("testdata", c))
		if err != nil {
			t.Fatal(err)
		}

		for _, e := range entries {
			files["internal/fixture/"+c+"/"+e.Name()] = readFile(t, filepath.Join("testdata", c, e.Name()))
		}
	}

	dir := t.TempDir()

	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// lint runs the pinned golangci-lint with the configuration of the work tree in dir, offline, and returns the exit
// code and the output. A linter that does not start fails the test.
func lint(t *testing.T, dir string) (int, string) {
	t.Helper()

	tool, err := filepath.Abs(filepath.Join(workTree, "bin", "golangci-lint"))
	if err != nil {
		t.Fatal(err)
	}

	config := readFile(t, filepath.Join(workTree, ".golangci.yaml"))
	if err := os.WriteFile(filepath.Join(dir, ".golangci.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	cmd := exec.CommandContext(t.Context(), tool, "run", "--allow-parallel-runners", "--output.text.colors=false", "./...")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
	cmd.Env = append(os.Environ(), fixtureEnv()...)

	if _, set := os.LookupEnv("GOLANGCI_LINT_CACHE"); !set { // make sets it; tools/go does not
		cache, err := filepath.Abs(filepath.Join(workTree, ".cache", "golangci-lint"))
		if err != nil {
			t.Fatal(err)
		}

		cmd.Env = append(cmd.Env, "GOLANGCI_LINT_CACHE="+cache)
	}

	err = cmd.Run()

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

// finding is a line of output that must exist: it starts with file:line: and contains every text.
type finding struct {
	file  string
	line  string
	texts []string
}

func (f finding) in(out string) bool {
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, f.file+":"+f.line+":") && !slices.ContainsFunc(f.texts, func(s string) bool { return !strings.Contains(l, s) }) {
			return true
		}
	}

	return false
}

// TestLintCleanControlPasses is the false-positive control of the linter rules: constant-time comparisons,
// crypto/rand, nil and length checks on the protected types, and math/rand in a test file.
func TestLintCleanControlPasses(t *testing.T) {
	t.Parallel()

	if code, out := lint(t, fixture(t, nil, "clean")); code != 0 {
		t.Errorf("the clean control fails golangci-lint (exit %d):\n%s", code, out)
	}
}

// TestLintRejectsNegativeControls: golangci-lint with the configuration of the work
// tree fails on math/rand in non-test code, on two Token values compared with ==, and on an unlisted cryptography
// module, each named with its file and line.
func TestLintRejectsNegativeControls(t *testing.T) {
	t.Parallel()

	const fx = "internal/fixture/"

	want := []finding{
		{fx + "mathrand/rand.go", "4", []string{"import 'math/rand' is not allowed from list 'sec6-no-math-rand'"}},
		{fx + "mathrand/randv2.go", "3", []string{"import 'math/rand/v2' is not allowed from list 'sec6-no-math-rand'"}},
		{fx + "tokeneq/compare.go", "7", []string{"invalid operation: a == b"}},
		{fx + "unlisted/crypto.go", "4", []string{
			"import 'github.com/cloudflare/circl/sign/ed448' is not allowed from list 'sec6-crypto-only-pinned'",
		}},
	}

	for _, c := range []string{"mathrand", "tokeneq", "unlisted"} {
		t.Run(c, func(t *testing.T) {
			t.Parallel()

			code, out := lint(t, fixture(t, nil, "clean", c))
			if code != 1 {
				t.Errorf("golangci-lint exit code %d, want 1", code)
			}

			for _, f := range want {
				if strings.HasPrefix(f.file, fx+c+"/") && !f.in(out) {
					t.Errorf("no finding %s:%s: with %q", f.file, f.line, f.texts)
				}
			}

			if t.Failed() {
				t.Logf("golangci-lint output:\n%s", out)
			}
		})
	}
}

func run(t *testing.T, dir string, env []string) (int, string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := Run(t.Context(), dir, env, &stdout, &stderr)

	return code, stdout.String(), stderr.String()
}

// TestAnalyserCleanControlPasses is the false-positive control of the analyser.
func TestAnalyserCleanControlPasses(t *testing.T) {
	t.Parallel()

	if code, stdout, stderr := run(t, fixture(t, nil, "clean"), fixtureEnv()); code != 0 || stdout != "" {
		t.Errorf("clean control: exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

// TestAnalyserRejectsVariableTimeComparisons checks the typed comparison rule of SEC-6: ==, != (also after a
// conversion), bytes.Equal, bytes.Compare and reflect.DeepEqual on a value of Token, Nonce or MAC, each named with
// its file, line and the protected type.
func TestAnalyserRejectsVariableTimeComparisons(t *testing.T) {
	t.Parallel()

	const fx = "internal/fixture/"

	want := []finding{
		{fx + "tokeneq/compare.go", "7", []string{"SEC-6: == on sign.Token"}},
		{fx + "tokenbytes/compare.go", "13", []string{"SEC-6: bytes.Equal on sign.MAC"}},
		{fx + "tokenbytes/compare.go", "16", []string{"SEC-6: bytes.Compare on sign.Token"}},
		{fx + "tokenbytes/compare.go", "19", []string{"SEC-6: reflect.DeepEqual on sign.Nonce"}},
		{fx + "tokenstring/compare.go", "8", []string{"SEC-6: == on sign.Nonce"}},
		{fx + "tokenstring/compare.go", "11", []string{"SEC-6: != on sign.Token"}},
	}

	code, stdout, stderr := run(t, fixture(t, nil, "clean", "tokeneq", "tokenbytes", "tokenstring"), fixtureEnv())
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}

	for _, f := range want {
		if !f.in(stdout) {
			t.Errorf("no finding %s:%s: with %q", f.file, f.line, f.texts)
		}
	}

	if strings.Contains(stdout, fx+"clean/") {
		t.Errorf("a finding in the clean control")
	}

	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestAnalyserFailsClosed checks that a tree the analyser cannot load is not reported clean: a package that does
// not parse and a directory that is not a module.
func TestAnalyserFailsClosed(t *testing.T) {
	t.Parallel()

	broken := fixture(t, map[string]string{"internal/fixture/broken/broken.go": "package broken\n\nfunc {\n"}, "clean")
	if code, stdout, stderr := run(t, broken, fixtureEnv()); code == 0 {
		t.Errorf("a package that does not parse: exit 0\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}

	if code, stdout, stderr := run(t, t.TempDir(), fixtureEnv()); code != 2 {
		t.Errorf("a directory without a module: exit %d, want 2\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

// TestRepositoryComparesSecretsInConstantTime runs the analyser over the module of the work tree, so that make
// test fails on a variable-time comparison of a protected type anywhere in non-test code.
func TestRepositoryComparesSecretsInConstantTime(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{workTree} {
		code, stdout, stderr := run(t, dir, nil)
		if code != 0 {
			t.Errorf("%s: exit %d, want 0\nstdout:\n%s\nstderr:\n%s", dir, code, stdout, stderr)
		}

		t.Logf("%s: %s", dir, stderr)
	}
}

// TestMainRejectsUnknownArguments checks that a call the check does not understand is exit code 2, not clean.
func TestMainRejectsUnknownArguments(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := Main(t.Context(), []string{"-unknown"}, &stdout, &stderr); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
}
