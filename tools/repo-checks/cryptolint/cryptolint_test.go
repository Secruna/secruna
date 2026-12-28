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
	"strconv"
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

// lint runs the pinned golangci-lint with the configuration in dir (fixture writes the one of the work tree there),
// offline, and returns the exit code and the output. A linter that does not start fails the test.
func lint(t *testing.T, dir string) (int, string) {
	t.Helper()

	tool, err := filepath.Abs(filepath.Join(workTree, "bin", "golangci-lint"))
	if err != nil {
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
		// The rule for == on a Token in make lint is the type itself: a slice type is not comparable, which
		// pkg/sign TestProtectedTypesAreNotComparable pins. The analyser adds the named SEC-6 finding (below).
		{fx + "tokeneq/compare.go", "7", []string{"invalid operation: a == b (slice can only be compared to nil)"}},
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

// variableTimeHelper returns pkg/sign/types.go of the work tree with bytes.Equal and reflect.DeepEqual added to the
// constant-time helper, on two consecutive lines.
func variableTimeHelper(t *testing.T) string {
	t.Helper()

	const constantTime = "return subtle.ConstantTimeCompare(a, b) == 1"

	types := readFile(t, filepath.Join(workTree, "pkg", "sign", "types.go"))
	if !strings.Contains(types, constantTime) || !strings.Contains(types, "import \"crypto/subtle\"") {
		t.Fatal("pkg/sign/types.go changed; update the mutation of this test")
	}

	types = strings.Replace(types, "import \"crypto/subtle\"", "import (\n\t\"bytes\"\n\t\"crypto/subtle\"\n\t\"reflect\"\n)", 1)

	return strings.Replace(types, constantTime, constantTime+" &&\n\t\tbytes.Equal(a, b) &&\n\t\treflect.DeepEqual(a, b)", 1)
}

// TestLintRejectsVariableTimeHelper is the make-lint negative control of the forbidigo rule of SEC-6 on
// pkg/sign/types.go: the constant-time helper rewritten with bytes.Equal or reflect.DeepEqual fails golangci-lint.
func TestLintRejectsVariableTimeHelper(t *testing.T) {
	t.Parallel()

	types := variableTimeHelper(t)

	code, out := lint(t, fixture(t, map[string]string{"pkg/sign/types.go": types}, "clean"))
	if code != 1 {
		t.Errorf("golangci-lint exit code %d, want 1", code)
	}

	line := strconv.Itoa(1 + strings.Count(types[:strings.Index(types, "bytes.Equal(a, b)")], "\n"))
	for _, f := range []finding{
		{"pkg/sign/types.go", line, []string{"bytes.Equal", "SEC-6", "(forbidigo)"}},
		{"pkg/sign/types.go", strconv.Itoa(1 + mustAtoi(t, line)), []string{"reflect.DeepEqual", "SEC-6", "(forbidigo)"}},
	} {
		if !f.in(out) {
			t.Errorf("no finding %s:%s: with %q\n%s", f.file, f.line, f.texts, out)
		}
	}
}

// brokenConfig returns the configuration of the work tree with the three SEC-6 rules of golangci-lint switched off.
func brokenConfig(t *testing.T) string {
	t.Helper()

	config := readFile(t, filepath.Join(workTree, ".golangci.yaml"))

	for _, edit := range [][2]string{
		{"- pkg: math/rand\n", "- pkg: math/never\n"},
		{"list-mode: strict\n", "list-mode: lax\n"},
		{`pattern: ^(bytes\.(Equal|Compare)|reflect\.DeepEqual)$`, `pattern: ^bytes\.Never$`},
	} {
		if strings.Count(config, edit[0]) != 1 {
			t.Fatalf("the negative control cannot break the configuration: %q is not in .golangci.yaml exactly once", edit[0])
		}

		config = strings.Replace(config, edit[0], edit[1], 1)
	}

	return config
}

// TestLintNegativeControlBrokenConfigCatchesNothing is the test of the test: with the SEC-6 rules switched off, the
// same negative controls yield none of the findings, so each finding comes from its rule. The control tokeneq is not
// part of it, because its finding comes from the compiler.
func TestLintNegativeControlBrokenConfigCatchesNothing(t *testing.T) {
	t.Parallel()

	_, out := lint(t, fixture(t, map[string]string{
		".golangci.yaml":    brokenConfig(t),
		"pkg/sign/types.go": variableTimeHelper(t),
	}, "clean", "mathrand", "unlisted"))

	for _, text := range []string{"sec6-no-math-rand", "sec6-crypto-only-pinned", "SEC-6", "typecheck"} {
		if strings.Contains(out, text) {
			t.Errorf("the output with the rules switched off contains %q:\n%s", text, out)
		}
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()

	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}

	return n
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

	// hmac.Equal and subtle.ConstantTimeCompare report two empty values as equal; the advice names the Equal
	// method, which fails closed on an absent value.
	if !strings.Contains(stdout, "; compare with the Equal method of the type, which never matches an absent value") {
		t.Errorf("the advice does not name the fail-closed Equal method")
	}

	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestAnalyserRejectsIndirectComparisons checks that the typed comparison rule of SEC-6 follows a protected value
// through other library functions, a switch, a variable, a function value, a dot import and helpers, also of another
// package. There is no other finding: a helper that no protected value reaches is not one.
func TestAnalyserRejectsIndirectComparisons(t *testing.T) {
	t.Parallel()

	const fx = "internal/fixture/"

	want := []finding{
		{fx + "tokenflow/compare.go", "15", []string{"SEC-6: ", "slices.Equal on sign.Token"}},
		{fx + "tokenflow/compare.go", "18", []string{"SEC-6: ", "slices.Equal on sign.Token"}},
		{fx + "tokenflow/compare.go", "21", []string{"SEC-6: ", "strings.Compare on sign.Token"}},
		{fx + "tokenflow/compare.go", "24", []string{"SEC-6: ", "strings.EqualFold on sign.Token"}},
		{fx + "tokenflow/compare.go", "28", []string{"SEC-6: ", "switch on sign.Token"}},
		{fx + "tokenflow/compare.go", "38", []string{"SEC-6: ", "switch on sign.Nonce"}},
		{fx + "tokenflow/compare.go", "50", []string{"SEC-6: ", "bytes.Equal on sign.Token"}},
		{fx + "tokenflow/compare.go", "57", []string{"SEC-6: ", "the function literal at github.com/secruna/secruna/internal/fixture/tokenflow/compare.go:55:10, which compares in variable time, on sign.Token"}},
		{fx + "tokenflow/compare.go", "64", []string{"SEC-6: ", "== on sign.Token"}},
		{fx + "tokenflow/compare.go", "71", []string{"SEC-6: ", "bytes.Equal on sign.MAC"}},
		{fx + "tokenflow/compare.go", "75", []string{"SEC-6: ", "== on sign.Token"}},
		{fx + "tokenflow/compare.go", "78", []string{"SEC-6: ", "tokenflow.outer, which compares in variable time, on sign.Token"}},
		{fx + "tokenflow/compare.go", "85", []string{"SEC-6: ", "tokenhelper.Same, which compares in variable time, on sign.MAC"}},
		{fx + "tokenflow/compare.go", "88", []string{"SEC-6: ", "tokenhelper.Set).Has, which compares in variable time, on sign.Nonce"}},
		{fx + "tokenflow/compare.go", "91", []string{"SEC-6: ", "tokenhelper.SameAny, which compares in variable time, on sign.MAC"}},
		{fx + "tokenflow/compare.go", "94", []string{"SEC-6: ", "tokenhelper.Any, which compares in variable time, on sign.Token"}},
		{fx + "tokenflow/dot.go", "10", []string{"SEC-6: bytes.Equal on sign.Token"}},
	}

	code, stdout, stderr := run(t, fixture(t, nil, "clean", "tokenflow", "tokenhelper"), fixtureEnv())
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}

	for _, f := range want {
		if !f.in(stdout) {
			t.Errorf("no finding %s:%s: with %q", f.file, f.line, f.texts)
		}
	}

	if n := strings.Count(stdout, "\n"); n != len(want) {
		t.Errorf("%d findings, want %d", n, len(want))
	}

	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestAnalyserRejectsVariableTimeHelperOfSign checks that the methods of the protected types are covered too: a
// constant-time helper in pkg/sign rewritten with bytes.Equal is a finding at each method that calls it.
func TestAnalyserRejectsVariableTimeHelperOfSign(t *testing.T) {
	t.Parallel()

	code, stdout, stderr := run(t, fixture(t, map[string]string{"pkg/sign/types.go": variableTimeHelper(t)}, "clean"), fixtureEnv())
	if code != 1 {
		t.Errorf("exit code %d, want 1\n%s", code, stderr)
	}

	for _, name := range protectedTypes() {
		if !strings.Contains(stdout, "pkg/sign.equal, which compares in variable time, on sign."+name) {
			t.Errorf("no finding for the Equal method of %s:\n%s", name, stdout)
		}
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

// TestAnalyserReportsEveryFindingWhenAPackageDoesNotLoad checks that a package that does not load hides no finding of
// another package: golangci-lint reports only the load error then. The unlisted module is not in go.mod here.
func TestAnalyserReportsEveryFindingWhenAPackageDoesNotLoad(t *testing.T) {
	t.Parallel()

	const fx = "internal/fixture/"

	dir := fixture(t, map[string]string{
		"go.mod":                "module github.com/secruna/secruna\n\ngo 1.27.0\n",
		fx + "broken/broken.go": "package broken\n\nfunc {\n",
	}, "clean", "mathrand", "tokenbytes", "unlisted")

	code, stdout, stderr := run(t, dir, fixtureEnv())
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}

	for _, f := range []finding{
		{fx + "broken/broken.go", "3", []string{"SEC-6: the package does not parse"}},
		{fx + "mathrand/rand.go", "4", []string{"SEC-6: randomness comes from crypto/rand"}},
		{fx + "tokenbytes/compare.go", "13", []string{"SEC-6: bytes.Equal on sign.MAC"}},
		{fx + "unlisted/crypto.go", "4", []string{"SEC-6: import is outside the pinned library allow-list"}},
	} {
		if !f.in(stdout) {
			t.Errorf("no finding %s:%s: with %q", f.file, f.line, f.texts)
		}
	}

	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestAnalyserChecksImportsOfUnbuiltFiles checks the import rules on the files that no release platform builds: a
// custom build tag, the constraint ignore, another GOOS and cgo. Test files and files under testdata/ stay exempt.
func TestAnalyserChecksImportsOfUnbuiltFiles(t *testing.T) {
	t.Parallel()

	const (
		fx       = "internal/fixture/"
		random   = "package unbuilt\n\nimport _ \"math/rand/v2\"\n"
		unlisted = "package unbuilt\n\nimport _ \"github.com/cloudflare/circl/sign/ed448\"\n"
	)

	dir := fixture(t, map[string]string{
		fx + "tagged/tagged.go":        "//go:build custom\n\n" + random,
		fx + "ignored/ignored.go":      "//go:build ignore\n\n" + unlisted,
		fx + "clean/clean_plan9.go":    random,
		fx + "cgo/cgo.go":              "package unbuilt\n\nimport \"C\"\n",
		fx + "broken/broken.go":        "//go:build custom\n\npackage unbuilt\n\nimport {\n",
		fx + "allowed/allowed.go":      "//go:build custom\n\npackage unbuilt\n\nimport (\n\t_ \"crypto/rand\"\n\t_ \"net/http\"\n)\n",
		fx + "allowed/tagged_test.go":  "//go:build custom\n\n" + random,
		fx + "testdata/data/ignore.go": "//go:build ignore\n\n" + unlisted,
	}, "clean")

	code, stdout, stderr := run(t, dir, fixtureEnv())
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}

	want := []finding{
		{fx + "tagged/tagged.go", "5", []string{"SEC-6: randomness comes from crypto/rand"}},
		{fx + "ignored/ignored.go", "5", []string{"SEC-6: import is outside the pinned library allow-list"}},
		{fx + "clean/clean_plan9.go", "3", []string{"SEC-6: randomness comes from crypto/rand"}},
		{fx + "cgo/cgo.go", "3", []string{"SEC-6: import is outside the pinned library allow-list"}},
		{fx + "broken/broken.go", "5", []string{"SEC-6: the package does not parse"}},
	}
	for _, f := range want {
		if !f.in(stdout) {
			t.Errorf("no finding %s:%s: with %q", f.file, f.line, f.texts)
		}
	}

	if n := strings.Count(stdout, "\n"); n != len(want) {
		t.Errorf("%d findings, want %d", n, len(want))
	}

	if t.Failed() {
		t.Logf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestListOutputIsCapped checks that go list output beyond the limit is an error, never a shortened package list.
func TestListOutputIsCapped(t *testing.T) {
	t.Parallel()

	dir := fixture(t, nil, "clean")

	if pkgs, err := list(t.Context(), dir, fixtureEnv(), 1<<10); err == nil || len(pkgs) > 0 ||
		!strings.Contains(err.Error(), "more than 1024 bytes") {
		t.Errorf("output beyond the limit: %d packages, error %v; want none and an error that names the limit", len(pkgs), err)
	}

	if pkgs, err := list(t.Context(), dir, fixtureEnv(), maxOutput); err != nil || len(pkgs) == 0 {
		t.Errorf("output within the limit: %d packages, error %v; want packages and no error", len(pkgs), err)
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
