// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// inheritedHome is the home directory of the person or runner that tests, read before TestMain replaces it.
var inheritedHome string //nolint:gochecknoglobals // written once by TestMain, before any test runs

// isolateHome gives this process and every process it starts a new, empty home directory and returns it: a scan in
// the home of an enrolled device uploads its result to the real Control.
func isolateHome() (string, error) {
	home, err := os.MkdirTemp("", "secruna-test-home-")
	if err != nil {
		return "", err
	}
	return home, errors.Join(os.Setenv("HOME", home), os.Setenv("USERPROFILE", home), os.Unsetenv("SECRUNA_HOME"))
}

func TestMain(m *testing.M) {
	inheritedHome, _ = os.UserHomeDir()
	home, err := isolateHome()
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate the home directory:", err)
		os.Exit(1)
	}
	code := m.Run()
	if err := os.RemoveAll(home); err != nil {
		fmt.Fprintln(os.Stderr, "remove the home directory of the tests:", err)
		code = 1
	}
	os.Exit(code)
}

// TestHomeIsNotInherited: no test of this package, and no process it starts, runs in the home directory of the
// person who tests.
func TestHomeIsNotInherited(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if home == inheritedHome {
		t.Fatal("the tests run in the inherited home directory; a scan on an enrolled device would upload its result")
	}
	if _, err := os.Stat(filepath.Join(home, ".secruna")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the home directory of the tests holds a .secruna directory (%v)", err)
	}
}

func TestVersionPrintsTheBinaryName(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := run([]string{"version"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, want %d", code, exitOK)
	}

	if !strings.HasPrefix(stdout.String(), binaryName+" ") {
		t.Fatalf("stdout = %q, want prefix %q", stdout.String(), binaryName+" ")
	}

	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
}

// TestUnimplementedCommandsNeverSucceed is the fail-closed property of the
// placeholder: an invocation that does nothing must not exit with code 0.
// scan is implemented and is covered by internal/cli/scan_test.go;
// guard hook is dispatched before internal/cli and is still a placeholder.
func TestUnimplementedCommandsNeverSucceed(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{nil, {"guard", "hook"}, {"guard", "hook", "--x"}, {"version", "extra"}, {"api"}, {"--help"}} {
		var stdout, stderr bytes.Buffer

		if code := run(args, &stdout, &stderr); code != exitUsage {
			t.Errorf("run(%q) exit code = %d, want %d", args, code, exitUsage)
		}

		if stdout.Len() != 0 {
			t.Errorf("run(%q) wrote %q to stdout, want nothing", args, stdout.String())
		}
	}
}

// TestHookFastPathIsRecognisedFromTheFirstTwoArguments: guard-runtime §2.1
// rule 2. Only "guard hook" in the first two positions takes the fast path.
func TestHookFastPathIsRecognisedFromTheFirstTwoArguments(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"guard", "hook"}, true},
		{[]string{"guard", "hook", "--client", "claude-code"}, true},
		{[]string{"guard", "hook", "--help"}, true},
		{nil, false},
		{[]string{"guard"}, false},
		{[]string{"hook", "guard"}, false},
		{[]string{"guard", "hooks"}, false},
		{[]string{"guard", "status", "hook"}, false},
		{[]string{"--verbose", "guard", "hook"}, false},
		{[]string{"version"}, false},
	} {
		if got := isHookFastPath(tc.args); got != tc.want {
			t.Errorf("isHookFastPath(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

const (
	probeMarker     = "probe-root-command-constructed"
	inputInvalidMsg = "Secruna Guard: BLOCKED — internal error, failing closed. Tell the user to run \"secruna guard doctor\".\n"
	hookFailClosed  = 2 // guard-runtime §4 rule 3
)

// buildProbe builds the binary with the linker probe of tech-stack §11 row
// 3: the root command constructor of that build reports every call on standard
// error.
func buildProbe(t *testing.T) string {
	t.Helper()

	name := "secruna-probe"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	bin := filepath.Join(t.TempDir(), name)

	// Offline: no toolchain or module download from a test (a toolchain switch puts its go first on PATH).
	build := exec.CommandContext(t.Context(), "go", "build", "-ldflags=-X main.rootProbe="+probeMarker, "-o", bin, ".")
	build.Env = append(build.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("probe build: %v\n%s", err, out)
	}

	return bin
}

// runBinary returns standard output, standard error and the exit code.
func runBinary(t *testing.T, bin string, args ...string) (string, string, int) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()

	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run %q: %v", args, err)
	}

	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()
}

// TestProbeBuildShowsTheFastPathNeverConstructsTheRootCommand is the init-order
// test of tech-stack §11 row 3 on the real binary: the slow path constructs
// the root command (the probe reports it), "guard hook" never does, and a bad
// hook command line ends in the hook's own failure answer, not in usage output.
func TestProbeBuildShowsTheFastPathNeverConstructsTheRootCommand(t *testing.T) {
	t.Parallel()

	bin := buildProbe(t)

	for _, args := range [][]string{{"version"}, {"guard", "status"}, {"scan"}, nil} {
		if _, stderr, _ := runBinary(t, bin, args...); !strings.Contains(stderr, probeMarker) {
			t.Errorf("slow path %q: stderr = %q, want the probe marker (the probe itself is broken)", args, stderr)
		}
	}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"extra flag", []string{"guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--extra"}, inputInvalidMsg},
		{"no flags", []string{"guard", "hook"}, inputInvalidMsg},
		{"help", []string{"guard", "hook", "--help"}, inputInvalidMsg},
		{
			"valid registration",
			[]string{"guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", t.TempDir()},
			inputInvalidMsg,
		},
	} {
		stdout, stderr, code := runBinary(t, bin, tc.args...)

		if strings.Contains(stderr, probeMarker) {
			t.Errorf("%s: the fast path constructed the root command: stderr = %q", tc.name, stderr)
		}

		if stderr != tc.want {
			t.Errorf("%s: stderr = %q, want exactly %q", tc.name, stderr, tc.want)
		}

		if stdout != "" {
			t.Errorf("%s: stdout = %q, want nothing", tc.name, stdout)
		}

		if code != hookFailClosed {
			t.Errorf("%s: exit code = %d, want %d (fail closed)", tc.name, code, hookFailClosed)
		}
	}
}

// TestOnlyNewRootReachesTheCommandTree keeps the probe of the test above on
// the real constructor: internal/cli builds the cobra root inside cli.Run, so
// every reference from package main into internal/cli, except the cli.Build
// type and the hook's approvals factory cli.HookApprovals in main (it builds
// no command tree; TestMainHandsTheHookTheApproverRoute pins that use), must
// sit in newRoot, the function that carries the probe.
func TestOnlyNewRootReachesTheCommandTree(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	var inNewRoot int

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for _, decl := range file.Decls {
			owner := "package level"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}

				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "cli" || sel.Sel.Name == "Build" {
					return true
				}

				if sel.Sel.Name == "HookApprovals" && owner == "main" {
					return true
				}

				if owner != "newRoot" {
					t.Errorf("%s: cli.%s is used in %s; only newRoot may reach internal/cli, so that the probe "+
						"sees every construction of the root command", name, sel.Sel.Name, owner)
				} else {
					inNewRoot++
				}

				return true
			})
		}
	}

	if inNewRoot == 0 {
		t.Error("newRoot does not reach internal/cli: the probe would not mark the construction of the root command")
	}
}
