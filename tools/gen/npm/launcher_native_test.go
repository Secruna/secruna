// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// nativeStubExit makes this test binary stand in for the secruna binary: it
// prints its arguments and exits with the value.
const nativeStubExit = "SECRUNA_NPM_TEST_STUB_EXIT"

func TestMain(m *testing.M) {
	if value, ok := os.LookupEnv(nativeStubExit); ok {
		code, err := strconv.Atoi(value)
		if err != nil {
			code = 99
		}

		_, _ = fmt.Fprintf(os.Stdout, "args:%s\n", strings.Join(os.Args[1:], " "))

		os.Exit(code)
	}

	os.Exit(m.Run())
}

func lookTool(t *testing.T, name string) string {
	t.Helper()

	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s is needed on PATH for the launcher tests: %v", name, err)
	}

	return path
}

func hostPlatform(t *testing.T) platform {
	t.Helper()

	for _, p := range platforms() {
		if p.goos == runtime.GOOS && p.goarch == runtime.GOARCH {
			return p
		}
	}

	t.Fatalf("no npm platform package for %s/%s", runtime.GOOS, runtime.GOARCH)

	return platform{}
}

// The launcher runs a native executable of the host, on Windows
// bin/secruna.exe, and passes its exit code through. The shell stubs of the
// other launcher tests cannot run on Windows.
func TestLauncherRunsANativeBinary(t *testing.T) {
	t.Parallel()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}

	launcher, err := os.ReadFile(filepath.Join(repo, "integrations", "npm", "cli", "bin", "secruna.js"))
	if err != nil {
		t.Fatal(err)
	}

	host := hostPlatform(t)
	scope := filepath.Join(t.TempDir(), "node_modules", "@secruna")
	script := filepath.Join(scope, "cli", "bin", "secruna.js")

	for path, data := range map[string][]byte{
		script: launcher,
		filepath.Join(scope, "cli-"+host.npmKey(), "bin", host.binary()): binary,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, data, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	for _, code := range []int{0, 1, 2, 42} {
		t.Run("exit "+strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), lookTool(t, "node"), script, "scan", "a b")
			cmd.Env = append(os.Environ(), "NODE_OPTIONS=", nativeStubExit+"="+strconv.Itoa(code))

			out, err := cmd.Output()

			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatalf("start node: %v", err)
			}

			if got := cmd.ProcessState.ExitCode(); got != code || string(out) != "args:scan a b\n" {
				t.Errorf("launcher = exit %d, stdout %q; want exit %d and the arguments", got, out, code)
			}
		})
	}
}
