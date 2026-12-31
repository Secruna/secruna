// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package signcheck

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// interpreterDouble stands for a Python on PATH. It evaluates the version check of tools/pins.sh in the reference
// Python with a given version and implementation, and records the venv and pip commands instead of running them.
// Arguments: reference Python, major, minor, implementation, command name, log, log.
const interpreterDouble = `#!/bin/sh
set -eu
case "$1 $2 $3" in
"-I -B -c") exec '%s' -I -B -c "import sys; sys.version_info = (%d, %d, 0); sys.implementation.name = '%s'; $4" ;;
"-m venv --clear")
	echo '%s venv' >>'%s'
	mkdir -p "$4/bin"
	printf '#!/bin/sh\necho "$*" >>"%s"\n' >"$4/bin/python"
	chmod +x "$4/bin/python" ;;
*) exit 9 ;;
esac
`

// TestPinsInterpreterSelection runs the real tools/pins.sh offline: PATH holds only the utilities of the script and
// the interpreter doubles of the case.
func TestPinsInterpreterSelection(t *testing.T) {
	python, err := referencePython(pythonCandidates(os.Getenv("BIN")), exec.LookPath)
	if err != nil {
		t.Fatal(err)
	}
	if python, err = filepath.Abs(python); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("../pins.sh")
	if err != nil {
		t.Fatal(err)
	}
	type reported struct {
		implementation string
		major, minor   int
	}
	for _, tc := range []struct {
		name string
		path map[string]reported
		want string // the command that creates the environment; "" when setup must refuse
	}{
		{"newest supported first", map[string]reported{"python3.14": {"cpython", 3, 14}, "python3.13": {"cpython", 3, 13}, "python3": {"cpython", 3, 13}}, "python3.14"},
		{"3.13 beside an older python3", map[string]reported{"python3.13": {"cpython", 3, 13}, "python3": {"cpython", 3, 9}}, "python3.13"},
		{"only python3", map[string]reported{"python3": {"cpython", 3, 14}}, "python3"},
		{"a name that reports another version", map[string]reported{"python3.14": {"cpython", 3, 12}, "python3.13": {"cpython", 3, 13}}, "python3.13"},
		{"too old", map[string]reported{"python3": {"cpython", 3, 12}}, ""},
		{"too new", map[string]reported{"python3": {"cpython", 3, 15}}, ""},
		{"another implementation", map[string]reported{"python3": {"pypy", 3, 13}}, ""},
		{"none", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path, bin, log := filepath.Join(root, "path"), filepath.Join(root, "bin"), filepath.Join(root, "log")
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"awk", "cat", "chmod", "cksum", "dirname", "ln", "mkdir", "rm", "sh"} {
				target, err := exec.LookPath(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(path, name)); err != nil {
					t.Fatal(err)
				}
			}
			for name, r := range tc.path {
				double := fmt.Sprintf(interpreterDouble, python, r.major, r.minor, r.implementation, name, log, log)
				if err := os.WriteFile(filepath.Join(path, name), []byte(double), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.CommandContext(t.Context(), filepath.Join(path, "sh"), script, "install", "zizmor")
			cmd.Env = []string{"PATH=" + path, "BIN=" + bin}
			out, err := cmd.CombinedOutput()
			_, pinErr := os.Stat(filepath.Join(bin, ".pins", "zizmor"))
			if tc.want == "" {
				if err == nil || !strings.Contains(string(out), "setup needs CPython 3.13 or 3.14 on PATH") {
					t.Fatalf("setup did not refuse: %v\n%s", err, out)
				}
				if _, err := os.Stat(log); !os.IsNotExist(err) || !os.IsNotExist(pinErr) {
					t.Fatal("a refused setup created an environment or recorded the pin")
				}
				return
			}
			if err != nil || pinErr != nil {
				t.Fatalf("setup: %v, pin: %v\n%s", err, pinErr, out)
			}
			ran, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(ran)), "\n")
			if len(lines) != 2 || lines[0] != tc.want+" venv" {
				t.Fatalf("commands %q, want one environment from %s and one install", lines, tc.want)
			}
			for _, flag := range []string{"-m pip install", "--require-hashes", "--only-binary :all:", "-r "} {
				if !strings.Contains(lines[1], flag) {
					t.Errorf("install %q lacks %q", lines[1], flag)
				}
			}
		})
	}
}
