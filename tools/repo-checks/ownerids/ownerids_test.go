// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ownerids_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/names"
	"github.com/secruna/secruna/tools/repo-checks/ownerids"
)

// The entries below are synthetic. No real owner identifier may appear in
// this file.
const syntheticList = `# synthetic owner-identifier list for tests
/home/qzuser
plughproject
xyzzy-tool
0000000000
frobozzco
`

// probeTerm is the third entry of syntheticList.
const probeTerm = "xyzzy-tool"

func envWith(list string, set bool, home string) names.Env {
	return names.Env{
		LookupEnv: func(key string) (string, bool) {
			if key == ownerids.EnvList && set {
				return list, true
			}

			return "", false
		},
		HomeDir: func() (string, error) { return home, nil },
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// gitRepo creates a repository with the given files. The files stay
// untracked: the check also scans untracked files that are not ignored.
func gitRepo(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()

	cmd := exec.CommandContext(context.Background(), "git", "init", "-q", root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}

	for name, content := range files {
		writeFile(t, filepath.Join(root, filepath.FromSlash(name)), content)
	}

	return root
}

// Without a list the check never passes: the file absent and the variable
// unset, the variable set but empty, and a list that is too short all exit
// with 2 and the fail-closed message, and print nothing on stdout.
func TestMissingListFailsClosed(t *testing.T) {
	t.Parallel()

	root := gitRepo(t, map[string]string{"clean.md": "nothing here\n"})
	homeWithShortList := t.TempDir()
	writeFile(t, filepath.Join(homeWithShortList, filepath.FromSlash(ownerids.DefaultListPath)), "alpha1\nbravo2\n")

	for name, env := range map[string]names.Env{
		"file absent, variable unset": envWith("", false, t.TempDir()),
		"variable set but empty":      envWith("", true, t.TempDir()),
		"variable with comments only": envWith("# nothing\n", true, t.TempDir()),
		"file too short":              envWith("", false, homeWithShortList),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := ownerids.Main(context.Background(), []string{"-root", root}, &stdout, &stderr, env)
			if code != kit.ExitCannotRun {
				t.Errorf("exit code = %d, want %d", code, kit.ExitCannotRun)
			}

			if !strings.Contains(stderr.String(), "owner-identifier list missing: failing closed") {
				t.Errorf("stderr = %q, want the fail-closed message", stderr.String())
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing without a list", stdout.String())
			}
		})
	}
}

// An absolute home-directory path is itself an owner identifier: the
// fail-closed message names the list file relative to the home directory.
func TestMissingListMessageHidesTheHomeDirectory(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	var stdout, stderr bytes.Buffer

	code := ownerids.Main(context.Background(), []string{"-text", "/dev/null"}, &stdout, &stderr, envWith("", false, home))
	if code != kit.ExitCannotRun || strings.Contains(stderr.String(), home) || !strings.Contains(stderr.String(), "~/"+ownerids.DefaultListPath) {
		t.Fatalf("exit code = %d, stderr %q; want 2 and the list path relative to the home directory", code, stderr.String())
	}
}

// A synthetic list and a probe file: the check exits with 1 and prints the
// file and the line, never the entry or the matched text.
func TestMatchIsReportedWithoutTheTerm(t *testing.T) {
	t.Parallel()

	root := gitRepo(t, map[string]string{
		"clean.md":       "nothing here\n",
		"docs/probe.md":  "first line\nbuilt with XYZZY-tool by hand\n",
		"plughproject.c": "int x;\n",
	})

	var stdout, stderr bytes.Buffer

	code := ownerids.Main(context.Background(), []string{"-root", root}, &stdout, &stderr, envWith(syntheticList, true, t.TempDir()))
	if code != kit.ExitViolation {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, kit.ExitViolation, stderr.String())
	}

	for _, want := range []string{"docs/probe.md:2: owner identifier #3", "plughproject.c: (name) owner identifier #2"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout = %q, want it to contain %q", stdout.String(), want)
		}
	}

	all := strings.ToLower(stdout.String() + stderr.String())
	for _, leak := range []string{probeTerm, "built with", "plughproject\n", "/home/qzuser"} {
		if strings.Contains(all, leak) {
			t.Errorf("the output contains %q: it must never print an entry or the matched text\n%s", leak, all)
		}
	}
}

// The list file in the home directory is used when the variable is unset, and
// a clean tree passes.
func TestListFileInTheHomeDirectoryIsUsed(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	writeFile(t, filepath.Join(home, filepath.FromSlash(ownerids.DefaultListPath)), syntheticList)

	clean := gitRepo(t, map[string]string{"clean.md": "nothing here\n"})
	dirty := gitRepo(t, map[string]string{"notes.md": "see /home/qzuser/projects\n"})

	for _, tc := range []struct {
		root string
		want int
	}{
		{clean, kit.ExitClean},
		{dirty, kit.ExitViolation},
	} {
		var stdout, stderr bytes.Buffer

		if code := ownerids.Main(context.Background(), []string{"-root", tc.root}, &stdout, &stderr, envWith("", false, home)); code != tc.want {
			t.Errorf("exit code = %d, want %d\nstdout: %s\nstderr: %s", code, tc.want, stdout.String(), stderr.String())
		}
	}
}

// The commit-msg hook mode scans one text file.
func TestTextModeScansOneFile(t *testing.T) {
	t.Parallel()

	message := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	writeFile(t, message, "fix: path\n\nmoved from frobozzco\n")

	var stdout, stderr bytes.Buffer

	code := ownerids.Main(context.Background(), []string{"-text", message}, &stdout, &stderr, envWith(syntheticList, true, t.TempDir()))
	if code != kit.ExitViolation || !strings.Contains(stdout.String(), "COMMIT_EDITMSG:3: owner identifier #5") {
		t.Fatalf("exit code = %d, stdout %q; want %d and the place of the match", code, stdout.String(), kit.ExitViolation)
	}
}

// Load gives another tool the list under the same rules: the entries of the
// variable, or the fail-closed error.
func TestLoadFailsClosed(t *testing.T) {
	t.Parallel()

	terms, err := ownerids.Load(envWith(syntheticList, true, t.TempDir()))
	if err != nil || len(terms) != 5 {
		t.Errorf("Load = %d terms, %v; want 5", len(terms), err)
	}

	if terms, err := ownerids.Load(envWith("", true, t.TempDir())); !errors.Is(err, ownerids.ErrListMissing) || terms != nil {
		t.Errorf("Load of an empty list = %d terms, %v; want ErrListMissing", len(terms), err)
	}
}
