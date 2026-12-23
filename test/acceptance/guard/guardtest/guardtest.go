// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guardtest

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// Marker returns the secret of the redaction checks: a synthetic GitHub token of the shared
// fixture generator for seed, so that no literal credential is in the source.
func Marker(t testing.TB, seed string) string {
	t.Helper()
	m, err := ruletest.Synthetic("github_token", seed, 1)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// WriteFiles writes each file (path: content) and creates its directory.
func WriteFiles(t testing.TB, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Baseline returns policies/baseline.yaml of the repository at root with the given top-level mode.
func Baseline(t testing.TB, root, mode string) []byte {
	t.Helper()
	raw, err := fs.ReadFile(os.DirFS(root), "policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("\nmode: observe\n")) {
		t.Fatal("policies/baseline.yaml no longer has the line mode: observe")
	}
	return bytes.Replace(raw, []byte("\nmode: observe\n"), []byte("\nmode: "+mode+"\n"), 1)
}

// Env returns base without the variables that change a Guard decision or a client's
// configuration directory (every CI variable of guard-runtime §5, SECRUNA_*, XDG_*), with
// HOME and SECRUNA_HOME set to user and home.
func Env(base []string, user, home string) []string {
	drop := []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI",
		"TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
		"HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "CURSOR_CONFIG_DIR",
	}
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(drop, name) || strings.HasPrefix(name, "SECRUNA_") || strings.HasPrefix(name, "XDG_")
	})
	return append(env, "HOME="+user, "SECRUNA_HOME="+home)
}

// PathFirst returns env with dir as the first directory of PATH.
func PathFirst(env []string, dir string) []string {
	path := "PATH=" + dir
	for _, kv := range env {
		if value, ok := strings.CutPrefix(kv, "PATH="); ok && value != "" {
			path = "PATH=" + dir + string(os.PathListSeparator) + value
		}
	}
	return append(slices.Clone(env), path) // os/exec takes the last value of a name
}

// Leaks returns, in path order, every file under root whose path or content contains the
// marker or any eight characters of its random part, in any letter case (paths may be
// case-folded), and then every text of outputs (name: text) that does.
func Leaks(t testing.TB, marker, root string, outputs map[string]string) []string {
	t.Helper()
	marker = strings.ToLower(marker)
	needles := []string{marker}
	random := strings.TrimPrefix(marker, "ghp_")
	for i := 0; i+8 <= len(random); i++ {
		needles = append(needles, random[i:i+8])
	}
	contains := func(b []byte) bool {
		b = bytes.ToLower(b)
		return slices.ContainsFunc(needles, func(n string) bool { return bytes.Contains(b, []byte(n)) })
	}
	var found []string
	Walk(t, root, func(path string, _ fs.DirEntry, data []byte) {
		if contains(data) || contains([]byte(path)) {
			found = append(found, "file "+filepath.Join(root, path))
		}
	})
	names := make([]string, 0, len(outputs))
	for name := range outputs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if contains([]byte(outputs[name])) {
			found = append(found, "output of "+name)
		}
	}
	return found
}

// Walk calls fn for every entry under root in lexical order, with the path relative to root
// and, for a regular file, its content; it reads through os.Root, so a link cannot lead out.
func Walk(t testing.TB, root string, fn func(path string, d fs.DirEntry, data []byte)) {
	t.Helper()
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	fsys := r.FS()
	err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var data []byte
		if d.Type().IsRegular() {
			if data, err = fs.ReadFile(fsys, path); err != nil {
				return err
			}
		}
		fn(path, d, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
