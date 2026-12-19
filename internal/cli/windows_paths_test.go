// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
)

// windowsPathsDir holds one fixture home per operating system: the user-scope
// locations of Claude Code, Cursor, Codex, Claude Desktop and VS Code, laid out
// as each operating system places them (testdata/fixtures/windows-paths/README.md).
const windowsPathsDir = "../../testdata/fixtures/windows-paths"

// TestWindowsPathsFixture runs the built binary natively with --scope all on
// the fixture home of the operating system it runs on (%USERPROFILE% and
// %APPDATA% on Windows, HOME on macOS and Linux). The rule ids of the findings
// in the fixture home must equal expected-rule-ids.txt, which is the same file
// for Windows and macOS, so that a Windows run reports the same rules as the
// macOS fixture (FR-2.12, US-2.6). Linux has no Claude Desktop location and
// reads expected-rule-ids-linux.txt. Every file of the fixture home must be the
// location of at least one finding, so a Windows location that discovery does
// not read fails the test.
func TestWindowsPathsFixture(t *testing.T) {
	bin := buildBinary(t)

	work := t.TempDir()
	home := filepath.Join(work, "Users", "alice")
	repo := filepath.Join(work, "repo")
	tmp := filepath.Join(work, "tmp")

	for _, dir := range []string{home, filepath.Join(repo, ".git"), tmp} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	// An empty work tree, so that --scope all has a repository unit; only
	// the user unit carries findings.
	config := "[remote \"origin\"]\n\turl = https://github.com/acme/windows-paths.git\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	src := filepath.Join(windowsPathsDir, runtime.GOOS)
	copyFixtureTree(t, src, home)

	// Exactly these variables: no relocation variable of the runner reaches
	// the scan (scan-engine §2.4).
	env := []string{"TMP=" + tmp, "TEMP=" + tmp}
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+home, "APPDATA="+filepath.Join(home, "AppData", "Roaming"))
	} else {
		env = append(env, "HOME="+home, "TMPDIR="+tmp)
	}

	args := []string{"scan", "--scope", "all", "--min-severity", "info", "--fail-on", "none", "--output", "json", repo}
	res := decodeSmoke(t, "--scope all", runSmoke(t, bin, repo, env, args...), 0)

	// Only the fixture home is compared: machine-scope files of the runner
	// (C:\Program Files, /Library) are not the fixture.
	var (
		gotIDs []string
		paths  = map[string]bool{}
	)

	for _, f := range res.Findings {
		if f.Unit != engine.UserUnit || !inFixtureHome(f.Location.Path) {
			continue
		}

		gotIDs = append(gotIDs, f.RuleID)
		paths[f.Location.Path] = true
	}

	slices.Sort(gotIDs)

	if diff := cmp.Diff(readRuleIDs(t), gotIDs); diff != "" {
		t.Errorf("rule ids of the %s fixture home (-expected-rule-ids.txt +got):\n%s", runtime.GOOS, diff)
	}

	for _, want := range fixtureLocations(t, src) {
		if !paths[want] {
			t.Errorf("no finding at %s: discovery did not read this %s location", want, runtime.GOOS)
		}
	}
}

// inFixtureHome reports whether a logical path (scan-engine §5.3) lies in the
// fixture home: under ~ or, on Windows, under %APPDATA%.
func inFixtureHome(p string) bool {
	return strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "$APPDATA/")
}

// readRuleIDs reads expected-rule-ids.txt: one rule id per expected finding,
// sorted; lines starting with # are comments.
func readRuleIDs(t *testing.T) []string {
	t.Helper()

	name := "expected-rule-ids.txt"
	if runtime.GOOS == "linux" {
		name = "expected-rule-ids-linux.txt"
	}

	data, err := os.ReadFile(filepath.Join(windowsPathsDir, name))
	if err != nil {
		t.Fatal(err)
	}

	var ids []string

	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			ids = append(ids, line)
		}
	}

	if len(ids) == 0 {
		t.Fatal("expected-rule-ids.txt lists no rule id")
	}

	if !slices.IsSorted(ids) {
		t.Fatal("expected-rule-ids.txt is not sorted")
	}

	return ids
}

// fixtureLocations returns the logical path of every file of the fixture home
// src as Scan renders it on this operating system.
func fixtureLocations(t *testing.T, src string) []string {
	t.Helper()

	var out []string

	err := fs.WalkDir(os.DirFS(src), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		p = filepath.ToSlash(undot(p))
		if rest, ok := strings.CutPrefix(p, "AppData/Roaming/"); ok && runtime.GOOS == "windows" {
			out = append(out, "$APPDATA/"+rest)
		} else {
			out = append(out, "~/"+p)
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", src, err)
	}

	if len(out) == 0 {
		t.Fatalf("fixture home %s has no file", src)
	}

	return out
}
