// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

// TestWindowsTier1Selection: the internal/cli selection of the step "Scan: rule-fixture and
// end-to-end suites" of the Windows job in platforms.yml and that of its Linux comparison in the
// job determinism are the same pattern, and it selects every Scan test of this package: each test
// function with a prefix of scanTier1Prefixes, the two-roots determinism and version-detection
// tests, and each test of this package that testdata/required-tests.yaml registers for a Scan
// requirement (FR-1.x, FR-2.x). A Scan test left out would run only in the tier-2 step and its
// Windows failure would not block a release (FR-2.12, NFR-0.3).
func TestWindowsTier1Selection(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "platforms.yml"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`go test -count=1 -timeout=30m -json -run '([^']+)' \./internal/cli `).FindAllSubmatch(workflow, -1)
	if len(found) != 2 {
		t.Fatalf("want the internal/cli selection with -timeout=30m in the Windows step and in its Linux comparison, found %d", len(found))
	}
	if !bytes.Equal(found[0][1], found[1][1]) {
		t.Fatalf("the Windows and Linux selections differ:\n%s\n%s", found[0][1], found[1][1])
	}
	selection, err := regexp.Compile(string(found[0][1]))
	if err != nil {
		t.Fatal(err)
	}

	// The name prefixes of this package's Scan end-to-end, corpus, rule and pre-commit tests;
	// every test function with one of them belongs to the tier-1 selection.
	scanTier1Prefixes := []string{"TestScan", "TestCorpus", "TestRedactionCorpus", "TestRules", "TestPrecommit"}
	want := map[string]bool{"TestDeterministicCLITwoRoots": true, "TestDetectVersionsEndToEnd": true}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]bool{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`).FindAllSubmatch(src, -1) {
			name := string(m[1])
			funcs[name] = true
			if slices.ContainsFunc(scanTier1Prefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
				want[name] = true
			}
		}
	}

	manifest, err := os.ReadFile(filepath.Join("..", "..", "testdata", "required-tests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest = bytes.ReplaceAll(manifest, []byte("\r\n"), []byte("\n")) // a Windows checkout may convert line ends
	entry := regexp.MustCompile(`(?m)^  - package: github\.com/secruna/secruna/internal/cli\n    test: (\w+)\n    requirements: \[([^\]]*)\]`)
	for _, m := range entry.FindAllSubmatch(manifest, -1) {
		if regexp.MustCompile(`\bFR-[12]\.`).Match(m[2]) {
			want[string(m[1])] = true
		}
	}

	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !funcs[name] {
			t.Errorf("%s is no test function of this package", name)
		}
		if !selection.MatchString(name) {
			t.Errorf("the tier-1 selection %q does not select the Scan test %s", selection, name)
		}
	}
}

// TestWindowsTier1PackageFailure: a test binary that times out or crashes fails its package
// without a failing test, and go test -json attributes the panic to the test that happened to run.
// The tier-1 Scan step must therefore run ./internal/scan/... with a longer timeout than the
// 10-minute default, on Windows and in the Linux comparison, and its diagnostics must print the
// package-level output and the crash lines of a stream (NFR-0.3).
func TestWindowsTier1PackageFailure(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "platforms.yml"))
	if err != nil {
		t.Fatal(err)
	}

	if n := bytes.Count(workflow, []byte("go test -count=1 -timeout=30m -json ./internal/scan/... ")); n != 2 {
		t.Errorf("want ./internal/scan/... with -timeout=30m in the Windows step and in its Linux comparison, found %d", n)
	}

	m := regexp.MustCompile(`(?m)^ +sed -nE '/"Action":"output"/\{/([^/]+)/p;/([^/]+)/p;\}' "\$out/scan\.json" "\$out/cli\.json" > "\$out/package\.txt"\r?$`).FindSubmatch(workflow)
	if m == nil {
		t.Fatal("the Windows step does not print the package-level output and the crash lines")
	}

	printed := func(line string) bool {
		return regexp.MustCompile(string(m[1])).MatchString(line) || regexp.MustCompile(string(m[2])).MatchString(line)
	}

	for _, tc := range []struct {
		name, fields string
		want         bool
	}{
		{"package result", `"Package":"p","Output":"FAIL\tp\t600.054s\n","OutputType":"frame"`, true},
		{"exit status", `"Package":"p","Output":"exit status 0xc0000005\n"`, true},
		{"start error", `"Package":"p","Output":"FAIL\tp [fork/exec: Access is denied.]\n"`, true},
		{"timeout", `"Package":"p","Test":"TestA/b","Output":"panic: test timed out after 10m0s\n"`, true},
		{"running test", `"Package":"p","Test":"TestA/b","Output":"\t\tTestA/b (3s)\n"`, true},
		{"runtime error", `"Package":"p","Test":"TestA","Output":"fatal error: out of memory\n"`, true},
		{"Windows exception", `"Package":"p","Test":"TestA","Output":"Exception 0xc0000005 0x0 0x0 0x0\n"`, true},
		{"test log", `"Package":"p","Test":"TestA","Output":"    a_test.go:1: panic: quoted\n"`, false},
		{"test start", `"Package":"p","Test":"TestA","Output":"=== RUN   TestA\n"`, false},
	} {
		if got := printed(`{"Time":"2026-01-01T00:00:00Z","Action":"output",` + tc.fields + `}`); got != tc.want {
			t.Errorf("%s: printed %t, want %t", tc.name, got, tc.want)
		}
	}
}
