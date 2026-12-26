// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/pkg/schema"
)

// windowsPathsDir holds the fixture homes: common/ has the user-scope files
// that every operating system keeps at the same place below the home directory,
// windows/, darwin/ and linux/ those of one operating system
// (testdata/fixtures/windows-paths/README.md).
const windowsPathsDir = "../../testdata/fixtures/windows-paths"

// windowsPathsHome returns the two trees that make up the home of goos.
func windowsPathsHome(goos string) []string {
	return []string{filepath.Join(windowsPathsDir, "common"), filepath.Join(windowsPathsDir, goos)}
}

// TestWindowsPathsFixture runs the built binary natively with --scope all on
// the fixture home of the operating system it runs on (%USERPROFILE% and
// %APPDATA% on Windows, HOME on macOS and Linux). The rule ids of the findings
// in the fixture home must equal expected-rule-ids.txt, which is the same file
// for Windows and macOS, so that a Windows run reports the same rules as the
// macOS fixture (FR-2.12, US-2.6). Linux has no Claude Desktop location and
// reads expected-rule-ids-linux.txt. Every file of the fixture home must be the
// location of at least one finding, or for the files no rule reports
// (inventoryOnly) be listed in the inventory, so a Windows location that
// discovery does not read fails the test.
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

	trees := windowsPathsHome(runtime.GOOS)
	for _, src := range trees {
		copyFixtureTree(t, src, home)
	}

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
		found  = map[string]bool{}
	)

	for _, f := range res.Findings {
		if f.Unit != engine.UserUnit || !inFixtureHome(f.Location.Path) {
			continue
		}

		gotIDs = append(gotIDs, f.RuleID)
		found[f.Location.Path] = true
	}

	slices.Sort(gotIDs)

	if diff := cmp.Diff(readRuleIDs(t, runtime.GOOS), gotIDs); diff != "" {
		t.Errorf("rule ids of the %s fixture home (-expected-rule-ids.txt +got):\n%s", runtime.GOOS, diff)
	}

	inventory := inventoryFiles(t, res)

	for _, want := range fixtureLocations(t, trees...) {
		switch {
		case inventoryOnly(want) && !inventory[want]:
			t.Errorf("%s is not in the inventory: discovery did not read this %s location", want, runtime.GOOS)
		case !inventoryOnly(want) && !found[want]:
			t.Errorf("no finding at %s: discovery did not read this %s location", want, runtime.GOOS)
		}
	}
}

// inventoryOnly reports whether the file at the logical path p yields no
// finding: discovery reads it for the inventory, or no rule reports its values.
func inventoryOnly(p string) bool {
	return slices.Contains([]string{
		// The manifest names its components only by their default places.
		"~/.claude/plugins/cache/acme/lint/1.0.0/.claude-plugin/plugin.json",
		"~/.claude/remote-settings.json",
		"~/.codex/managed_config.toml",
		"~/.codex/rules/default.rules",
		"~/.copilot/permissions-config.json",
		"~/.cursor/permissions.json",
		"~/.cursor/sandbox.json",
	}, p)
}

// inventoryFiles returns the configuration files of the inventory of res.
func inventoryFiles(t *testing.T, res schema.Result) map[string]bool {
	t.Helper()

	var inventory struct {
		Clients []struct {
			ConfigFiles []string `json:"config_files"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(res.Inventory, &inventory); err != nil {
		t.Fatalf("decode inventory: %v", err)
	}

	out := map[string]bool{}

	for _, c := range inventory.Clients {
		for _, f := range c.ConfigFiles {
			out[f] = true
		}
	}

	return out
}

// TestWindowsPathsFixtureCoversTable: every user-scope row of the discovery
// table that Scan reads on Windows (scan-engine §2.2) finds a file in the
// Windows fixture home, so a row added without a fixture fails here. It runs on
// every operating system through the injected one, as TestCorpusWindows does,
// and the scan of that home must give the rule ids of expected-rule-ids.txt.
func TestWindowsPathsFixtureCoversTable(t *testing.T) {
	drive := fstest.MapFS{}

	for _, src := range windowsPathsHome("windows") {
		tree := os.DirFS(src)

		err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}

			data, err := fs.ReadFile(tree, p)
			drive["C/Profiles/alice/"+filepath.ToSlash(undot(p))] = &fstest.MapFile{Data: data}

			return err
		})
		if err != nil {
			t.Fatalf("load %s: %v", src, err)
		}
	}

	d := enginetest.DriveFS{FS: drive}

	r, err := paths.New(paths.Env{
		OS: "windows", Home: windowsHome, LookupEnv: func(string) (string, bool) { return "", false }, Exists: d.IsDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	// PowerShell profiles are found but give neither a finding nor an inventory
	// entry, so a native run cannot show that they were read (README, "Windows
	// support").
	silent := map[string]bool{
		"Documents/PowerShell/Microsoft.PowerShell_profile.ps1":        true,
		"Documents/PowerShell/Profile.ps1":                             true,
		"Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1": true,
	}
	rows := 0

	for _, row := range discover.Table() {
		p := row.Path.For("windows")
		if p == "" || row.NotRead != "" || row.Base == discover.BaseRepo || row.Base == discover.BaseSystem || silent[p] {
			continue
		}

		rows++

		res, err := discover.WalkUserFS(t.Context(), d, r, "windows", []discover.Row{row})
		if err != nil {
			t.Fatalf("%s/%s: %v", row.Base, p, err)
		}

		if len(res.Files) == 0 {
			t.Errorf("no fixture for the Windows location %s/%s (%s)", row.Base, p, row.Client)
		}
	}

	if rows == 0 {
		t.Fatal("the discovery table has no user-scope Windows row")
	}

	var got []string
	for _, f := range scanWindowsUser(t, drive, "windows", windowsHome, nil).Findings {
		got = append(got, f.RuleID)
	}

	slices.Sort(got)

	if diff := cmp.Diff(readRuleIDs(t, "windows"), got); diff != "" {
		t.Errorf("rule ids of the simulated Windows home (-expected-rule-ids.txt +got):\n%s", diff)
	}
}

// inFixtureHome reports whether a logical path (scan-engine §5.3) lies in the
// fixture home: under ~ or, on Windows, under %APPDATA%.
func inFixtureHome(p string) bool {
	return strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "$APPDATA/")
}

// readRuleIDs reads the expected-rule-ids file of goos: one rule id per
// expected finding, sorted; lines starting with # are comments.
func readRuleIDs(t *testing.T, goos string) []string {
	t.Helper()

	name := "expected-rule-ids.txt"
	if goos == "linux" {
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

// fixtureLocations returns the logical path of every file of the fixture trees
// as Scan renders it on this operating system.
func fixtureLocations(t *testing.T, trees ...string) []string {
	t.Helper()

	var out []string

	for _, src := range trees {
		before := len(out)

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

		if len(out) == before {
			t.Fatalf("fixture tree %s has no file", src)
		}
	}

	return out
}

// TestWindowsTier1Selection: the internal/cli selection of the step "Scan: rule-fixture and
// end-to-end suites" of the Windows job in platforms.yml and that of its Linux comparison in the
// job determinism are the same pattern, and it selects every Scan test of this package: each test
// function with a prefix of scanTier1Prefixes, the two-roots determinism and version-detection
// tests, and each test of this package that testdata/required-tests.yaml registers for a Scan
// requirement (FR-1.x, FR-2.x). A Scan test left out would run only in the tier-2 step and its
// Windows failure would not block a release (FR-2.12, NFR-0.3). Both steps also write the list of
// passed tests with the same command: a change to one of them alone would make equal runs differ.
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
	lists := regexp.MustCompile(`(?m)^ +grep -hE '"Action":"pass".*\\\r?\n.* > "\$out/passed\.txt"\r?$`).FindAll(workflow, -1)
	if len(lists) != 2 {
		t.Fatalf("want the list of passed tests in the Windows step and in its Linux comparison, found %d", len(lists))
	}
	if !bytes.Equal(lists[0], lists[1]) {
		t.Fatalf("the Windows and Linux lists of passed tests are written differently:\n%s\n%s", lists[0], lists[1])
	}
	selection, err := regexp.Compile(string(found[0][1]))
	if err != nil {
		t.Fatal(err)
	}

	// The name prefixes of this package's Scan end-to-end, corpus, output, rule and pre-commit
	// tests; every test function with one of them belongs to the tier-1 selection.
	scanTier1Prefixes := []string{
		"TestScan", "TestCorpus", "TestRedactionCorpus", "TestRules", "TestPrecommit",
		"TestCIOutput", "TestJUnit", "TestSkippedRules", "TestAssembleSystemPaths",
	}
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

// TestWindowsSmokeRequired: the Windows job of platforms.yml runs TestWindowsSmoke in a step that
// cannot be skipped or fail without failing the job, and that demands the PASS line of the test.
// The smoke test is built on Windows only, so the required-tests manifest, which is checked on
// Linux, cannot list it; without this test its removal would show in no Linux run (NFR-1.5).
func TestWindowsSmokeRequired(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "platforms.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow = bytes.ReplaceAll(workflow, []byte("\r\n"), []byte("\n")) // a Windows checkout may convert line ends

	_, job, ok := strings.Cut(string(workflow), "\n  windows:\n")
	if !ok {
		t.Fatal("platforms.yml has no job windows")
	}
	if next := regexp.MustCompile(`(?m)^  \w+:$`).FindStringIndex(job); next != nil {
		job = job[:next[0]]
	}
	_, step, ok := strings.Cut(job, "\n      - name: \"Scan: end-to-end smoke test (required)\"\n")
	if !ok {
		t.Fatal("the Windows job has no smoke test step")
	}
	step, _, _ = strings.Cut(step, "\n      - ")

	for _, want := range []string{
		"          set -euo pipefail\n",
		"          go test -count=1 -v -run '^(TestWindowsSmoke|TestWindowsPathsFixture)$' ./internal/cli ",
		"          for name in TestWindowsSmoke TestWindowsPathsFixture; do\n" +
			"            if ! grep -qE \"^--- PASS: $name \\\\(\" \"$log\"; then\n" +
			"              echo \"Required $name pass evidence is missing.\"\n" +
			"              exit 1\n",
	} {
		if !strings.Contains(step, want) {
			t.Errorf("the smoke test step lacks %q", want)
		}
	}
	if m := regexp.MustCompile(`(?m)^        (if|continue-on-error):.*$`).FindString(step); m != "" {
		t.Errorf("the smoke test step is conditional or tolerates a failure: %q", m)
	}

	src, err := os.ReadFile("windows_smoke_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^func TestWindowsSmoke\(t \*testing\.T\)`).Match(src) {
		t.Error("windows_smoke_test.go does not declare TestWindowsSmoke")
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
