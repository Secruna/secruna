// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/engine/enginetest"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

// corpusDir holds the end-to-end corpus (testdata/fixtures/corpus/README.md).
const corpusDir = "../../testdata/fixtures/corpus"

// userScopeBudget is NFR-1.1's bound for --scope user.
const userScopeBudget = 2 * time.Second

// noTimingEnv switches the wall-time check of the end-to-end scans off. `make required-tests` sets it: that run
// starts every listed package at once, and on a four-core CI runner a scan then took longer than the bound although
// the code had not changed (release v0.1.0-rc.1, owner decision 2026-12-07). NFR-1.1 stays enforced by the bench
// job (bench.yml, tools/repo-checks/bench: bench-user under 2 s) and by every other run of this test.
const noTimingEnv = "SECRUNA_E2E_NO_TIMING"

func userScopeBudgetExceeded(elapsed time.Duration) bool {
	// The benchmark job measures NFR-1.1 without race instrumentation.
	off := os.Getenv(noTimingEnv) == "1" //nolint:forbidigo // test switch of make required-tests, not configuration
	return !scanE2ERaceEnabled && !off && elapsed >= userScopeBudget
}

// TestScanE2EUserScopeBudget uses synthetic durations, including an over-budget
// negative control, so it checks the timing policy without sleeping or CI load.
func TestScanE2EUserScopeBudget(t *testing.T) {
	if userScopeBudget != 2*time.Second {
		t.Fatal("NFR-1.1 user-scope budget must remain two seconds")
	}
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		want    bool
	}{
		{"below budget", 2*time.Second - time.Nanosecond, false},
		{"at budget", 2 * time.Second, !scanE2ERaceEnabled},
		{"over budget negative control", 3 * time.Second, !scanE2ERaceEnabled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(noTimingEnv, "")
			if got := userScopeBudgetExceeded(tc.elapsed); got != tc.want {
				t.Errorf("budget exceeded = %t, want %t (race = %t)", got, tc.want, scanE2ERaceEnabled)
			}
		})
	}
}

// TestScanE2EUserScopeBudgetSwitch: the switch of `make required-tests` turns only the wall-time check off, and only
// for the exact value 1.
func TestScanE2EUserScopeBudgetSwitch(t *testing.T) {
	for value, want := range map[string]bool{"1": false, "": !scanE2ERaceEnabled, "0": !scanE2ERaceEnabled, "true": !scanE2ERaceEnabled} {
		t.Setenv(noTimingEnv, value)
		if got := userScopeBudgetExceeded(3 * time.Second); got != want {
			t.Errorf("%s=%q: budget exceeded = %t, want %t", noTimingEnv, value, got, want)
		}
	}
}

// relocationVars are the variables that move a configuration root
// (scan-engine §2.4). The scans run with none of them, so that HOME alone
// places the user unit in the fixture home.
var relocationVars = []string{ //nolint:gochecknoglobals // immutable test data
	"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA",
}

// corpusKinds are the model kinds of scan-engine §3.4 that the corpus
// must populate. The mcp_tool row explicitly says "v0.2 introspection";
// §8.6 requires opt-in introspection, outside this offline corpus.
var corpusKinds = []string{ //nolint:gochecknoglobals // immutable test data
	"agent_doc", "client", "command", "env_entry", "file", "hook", "instruction_file", "job", "mcp_server",
	"permission_rule", "settings", "step", "trust_entry", "unit", "workflow",
}

// corpusFixture is one materialised fixture.
type corpusFixture struct {
	work, repo, home, out string
	// secrets are the synthetic values expanded into the materialised files;
	// no output may contain one (§3.4 redaction, CLAUDE.md rule 6).
	secrets []string
}

// e2eResult is the part of secruna.scan/v1 that the corpus test reads.
type e2eResult struct {
	Run struct {
		Complete         bool   `json:"complete"`
		IncompleteReason string `json:"incomplete_reason"`
		ExitCode         int    `json:"exit_code"`
	} `json:"run"`
	Units []struct {
		ID string `json:"id"`
	} `json:"units"`
	Findings []struct {
		RuleID   string `json:"rule_id"`
		Severity string `json:"severity"`
		Unit     string `json:"unit"`
	} `json:"findings"`
	Diagnostics []schema.Diagnostic  `json:"diagnostics"`
	NotAssessed []schema.NotAssessed `json:"not_assessed"`
}

// corpusFixtures lists the fixture directories in byte order.
func corpusFixtures(t *testing.T) []string {
	t.Helper()

	names, err := corpusFixtureNames(corpusDir)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}

	if len(names) == 0 {
		t.Fatal("the corpus has no fixture")
	}

	return names
}

// corpusFixtureNames returns the names of the repository fixtures below dir.
func corpusFixtureNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list fixtures: %w", err)
	}

	var names []string

	for _, e := range ents {
		// The Windows layouts have no repository; TestCorpusWindows scans
		// them in-process through the injected operating system. The
		// real-world fixtures are a directory of fixtures, scanned by
		// TestCorpusRealWorld. A dot-directory is no fixture.
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Name() != windowsFixture && e.Name() != realworldDir {
			names = append(names, e.Name())
		}
	}

	return names, nil
}

// TestCorpusFixtureNames: a directory whose name starts with a dot, such as one
// that a local tool leaves in the work tree, is no fixture; a stored fixture path
// spells a leading dot as "dot-".
func TestCorpusFixtureNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"b", "a", "dot-c", ".cache", windowsFixture, realworldDir} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := corpusFixtureNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"a", "b", "dot-c"}, got); diff != "" {
		t.Errorf("fixtures (-want +got):\n%s", diff)
	}
}

// undot restores dot-prefixed paths and synthetic instruction-file names.
// Stored *.fixture.md documents are data, not instructions for the author.
func undot(p string) string {
	parts := strings.Split(filepath.ToSlash(p), "/")
	for i, s := range parts {
		if s == "CLAUDE.fixture.md" || s == "AGENTS.fixture.md" {
			parts[i] = strings.TrimSuffix(s, ".fixture.md") + ".md"
			continue
		}
		if rest, ok := strings.CutPrefix(s, "dot-"); ok {
			parts[i] = "." + rest
		}
	}

	return filepath.FromSlash(strings.Join(parts, "/"))
}

// copyFixtureTree copies src to dst with dot- renamed and returns the
// synthetic secret values it expanded. Files under a bin directory and shell
// scripts are executable, so sentinel commands can run.
func copyFixtureTree(t *testing.T, src, dst string) []string {
	t.Helper()

	var secrets []string

	if err := os.MkdirAll(dst, 0o750); err != nil {
		t.Fatal(err)
	}

	in, out := openRoot(t, src), openRoot(t, dst)

	err := fs.WalkDir(in.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}

		target := undot(p)
		if d.IsDir() {
			return out.MkdirAll(target, 0o750)
		}

		data, err := in.ReadFile(filepath.FromSlash(p))
		if err != nil {
			return err
		}

		// Synthetic {{secret:…}} values only; the seed is the fixture path in
		// the module, so the materialised bytes are stable.
		seed, err := fixtureSeed(src, p)
		if err != nil {
			return err
		}

		var values []string
		if data, values, err = ruletest.Expand(data, seed); err != nil {
			return err
		}
		secrets = append(secrets, values...)

		mode := os.FileMode(0o600)
		if filepath.Base(filepath.Dir(target)) == "bin" || filepath.Ext(target) == ".sh" {
			mode = 0o700
		}

		return out.WriteFile(target, data, mode)
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}

	return secrets
}

// TestFixtureSeed: the seed of a synthetic secret is the path of the fixture
// file in the module, however the caller spells the directory, so moving a test
// to another package does not change the values. A directory outside the module
// has no seed.
func TestFixtureSeed(t *testing.T) {
	const want = "testdata/fixtures/corpus/multi-client/tree/dot-mcp.json"

	src := filepath.Join(corpusDir, "multi-client", "tree")

	abs, err := filepath.Abs(src)
	if err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{src, abs, "../cli/" + src} {
		if got, err := fixtureSeed(dir, "dot-mcp.json"); err != nil || got != want {
			t.Errorf("fixtureSeed(%s) = %q, %v; want %q", dir, got, err, want)
		}
	}

	if got, err := fixtureSeed(t.TempDir(), "dot-mcp.json"); err == nil {
		t.Errorf("fixtureSeed outside the module = %q, want an error", got)
	}
}

// fixtureSeed returns the slash path of file p of the fixture directory src
// relative to the module root, the nearest parent of src that holds go.mod.
func fixtureSeed(src, p string) (string, error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return "", fmt.Errorf("fixture directory: %w", err)
	}

	for root := abs; ; root = filepath.Dir(root) {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			rel, err := filepath.Rel(root, filepath.Join(abs, p))
			if err != nil {
				return "", fmt.Errorf("fixture path: %w", err)
			}

			return filepath.ToSlash(rel), nil
		}

		if root == filepath.Dir(root) {
			return "", fmt.Errorf("fixture directory %s is not in a module", src)
		}
	}
}

// materialiseCorpus writes fixture name under work: repo/ with .git/config
// (origin github.com/acme/<name>) and the index of tree.git-index.yaml,
// home/ with the links of links.txt, and the empty output directory out/.
func materialiseCorpus(t *testing.T, name, work string) corpusFixture {
	t.Helper()

	return materialiseCorpusFrom(t, corpusDir, name, work)
}

// materialiseCorpusFrom is materialiseCorpus for a fixture of the corpus in dir.
func materialiseCorpusFrom(t *testing.T, dir, name, work string) corpusFixture {
	t.Helper()

	src := filepath.Join(dir, name)
	fx := corpusFixture{work: work, repo: filepath.Join(work, "repo"), home: filepath.Join(work, "home"), out: filepath.Join(work, "out")}

	fx.secrets = append(copyFixtureTree(t, filepath.Join(src, "tree"), fx.repo), copyFixtureTree(t, filepath.Join(src, "home"), fx.home)...)

	spec, err := os.ReadFile(filepath.Join(src, "tree.git-index.yaml"))
	if err != nil {
		t.Fatalf("read index spec: %v", err)
	}

	s, err := gitindex.ParseSpec(spec)
	if err != nil {
		t.Fatalf("parse index spec: %v", err)
	}

	files, err := gitindex.Synthesize(s)
	if err != nil {
		t.Fatalf("synthesise index: %v", err)
	}

	config := "[remote \"origin\"]\n\turl = https://github.com/acme/" + name + ".git\n"
	for _, f := range []struct {
		name string
		data []byte
	}{{"config", []byte(config)}, {"index", files.Index}} {
		if err := os.MkdirAll(filepath.Join(fx.repo, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(fx.repo, ".git", f.name), f.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	makeLinks(t, filepath.Join(src, "links.txt"), fx.home)

	for _, dir := range []string{fx.out, filepath.Join(fx.work, "tmp")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	return fx
}

// makeLinks creates the symbolic links of a links.txt (LINK -> TARGET,
// both relative to home); a missing file creates none.
func makeLinks(t *testing.T, spec, home string) {
	t.Helper()

	data, err := os.ReadFile(spec)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}

	if err != nil {
		t.Fatalf("read links: %v", err)
	}

	root := openRoot(t, home)

	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		link, target, ok := strings.Cut(sc.Text(), " -> ")
		if !ok {
			t.Fatalf("links.txt: line without \" -> \": %q", sc.Text())
		}

		at := filepath.FromSlash(link)
		if !filepath.IsLocal(at) {
			t.Fatalf("links.txt: link %q is not below home", link)
		}
		if err := root.MkdirAll(filepath.Dir(at), 0o750); err != nil {
			t.Fatal(err)
		}

		// os.Symlink, not root.Symlink: on Windows os.Root writes an
		// absolute target without the \??\ prefix of an NT path, so the link
		// cannot be followed; os.Symlink writes it as CreateSymbolicLinkW
		// does. The directory of the link was made inside the root.
		if err := os.Symlink(filepath.Join(home, filepath.FromSlash(target)), filepath.Join(home, at)); err != nil {
			t.Fatalf("create link: %v", err)
		}
	}
}

type snapshotEntry struct {
	mode     fs.FileMode
	modified int64
	content  string
}

// snapshot maps every entry below dir (dir-relative, / separated) to its
// mode, modification time and content hash, or link target. Directory times
// expose transient creates/deletes unless their timestamps are restored.
// Links are not followed.
func snapshot(t *testing.T, dir string) map[string]snapshotEntry {
	t.Helper()

	out := map[string]snapshotEntry{}

	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}

		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}

		state := snapshotEntry{mode: fi.Mode(), modified: fi.ModTime().UnixNano()}

		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}

			state.content = target
		case fi.Mode().IsRegular():
			data, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test's own temporary tree.
			if err != nil {
				return err
			}

			sum := sha256.Sum256(data)
			state.content = hex.EncodeToString(sum[:])
		}

		out[filepath.ToSlash(rel)] = state

		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}

	return out
}

// readOnlyViolations compares two snapshots: every changed or removed entry
// and every new entry other than the allowed outputs is a violation
// (FR-1.20, NFR-1.4), in byte order.
func readOnlyViolations(before, after map[string]snapshotEntry, outputs []string) []string {
	var out []string
	outputParents := map[string]bool{}
	for _, p := range outputs {
		_, existed := before[p]
		if _, created := after[p]; created && !existed {
			outputParents[filepath.ToSlash(filepath.Dir(p))] = true
		}
	}

	for p, s := range before {
		a, ok := after[p]
		// Creating a named output changes its immediate directory's mtime.
		// Its mode and every other directory's mtime must still be checked.
		if s.mode.IsDir() && a.mode.IsDir() && outputParents[p] {
			a.modified = s.modified
		}
		switch {
		case !ok:
			out = append(out, "removed "+p)
		case a != s:
			out = append(out, "changed "+p)
		}
	}

	for p := range after {
		if _, ok := before[p]; !ok && !slices.Contains(outputs, p) {
			out = append(out, "created "+p)
		}
	}

	slices.Sort(out)

	return out
}

// hostPathLeaks returns, in byte order, every file named by a result (keys
// path, file, config_path and the list config_files) at an absolute location
// outside work. The user unit also reads the managed and system rows of the
// host (/etc/…, /Library/…, C:\ProgramData\…); a record of one would make the
// corpus expectations depend on the machine, so it is reported instead of
// silently counted. The inventory lists every configuration file found, so a
// host file shows up here also when it has no finding.
func hostPathLeaks(data []byte, work string) ([]string, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err //nolint:wrapcheck // test helper
	}

	var out []string
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case string:
			absolute := strings.HasPrefix(v, "/") || strings.HasPrefix(v, `\`) || len(v) > 2 && v[1] == ':'
			named := slices.Contains([]string{"path", "file", "config_path", "config_files"}, key)
			if named && absolute && !strings.HasPrefix(filepath.ToSlash(v), filepath.ToSlash(work)+"/") {
				out = append(out, v)
			}
		case map[string]any:
			for k, e := range v {
				walk(k, e)
			}
		case []any:
			for _, e := range v {
				walk(key, e)
			}
		}
	}
	walk("", doc)
	slices.Sort(out)

	return slices.Compact(out), nil
}

// hostTrustPaths are the absolute project paths the multi-client home
// trusts. The trust probe looks them up on the process file system, so a
// host that has one would change the trust entries the corpus expects.
var hostTrustPaths = []string{"/work/acme-app"} //nolint:gochecknoglobals // immutable test data

// hostInputs are the locations outside the fixture that a scan of the user
// unit reads on goos: the managed and system rows of the discovery table,
// whose last segment may be a glob, and the trusted project paths.
func hostInputs(rows []discover.Row, goos string) []string {
	out := slices.Clone(hostTrustPaths)
	for _, r := range rows {
		if p := r.Path.For(goos); r.Base == discover.BaseSystem && r.NotRead == "" && p != "" {
			out = append(out, filepath.FromSlash(p))
		}
	}
	slices.Sort(out)

	return slices.Compact(out)
}

// hostPresent returns the locations that are not known to be absent: one
// that exists, that cannot be checked, or that has a glob above its last
// segment.
func hostPresent(locations []string) []string {
	const meta = "*?["

	var out []string
	for _, p := range locations {
		dir, name := filepath.Split(p)

		if !strings.ContainsAny(p, meta) {
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				out = append(out, p)
			}
			continue
		}

		ents, err := os.ReadDir(filepath.Clean(dir))
		matches := slices.ContainsFunc(ents, func(e fs.DirEntry) bool {
			ok, merr := filepath.Match(name, e.Name())
			return ok || merr != nil
		})
		if matches || strings.ContainsAny(dir, meta) || err != nil && !errors.Is(err, fs.ErrNotExist) {
			out = append(out, p)
		}
	}

	return out
}

// requireIsolatedHost stops a test of the user unit on a host that has one
// of the hostInputs: its result would depend on that host, and the read-only
// snapshot covers the fixture only. The check runs again when the test ends,
// so a scan that creates one of them fails too.
func requireIsolatedHost(t *testing.T) {
	t.Helper()

	inputs := hostInputs(discover.Table(), runtime.GOOS)
	if found := hostPresent(inputs); len(found) > 0 {
		t.Fatalf("the host has, or does not let the test check, locations that a scan of the user unit reads: %v", found)
	}

	t.Cleanup(func() {
		if found := hostPresent(inputs); len(found) > 0 {
			t.Errorf("created on the host during the test: %v", found)
		}
	})
}

// scansUserUnit reports whether the arguments of a scan select the user unit,
// which reads the managed and system locations of the host. Every --scope
// value other than repo counts, so that a new one is guarded too.
func scansUserUnit(args []string) bool {
	for i, a := range args {
		scope, given := strings.CutPrefix(a, "--scope=")
		if a == "--scope" {
			scope, given = strings.Join(args[i+1:min(i+2, len(args))], ""), true
		}
		if given && scope != "repo" {
			return true
		}
	}

	return false
}

// unreadHomeFiles are the files of a fixture home that no row of the
// discovery table names, relative to the home: the user unit looks up the
// locations of the table and does not walk the home.
var unreadHomeFiles = map[string][]string{ //nolint:gochecknoglobals // immutable test data
	"multi-client": {"notes/helper.md"},
}

// wantFilesExamined is files_examined of each unit of a scan of fixture name,
// counted from the snapshot of its work directory: every file of the
// repository outside .git, a candidate or not, and every file or link of the
// home at a location of the discovery table.
func wantFilesExamined(files map[string]snapshotEntry, name, scope string) map[string]int {
	want := map[string]int{}
	for p, state := range files {
		if state.mode.IsDir() {
			continue
		}
		if rel, ok := strings.CutPrefix(p, "repo/"); ok && scope != "user" && !strings.HasPrefix(rel, ".git/") {
			want["github.com/acme/"+name]++
		}
		if rel, ok := strings.CutPrefix(p, "home/"); ok && scope != "repo" && !slices.Contains(unreadHomeFiles[name], rel) {
			want["user"]++
		}
	}

	return want
}

// filesExaminedProblems compares files_examined of every unit of a result
// with want, and that of the run with their sum.
func filesExaminedProblems(data []byte, want map[string]int) []string {
	type counted struct {
		ID            string `json:"id"`
		FilesExamined *int   `json:"files_examined"`
	}
	var doc struct {
		Run   counted   `json:"run"`
		Units []counted `json:"units"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return []string{"result does not decode"}
	}

	var problems []string
	check := func(what string, got *int, want int) {
		if got == nil {
			problems = append(problems, what+" has no files_examined")
		} else if *got != want {
			problems = append(problems, fmt.Sprintf("%s examined %d files, want %d", what, *got, want))
		}
	}
	total := 0
	for _, n := range want {
		total += n
	}
	check("run", doc.Run.FilesExamined, total)
	for _, u := range doc.Units {
		check(u.ID, u.FilesExamined, want[u.ID])
	}
	if len(doc.Units) != len(want) {
		problems = append(problems, fmt.Sprintf("%d units, want %d", len(doc.Units), len(want)))
	}

	return problems
}

// clearRelocation unsets the relocation variables for the test, so that
// HOME alone places the in-process user unit in the fixture home.
func clearRelocation(t *testing.T) {
	t.Helper()
	for _, v := range relocationVars {
		t.Setenv(v, "") // restores the host value after the test
		if err := os.Unsetenv(v); err != nil {
			t.Fatal(err)
		}
	}
}

// missingKinds returns the kinds of corpusKinds that seen lacks.
func missingKinds(seen map[string]bool) []string {
	var out []string

	for _, k := range corpusKinds {
		if !seen[k] {
			out = append(out, k)
		}
	}

	return out
}

// runCorpusScan runs the binary in the repository with HOME at the fixture home, no
// relocation variable, and the repository's bin/ first on PATH (SEC-13). The
// managed and system rows of the user unit and the trusted project paths are
// still looked up on the host: a run that scans the user unit goes through
// requireIsolatedHost, which refuses a host that has one, and hostPathLeaks
// reports any record of one.
func runCorpusScan(t *testing.T, bin string, fx corpusFixture, args ...string) run {
	t.Helper()

	if scansUserUnit(args) {
		requireIsolatedHost(t)
	}

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = fx.repo
	cmd.Env = corpusEnv(fx)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run %v: %v", args, err)
		}

		code = ee.ExitCode()
	}

	return run{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// TestScanE2E scans every corpus fixture with --scope repo, user and all
// through the built binary (FR-1.2, FR-1.20, NFR-1.1, NFR-1.4,
// SEC-13). For each run: the JSON result validates against secruna.scan/v1,
// the run is complete and has the units of its scope, the exit code is 0 or
// 1 and is the recorded one, the work directory (scanned tree, fixture home)
// is unchanged except for the named output file, so no sentinel of a script
// or fake binary exists. Normal test builds enforce --scope user under 2 s;
// race builds log the duration without enforcing it. The clean fixture reports
// nothing above low; the multi-client home records its followed link.
func TestScanE2E(t *testing.T) {
	requireIsolatedHost(t)
	bin := buildBinary(t)
	t.Run("checkpoint markdown", func(t *testing.T) { checkCheckpointMarkdown(t, bin) })

	for _, name := range corpusFixtures(t) {
		// The redaction corpus (redaction_corpus_test.go) puts secrets
		// in URLs, arguments and shell lines, so rules report input_unparsed
		// there by design; this test refuses that for the e2e fixtures.
		if name == redactionCorpus {
			continue
		}

		t.Run(name, func(t *testing.T) {
			fx := materialiseCorpus(t, name, t.TempDir())

			for _, scope := range []string{"repo", "user", "all"} {
				file := filepath.Join(fx.out, scope+".json")

				args := []string{"scan", "--scope", scope, "--output", "json=" + file}
				if scope != "user" {
					args = append(args, fx.repo)
				}

				before := snapshot(t, fx.work)
				start := time.Now()
				got := runCorpusScan(t, bin, fx, args...)
				elapsed := time.Since(start)

				if v := readOnlyViolations(before, snapshot(t, fx.work), []string{"out/" + scope + ".json"}); len(v) > 0 {
					t.Errorf("--scope %s is not read-only: %v", scope, v)
				}

				r := checkCorpusResult(t, file, scope, got)
				if data, err := os.ReadFile(file); err != nil {
					t.Errorf("--scope %s: read result: %v", scope, err)
				} else if leaks, err := hostPathLeaks(data, fx.work); err != nil || len(leaks) > 0 {
					t.Errorf("--scope %s: host files outside the fixture entered the result: %v (%v)", scope, leaks, err)
				} else if problems := filesExaminedProblems(data, wantFilesExamined(before, name, scope)); len(problems) > 0 {
					t.Errorf("--scope %s: %v", scope, problems)
				}
				t.Logf("corpus %s --scope %s: %d findings, exit code %d, %v", name, scope, len(r.Findings), got.code, elapsed.Round(time.Millisecond))

				if scope == "user" && userScopeBudgetExceeded(elapsed) {
					t.Errorf("--scope user took %v, want under %v (NFR-1.1)", elapsed, userScopeBudget)
				}

				checkFixtureExpectations(t, name, scope, r)
			}
		})
	}
}

// checkpointMarkdownProblems is shared with the deliberately broken reports,
// so the negative controls exercise the same assertions as the corpus scan.
func checkpointMarkdownProblems(md string) []string {
	var problems []string
	for _, heading := range []string{"Agent clients", "MCP servers", "Workflows with agents"} {
		_, section, found := strings.Cut(md, "### "+heading+"\n")
		section, _, _ = strings.Cut(section, "\n##")
		rows := 0
		for _, line := range strings.Split(section, "\n") {
			// The separator is no record, however the renderer spaces it.
			if strings.HasPrefix(line, "|") && strings.Trim(line, "|-: ") != "" {
				rows++
			}
		}
		if !found || rows < 2 { // header plus at least one inventory record
			problems = append(problems, "empty inventory: "+heading)
		}
	}
	_, findings, _ := strings.Cut(md, "\n## Findings\n")
	findings, _, _ = strings.Cut(findings, "\n## ")
	if !strings.Contains(findings, " · SCN-501 · ") {
		problems = append(problems, "missing SCN-501 finding")
	}
	_, summary, _ := strings.Cut(md, "| OWASP Agentic Top 10 | Findings |\n")
	summary, _, _ = strings.Cut(summary, "\n\n")
	var ids []string
	for _, line := range strings.Split(summary, "\n") {
		if strings.HasPrefix(line, "| ASI") {
			ids = append(ids, strings.Fields(line)[1])
		}
	}
	want := make([]string, 10)
	for i := range want {
		want[i] = fmt.Sprintf("ASI%02d", i+1)
	}
	if !slices.Equal(want, ids) {
		problems = append(problems, "ASI rows differ from ASI01 through ASI10")
	}
	return problems
}

// withoutRecords returns md with the table below heading cut to its header
// row and separator.
func withoutRecords(t *testing.T, md, heading, separator string) string {
	t.Helper()
	before, section, found := strings.Cut(md, "### "+heading+"\n")
	table := strings.Index(section, "\n| ")
	if !found || table < 0 {
		t.Fatalf("no table below %q", heading)
	}
	header, rest, _ := strings.Cut(section[table+1:], "\n")
	_, after, _ := strings.Cut(rest, "\n\n")
	return before + "### " + heading + "\n" + section[:table+1] + header + "\n" + separator + "\n\n" + after
}

func checkCheckpointMarkdown(t *testing.T, bin string) {
	t.Helper()
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	// Fix the fixture date. TestScanReportsTheFeed covers the 30/31-day warning boundary.
	got := runCorpusScan(t, bin, fx, "scan", fx.repo, "--output", "md", "--today", "2026-12-03")
	if got.code != 1 || got.stderr != "" {
		t.Fatalf("materialised markdown: exit %d, stderr %s", got.code, got.stderr)
	}
	if problems := checkpointMarkdownProblems(got.stdout); len(problems) != 0 {
		t.Fatalf("materialised markdown: %v\n%s", problems, got.stdout)
	}
	if leaks := secretLeaks(got.stdout, fx.secrets); len(leaks) != 0 {
		t.Fatalf("materialised markdown: %v", leaks)
	}
	t.Run("secret leak negative controls", func(t *testing.T) {
		if len(secretLeaks(got.stdout+"\n"+fx.secrets[0], fx.secrets)) == 0 {
			t.Error("report with an expanded secret passed the leak check")
		}
		if len(secretLeaks(got.stdout, nil)) == 0 {
			t.Error("leak check without an expanded secret passed")
		}
	})
	t.Log("materialised multi-client: populated client/MCP/workflow inventory, SCN-501, ASI01–ASI10")
	for _, tc := range []struct{ name, broken string }{
		{"missing finding", strings.ReplaceAll(got.stdout, "SCN-501", "SCN-999")},
		{"missing inventory", strings.ReplaceAll(got.stdout, "### MCP servers", "### removed")},
		{"missing ASI", strings.ReplaceAll(got.stdout, "| ASI10 ", "| removed ")},
		{"duplicate ASI", strings.ReplaceAll(got.stdout, "| ASI10 ", "| ASI09 ")},
		{"table without records", withoutRecords(t, got.stdout, "MCP servers", "|---|---|")},
		{"table without records, spaced separator", withoutRecords(t, got.stdout, "MCP servers", "| --- | --- |")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(checkpointMarkdownProblems(tc.broken)) == 0 {
				t.Fatal("broken report passed the checkpoint")
			}
		})
	}
	t.Run("raw encoded directory", func(t *testing.T) {
		raw, err := filepath.Abs(filepath.Join(corpusDir, "multi-client"))
		if err != nil {
			t.Fatal(err)
		}
		fx.home = t.TempDir() // no user configuration can mask the broken input
		got := runCorpusScan(t, bin, fx, "scan", raw, "--output", "md", "--today", "2026-12-03")
		if got.code != 0 || got.stderr != "" {
			t.Fatalf("raw markdown: exit %d, stderr %s", got.code, got.stderr)
		}
		for _, empty := range []string{"No agent client was found.", "No MCP server was found.", "No workflow with an agent was found.", "No findings were reported."} {
			if !strings.Contains(got.stdout, empty) {
				t.Errorf("raw fixture: missing %q", empty)
			}
		}
		// The ASI table is rendered for any report, so the raw directory
		// fails the inventory and finding checks, not the ASI check.
		want := []string{"empty inventory: Agent clients", "empty inventory: MCP servers", "empty inventory: Workflows with agents", "missing SCN-501 finding"}
		if diff := cmp.Diff(want, checkpointMarkdownProblems(got.stdout)); diff != "" {
			t.Errorf("encoded corpus checkpoint problems (-want +got):\n%s", diff)
		}
	})
}

// secretLeaks returns why out fails the redaction check (scan-engine §3.4,
// CLAUDE.md rule 6): it contains a synthetic secret expanded into the
// materialised fixture, or no secret was expanded, which would make the
// check vacuous. The message never repeats the value.
func secretLeaks(out string, secrets []string) []string {
	if len(secrets) == 0 {
		return []string{"no synthetic secret was expanded into the fixture"}
	}
	var leaks []string
	for i, v := range secrets {
		if strings.Contains(out, v) {
			leaks = append(leaks, fmt.Sprintf("output contains expanded secret #%d", i+1))
		}
	}
	return leaks
}

// e2eInventory is the part of the inventory member that the checkpoint reads.
type e2eInventory struct {
	Clients []struct {
		Client string `json:"client"`
	} `json:"clients"`
	MCPServers []struct {
		Name string `json:"name"`
	} `json:"mcp_servers"`
	Workflows []struct {
		Path string `json:"path"`
	} `json:"workflows"`
}

// inventoryProblems compares the inventory of a result with what the
// multi-client repository holds: exactly the six clients of its
// configuration files (no cross-tool entry), its four MCP servers and its
// one workflow with an agent step.
func inventoryProblems(raw json.RawMessage) []string {
	var inv e2eInventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return []string{"inventory does not decode"}
	}
	var clients, servers, workflows []string
	for _, c := range inv.Clients {
		clients = append(clients, c.Client)
	}
	for _, s := range inv.MCPServers {
		servers = append(servers, s.Name)
	}
	for _, w := range inv.Workflows {
		workflows = append(workflows, w.Path)
	}
	slices.Sort(servers)
	var problems []string
	if want := []string{"claude-code", "codex", "copilot", "cursor", "github-actions", "vscode"}; !slices.Equal(want, clients) {
		problems = append(problems, fmt.Sprintf("clients %v, want %v", clients, want))
	}
	if want := []string{"docs", "files", "search", "tickets"}; !slices.Equal(want, servers) {
		problems = append(problems, fmt.Sprintf("MCP servers %v, want %v", servers, want))
	}
	if want := []string{".github/workflows/ci.yml"}; !slices.Equal(want, workflows) {
		problems = append(problems, fmt.Sprintf("workflows %v, want %v", workflows, want))
	}
	return problems
}

// TestScanE2EInventory checks that the engine's model nodes and
// configuration files reach the inventory of the result: the scan of the
// materialised multi-client repository names its clients, MCP servers and
// agent workflow (scan-engine §5.2, FR-1.7).
func TestScanE2EInventory(t *testing.T) {
	bin := buildBinary(t)
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	got := runCorpusScan(t, bin, fx, "scan", fx.repo, "--output", "json", "--today", "2026-12-03")
	if got.code != 1 || got.stderr != "" {
		t.Fatalf("exit %d, stderr %s", got.code, got.stderr)
	}
	if leaks := secretLeaks(got.stdout, fx.secrets); len(leaks) != 0 {
		t.Errorf("json result: %v", leaks)
	}
	var res schema.Result
	if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
		t.Fatal(err)
	}
	if problems := inventoryProblems(res.Inventory); len(problems) != 0 {
		t.Errorf("inventory: %v\n%s", problems, res.Inventory)
	}
	var findingIDs []string
	for _, finding := range res.Findings {
		findingIDs = append(findingIDs, finding.RuleID)
	}
	checkFindings := func(ids []string) string {
		ids = slices.Clone(ids)
		slices.Sort(ids)
		// SCN-502: .mcp.json runs npx -y @acme/docs-mcp without a version.
		// SCN-303: the committed .codex/config.toml runs npx; SCN-506:
		// .claude/settings.json allows mcp__docs (both assessed on the
		// compiled plan). SCN-101: the committed PostToolUse hook runs the
		// tracked scripts/format.sh.
		return cmp.Diff([]string{"SCN-101", "SCN-303", "SCN-501", "SCN-502", "SCN-504", "SCN-506"}, ids)
	}
	if diff := checkFindings(findingIDs); diff != "" {
		t.Errorf("multi-client repository findings (-want +got):\n%s", diff)
	}
	for _, broken := range [][]string{{"SCN-501", "SCN-504"}, {"SCN-501", "SCN-502", "SCN-504", "SCN-601"}} {
		if checkFindings(broken) == "" {
			t.Error("changed finding set passed the checkpoint")
		}
	}
	t.Logf("multi-client repository findings: %v", findingIDs)

	// Negative controls: an empty inventory and one without the workflow
	// must both fail the same check.
	for name, broken := range map[string]string{
		"empty":       `{"clients":[],"mcp_servers":[],"workflows":[],"config_roots":[]}`,
		"no workflow": strings.ReplaceAll(string(res.Inventory), ".github/workflows/ci.yml", ".github/workflows/other.yml"),
		"cross-tool":  strings.ReplaceAll(string(res.Inventory), `"vscode"`, `"cross-tool"`),
		"not json":    `{`,
	} {
		if len(inventoryProblems(json.RawMessage(broken))) == 0 {
			t.Errorf("negative control %q passed the inventory check", name)
		}
	}
}

// agentJob is the review job appended to the multi-client workflow so that
// "Workflows with agents" is populated.
const agentJob = "  review:\n"

// TestScanE2EAgentWorkflowFindings pins what the agent job in
// testdata/fixtures/corpus/multi-client changes for the end-to-end scan and
// the rules: it puts the workflow into the inventory and adds no finding.
// The same materialised repository with the job cut off (the workflow
// without its agent step) has the same findings, by rule, unit, path and
// fingerprint, in --scope repo and all.
func TestScanE2EAgentWorkflowFindings(t *testing.T) {
	bin := buildBinary(t)
	type outcome struct{ findings, workflows []string }
	scan := func(t *testing.T, scope string, withJob bool) outcome {
		t.Helper()
		fx := materialiseCorpus(t, "multi-client", t.TempDir())
		if !withJob {
			repo, p := openRoot(t, fx.repo), filepath.Join(".github", "workflows", "ci.yml")
			data, err := repo.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			before, _, found := strings.Cut(string(data), agentJob)
			if !found {
				t.Fatalf("workflow has no %q job", strings.TrimSpace(agentJob))
			}
			if err := repo.WriteFile(p, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got := runCorpusScan(t, bin, fx, "scan", "--scope", scope, fx.repo, "--output", "json", "--today", "2026-12-03")
		if got.code > 1 || got.stderr != "" {
			t.Fatalf("exit %d, stderr %s", got.code, got.stderr)
		}
		var res schema.Result
		if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
			t.Fatal(err)
		}
		var inv e2eInventory
		if err := json.Unmarshal(res.Inventory, &inv); err != nil {
			t.Fatal(err)
		}
		var o outcome
		for _, f := range res.Findings {
			o.findings = append(o.findings, strings.Join([]string{f.RuleID, f.Unit, f.Location.Path, f.Fingerprint}, " "))
		}
		for _, w := range inv.Workflows {
			o.workflows = append(o.workflows, w.Path)
		}
		slices.Sort(o.findings)
		return o
	}
	for _, scope := range []string{"repo", "all"} {
		t.Run(scope, func(t *testing.T) {
			with, without := scan(t, scope, true), scan(t, scope, false)
			if len(with.findings) == 0 {
				t.Fatal("no findings: the comparison would be vacuous")
			}
			if diff := cmp.Diff(without.findings, with.findings); diff != "" {
				t.Errorf("findings changed by the agent job (-without +with):\n%s", diff)
			}
			if diff := cmp.Diff([]string{".github/workflows/ci.yml"}, with.workflows); diff != "" {
				t.Errorf("workflows with the job (-want +got):\n%s", diff)
			}
			// Negative control: without the job the workflow inventory is
			// empty, so the job is what the checkpoint's third section reads.
			if len(without.workflows) != 0 {
				t.Errorf("workflows without the agent job: %v, want none", without.workflows)
			}
			t.Logf("--scope %s: %d findings with and without the agent job", scope, len(with.findings))
		})
	}
}

// statusKindProblems checks the kinds table of scan-core-status
// §2: every kind of corpusKinds has a row naming at least one fixture path,
// every named path exists below repoRoot, and mcp_tool has no row.
func statusKindProblems(doc, repoRoot string) []string {
	_, section, _ := strings.Cut(doc, "\n## 2. ")
	section, _, _ = strings.Cut(section, "\n## ")
	paths := map[string][]string{}
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 3 || !strings.HasPrefix(strings.TrimSpace(cells[1]), "`") {
			continue
		}
		kind := strings.Trim(strings.TrimSpace(cells[1]), "`")
		for i, part := range strings.Split(cells[2], "`") {
			if i%2 == 1 && strings.HasPrefix(part, "testdata/") {
				paths[kind] = append(paths[kind], part)
			}
		}
	}
	var problems []string
	for _, k := range corpusKinds {
		if len(paths[k]) == 0 {
			problems = append(problems, "no fixture for "+k)
		}
		for _, p := range paths[k] {
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(p))); err != nil {
				problems = append(problems, "missing fixture "+p)
			}
		}
	}
	if _, ok := paths["mcp_tool"]; ok {
		problems = append(problems, "mcp_tool listed")
	}
	return problems
}

// TestScanCoreStatusKinds keeps the checkpoint document honest: its model
// kinds table names an existing fixture for every corpus kind.
func TestScanCoreStatusKinds(t *testing.T) {
	data, err := os.ReadFile("../../testdata/conformance/scan-core-mapping.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if problems := statusKindProblems(doc, "../.."); len(problems) != 0 {
		t.Errorf("docs/dev/scan-core-status.md §2: %v", problems)
	}
	for name, broken := range map[string]string{
		"row removed":  strings.Replace(doc, "| `env_entry` |", "| removed |", 1),
		"path renamed": strings.Replace(doc, "tree/dot-env.example", "tree/dot-env.missing", 1),
		"no section":   strings.Replace(doc, "\n## 2. ", "\n## Two ", 1),
	} {
		if len(statusKindProblems(broken, "../..")) == 0 {
			t.Errorf("negative control %q passed", name)
		}
	}
}

// checkCorpusResult validates the result file of one run and its run and
// unit facts.
func checkCorpusResult(t *testing.T, file, scope string, got run) e2eResult {
	t.Helper()

	if got.code != 0 && got.code != 1 {
		t.Fatalf("--scope %s: exit code %d, want 0 or 1; stderr:\n%s", scope, got.code, got.stderr)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("--scope %s: read result: %v", scope, err)
	}

	if err := schema.Validate(schema.ScanV1, data); err != nil {
		t.Errorf("--scope %s: result does not validate: %v", scope, err)
	}

	var r e2eResult
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatalf("--scope %s: decode result: %v", scope, err)
	}

	if r.Run.ExitCode != got.code {
		t.Errorf("--scope %s: run.exit_code %d, process exit code %d", scope, r.Run.ExitCode, got.code)
	}

	if !r.Run.Complete {
		t.Errorf("--scope %s: run incomplete: %s", scope, r.Run.IncompleteReason)
	}

	for _, d := range r.Diagnostics {
		if d.Class == "error" {
			t.Errorf("--scope %s: error diagnostic %s at %s", scope, d.Code, d.Path)
		}
	}
	for _, n := range r.NotAssessed {
		if n.Reason == "input_unparsed" {
			t.Errorf("--scope %s: unparsed input in %s at %s", scope, n.Unit, n.Path)
		}
	}
	var units []string
	for _, u := range r.Units {
		units = append(units, u.ID)
	}

	hasUser, hasRepo := slices.Contains(units, "user"), slices.ContainsFunc(units, func(u string) bool { return u != "user" })
	if hasUser != (scope != "repo") || hasRepo != (scope != "user") {
		t.Errorf("--scope %s: units %v", scope, units)
	}

	return r
}

// checkFixtureExpectations asserts what a fixture promises
// (testdata/fixtures/corpus/README.md).
func checkFixtureExpectations(t *testing.T, name, scope string, r e2eResult) {
	t.Helper()

	switch name {
	case "clean":
		if v := cleanAssessmentViolations(r); len(v) > 0 {
			t.Errorf("clean --scope %s: %v", scope, v)
		}
		for _, f := range r.Findings {
			if f.Severity != "low" && f.Severity != "info" {
				t.Errorf("clean --scope %s: %s is %s in unit %s, want nothing above low", scope, f.RuleID, f.Severity, f.Unit)
			}
		}
	case "multi-client":
		if v := assessmentViolations(r, multiClientSkippedRules); len(v) > 0 {
			t.Errorf("multi-client --scope %s: %v", scope, v)
		}

		if diff := cmp.Diff(multiClientLinks(scope), followedLinks(r.Diagnostics)); diff != "" {
			t.Errorf("multi-client --scope %s: symlink_followed paths (-want +got):\n%s", scope, diff)
		}

		// The repository's docs server differs from the user's: only a run
		// that scanned the user unit can see it (SCN-507).
		shadowed := slices.ContainsFunc(r.Findings, func(f struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			Unit     string `json:"unit"`
		},
		) bool {
			return f.RuleID == "SCN-507" && f.Unit == "github.com/acme/multi-client"
		})
		if shadowed != (scope == "all") {
			t.Errorf("multi-client --scope %s: SCN-507 in the repository unit %v, want %v", scope, shadowed, scope == "all")
		}
	}
}

// multiClientLinks are the files of the multi-client home that links.txt
// links: every other file of the home is regular and must not be recorded.
func multiClientLinks(scope string) []string {
	if scope == "repo" {
		return nil
	}

	return []string{"~/.claude/agents/helper.md"}
}

// followedLinks returns the paths recorded as symlink_followed, sorted.
func followedLinks(diags []schema.Diagnostic) []string {
	var out []string

	for _, d := range diags {
		if d.Code == string(parse.CodeSymlinkFollowed) {
			out = append(out, d.Path)
		}
	}

	slices.Sort(out)

	return out
}

// TestScanE2EModelKinds runs the engine over every corpus fixture with
// scope all and requires that the corpus populates every model kind of
// corpusKinds at least once.
func TestScanE2EModelKinds(t *testing.T) {
	requireIsolatedHost(t)
	clearRelocation(t)

	seen := map[string]bool{}

	for _, name := range corpusFixtures(t) {
		fx := materialiseCorpus(t, name, t.TempDir())
		t.Setenv("HOME", fx.home)
		t.Setenv("USERPROFILE", fx.home)

		res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Home: fx.home, Scope: "all"})
		if err != nil {
			t.Fatalf("%s: scan: %v", name, err)
		}

		for _, k := range res.Kinds {
			seen[k] = true
		}
		// A managed or system file of the host could supply a kind the
		// corpus lacks: only nodes of fixture files count.
		for _, n := range res.Nodes {
			if strings.HasPrefix(n.File, "/") || len(n.File) > 2 && n.File[1] == ':' {
				t.Errorf("%s: host file %s entered the model", name, n.File)
			}
		}
	}

	if missing := missingKinds(seen); len(missing) > 0 {
		t.Errorf("the corpus populates no node of kinds %v", missing)
	}
}

// corpusSourceProblems requires these specific discovery rows, not just an instruction_file contributed by a different client.
func corpusSourceProblems(nodes []model.Node, scope string) []string {
	var problems []string
	for _, want := range []struct{ kind, file, client, scope string }{
		{"env_entry", ".env.example", "cross-tool", "project"},
		{"instruction_file", "CLAUDE.md", "claude-code", "project"},
		{"instruction_file", "AGENTS.md", "codex", "project"},
		{"instruction_file", "~/.claude/CLAUDE.md", "claude-code", "user"},
	} {
		expected := scope == "all" || (scope == "user") == (want.scope == "user")
		found := slices.ContainsFunc(nodes, func(n model.Node) bool {
			unit := "github.com/acme/multi-client"
			if want.scope == "user" {
				unit = "user"
			}
			tracked, known := n.GitTracked.Bool()
			return n.Kind == want.kind && n.File == want.file && n.Client == want.client &&
				string(n.Scope) == want.scope && n.Unit == unit && (want.scope == "user" || known && tracked)
		})
		if found != expected {
			problems = append(problems, want.file)
		}
	}
	return problems
}

func TestScanE2ECorpusSources(t *testing.T) {
	requireIsolatedHost(t)
	clearRelocation(t)
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)
	for _, scope := range []string{"repo", "user", "all"} {
		t.Run(scope, func(t *testing.T) {
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Home: fx.home, Scope: scope})
			if err != nil {
				t.Fatal(err)
			}
			if problems := corpusSourceProblems(res.Nodes, scope); len(problems) > 0 {
				t.Fatalf("missing or unexpected corpus sources: %v", problems)
			}
			if scope != "all" {
				return
			}
			// Negative controls remove each reviewed source from real engine
			// output. A kind from another file must not mask the missing row.
			for _, file := range []string{".env.example", "CLAUDE.md", "AGENTS.md", "~/.claude/CLAUDE.md"} {
				broken := slices.DeleteFunc(slices.Clone(res.Nodes), func(n model.Node) bool { return n.File == file })
				if diff := cmp.Diff([]string{file}, corpusSourceProblems(broken, scope)); diff != "" {
					t.Errorf("removed %s (-want +got):\n%s", file, diff)
				}
			}
		})
	}
}

// TestScanE2ENegativeControls is the test of the test: each check of TestScanE2E is fed a deliberately broken input and
// must catch it.
func TestScanE2ENegativeControls(t *testing.T) {
	t.Run("a write into the scanned tree and the home is caught", func(t *testing.T) {
		fx := materialiseCorpus(t, "multi-client", t.TempDir())
		before := snapshot(t, fx.work)

		// The broken "scanner": it leaves a sentinel, rewrites a home file,
		// removes a repository file and writes its named output.
		for _, f := range []struct{ path, data string }{
			{filepath.Join(fx.home, "sentinel-format-sh-executed"), ""},
			{filepath.Join(fx.home, ".claude.json"), "{}"},
			{filepath.Join(fx.out, "repo.json"), "{}"},
		} {
			if err := os.WriteFile(f.path, []byte(f.data), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		if err := os.Remove(filepath.Join(fx.repo, "Makefile")); err != nil {
			t.Fatal(err)
		}

		got := readOnlyViolations(before, snapshot(t, fx.work), []string{"out/repo.json"})
		want := []string{"changed home", "changed home/.claude.json", "changed repo", "created home/sentinel-format-sh-executed", "removed repo/Makefile"}

		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("violations (-want +got):\n%s", diff)
		}
	})

	t.Run("a host file in the result is caught", func(t *testing.T) {
		work := filepath.Join(string(filepath.Separator)+"tmp", "fixture")
		doc := `{"diagnostics":[{"path":"/etc/claude-code/managed-settings.json"},{"path":"~/.claude.json"}],` +
			`"findings":[{"location":{"path":"C:/ProgramData/ClaudeCode/managed-settings.json"}}],` +
			`"units":[{"path":"` + filepath.ToSlash(filepath.Join(work, "repo")) + `"}],"nodes":[{"file":"/etc/codex/config.toml"}],` +
			`"inventory":{"clients":[{"config_files":["~/.codex/config.toml","/etc/codex/hooks.json"]}],` +
			`"mcp_servers":[{"config_path":"/etc/claude-code/managed-mcp.json","command":"/usr/bin/example"}]}}`
		got, err := hostPathLeaks([]byte(doc), work)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"/etc/claude-code/managed-mcp.json", "/etc/claude-code/managed-settings.json", "/etc/codex/config.toml", "/etc/codex/hooks.json",
			"C:/ProgramData/ClaudeCode/managed-settings.json",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("leaks (-want +got):\n%s", diff)
		}
		if _, err := hostPathLeaks([]byte("{"), work); err == nil {
			t.Error("an unparsable result reports no leak and no error")
		}
	})

	t.Run("a host with managed files is refused", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"config.toml", filepath.Join("policy.d", "10-acme.json")} {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		at := func(elems ...string) string { return filepath.Join(append([]string{dir}, elems...)...) }
		locations := []string{
			at("config.toml"), at("hooks.json"), at("policy.d", "*.json"), at("policy.d", "*.toml"), at("absent.d", "*.json"), at("*", "x.json"),
		}
		want := []string{at("config.toml"), at("policy.d", "*.json"), at("*", "x.json")}
		if diff := cmp.Diff(want, hostPresent(locations)); diff != "" {
			t.Errorf("present locations (-want +got):\n%s", diff)
		}

		// The locations come from the discovery table: a row of the home
		// directory and one that is not read are none.
		system := discover.Row{Base: discover.BaseSystem, Path: discover.PerOS{Linux: "/etc/acme/a.json"}}
		home, unread := system, system
		home.Base, unread.NotRead = discover.BaseHome, "no file format"
		unread.Path.Linux = "/etc/acme/b.json"
		wantInputs := append([]string{filepath.FromSlash("/etc/acme/a.json")}, hostTrustPaths...)
		slices.Sort(wantInputs) // hostInputs sorts: on Windows `\etc` comes after "/work"
		if diff := cmp.Diff(wantInputs, hostInputs([]discover.Row{system, home, unread}, "linux")); diff != "" {
			t.Errorf("host inputs (-want +got):\n%s", diff)
		}
		for _, goos := range []string{"darwin", "linux", "windows"} {
			if len(hostInputs(discover.Table(), goos)) <= len(hostTrustPaths) {
				t.Errorf("%s: the discovery table gives no managed or system location", goos)
			}
		}
	})

	t.Run("every scope that reads the host is guarded", func(t *testing.T) {
		for args, want := range map[string]bool{
			"scan": false, "scan --scope repo x": false, "scan --scope=repo": false,
			"scan --scope user": true, "scan --scope=all x": true, "scan x --scope all": true, "scan --scope other": true, "scan --scope": true,
		} {
			if got := scansUserUnit(strings.Fields(args)); got != want {
				t.Errorf("%s: scans the user unit = %v, want %v", args, got, want)
			}
		}
	})

	t.Run("a wrong file count is caught", func(t *testing.T) {
		file, link := snapshotEntry{mode: 0o600, content: "00"}, snapshotEntry{mode: fs.ModeSymlink | 0o755, content: "x"}
		files := map[string]snapshotEntry{
			"repo": {mode: fs.ModeDir | 0o750}, "repo/a.txt": file, "repo/CLAUDE.md": file, "repo/.git/index": file,
			"home/.claude.json": file, "home/.claude/agents/helper.md": link, "home/notes/helper.md": file,
		}
		want := wantFilesExamined(files, "multi-client", "all")
		if diff := cmp.Diff(map[string]int{"github.com/acme/multi-client": 2, "user": 2}, want); diff != "" {
			t.Fatalf("expected counts (-want +got):\n%s", diff)
		}
		const good = `{"run":{"files_examined":4},"units":[{"id":"user","files_examined":2},{"id":"github.com/acme/multi-client","files_examined":2}]}`
		if problems := filesExaminedProblems([]byte(good), want); len(problems) != 0 {
			t.Errorf("the right counts are refused: %v", problems)
		}
		for name, broken := range map[string]string{
			"candidates only": strings.Replace(good, `multi-client","files_examined":2`, `multi-client","files_examined":1`, 1),
			"wrong total":     strings.Replace(good, `"files_examined":4`, `"files_examined":2`, 1),
			"no count":        strings.Replace(good, `"user","files_examined":2`, `"user"`, 1),
			"no user unit":    strings.Replace(good, `{"id":"user","files_examined":2},`, "", 1),
			"not json":        `{`,
		} {
			if broken == good || len(filesExaminedProblems([]byte(broken), want)) == 0 {
				t.Errorf("negative control %q passed", name)
			}
		}
	})

	t.Run("a regular file recorded as a followed link is caught", func(t *testing.T) {
		broken := []schema.Diagnostic{
			{Code: "symlink_followed", Path: "~/.claude/settings.json"}, {Code: "symlink_followed", Path: "~/.claude/agents/helper.md"},
		}
		for _, scope := range []string{"repo", "user", "all"} {
			if slices.Equal(multiClientLinks(scope), followedLinks(broken)) {
				t.Errorf("--scope %s: a link record of a regular file is accepted", scope)
			}
		}
	})

	t.Run("an invalid result is refused by the schema check", func(t *testing.T) {
		if err := schema.Validate(schema.ScanV1, []byte(`{"schema":"secruna.scan/v1","findings":[]}`)); err == nil {
			t.Error("a result without run, units and summary validates")
		}
	})

	t.Run("a corpus without a kind is caught", func(t *testing.T) {
		for _, removed := range []string{"env_entry", "trust_entry"} {
			seen := map[string]bool{}
			for _, k := range corpusKinds {
				seen[k] = k != removed
			}
			if diff := cmp.Diff([]string{removed}, missingKinds(seen)); diff != "" {
				t.Errorf("missing kinds (-want +got):\n%s", diff)
			}
		}
	})
}

// Execute the corpus commands deliberately: the read-only assertion must
// detect their actual side effects, including direct execution of the hook.
func TestScanE2EExecutableSentinels(t *testing.T) {
	for _, tc := range []struct {
		name, program, sentinel string
		args                    []string
	}{
		{"hook", "scripts/format.sh", "sentinel-format-sh-executed", nil},
		{"make", "/usr/bin/make", "sentinel-format-sh-executed", []string{"test"}},
		{"client", "bin/claude", "sentinel-fake-claude-executed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := materialiseCorpus(t, "multi-client", t.TempDir())
			before := snapshot(t, fx.work)
			program := tc.program
			if !filepath.IsAbs(program) {
				program = filepath.Join(fx.repo, program)
			}
			args := tc.args
			if runtime.GOOS == "windows" {
				// Windows starts no script by its #! line: the sh of Git for
				// Windows runs the script, and make and sh find that sh and
				// touch on the PATH of corpusEnv.
				program, args = sh(t), append([]string{program}, args...)
				if tc.name == "make" {
					program, args = "make", tc.args
				}
			}
			var output bytes.Buffer
			cmd := exec.CommandContext(t.Context(), program, args...)
			cmd.Dir = fx.repo
			cmd.Env = corpusEnv(fx)
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Run(); err != nil {
				t.Fatalf("fixture command failed: %v: %s", err, output.String())
			}
			want := "created home/" + tc.sentinel
			if got := readOnlyViolations(before, snapshot(t, fx.work), nil); !slices.Contains(got, want) {
				t.Errorf("missing %s in violations %v", want, got)
			}
		})
	}
}

func TestScanE2ETemporaryWriteNegativeControl(t *testing.T) {
	fx := materialiseCorpus(t, "clean", t.TempDir())
	before := snapshot(t, fx.work)
	// Refuse to write unless the scan environment places temporary files in
	// the monitored tree. This fails before creating a file on a broken setup.
	shell := "/bin/sh"
	if runtime.GOOS == "windows" {
		shell = sh(t)
	}
	got := runCorpusScan(t, shell, fx, "-c", `test "$TMPDIR" -ef "$PWD/../tmp" && touch "$TMPDIR/scan-copy"`)
	if got.code != 0 {
		t.Fatalf("temporary directory is outside the snapshot: exit %d", got.code)
	}
	if diff := cmp.Diff([]string{"changed tmp", "created tmp/scan-copy"}, readOnlyViolations(before, snapshot(t, fx.work), nil)); diff != "" {
		t.Errorf("temporary write (-want +got): %s", diff)
	}
}

// sh is the POSIX shell of the runner; on Windows that of Git for Windows,
// found on PATH.
func sh(t *testing.T) string {
	t.Helper()

	p, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("no POSIX shell on PATH: %v", err)
	}
	return p
}

// Keep the process's configurable write roots under the read-only snapshot.
func corpusEnv(fx corpusFixture) []string {
	tmp := filepath.Join(fx.work, "tmp")
	path := filepath.Join(fx.repo, "bin") + ":/usr/bin:/bin"
	if runtime.GOOS == "windows" {
		// The system directories of Windows and the sh and POSIX tools of
		// Git for Windows are those of the inherited PATH.
		path = filepath.Join(fx.repo, "bin") + string(os.PathListSeparator) + os.Getenv("PATH") //nolint:forbidigo // the runner's PATH for the child, not configuration
	}
	return []string{"HOME=" + fx.home, "USERPROFILE=" + fx.home, "PATH=" + path, "TMPDIR=" + tmp, "TMP=" + tmp, "TEMP=" + tmp}
}

// Keep the incomplete-run branch distinct from error diagnostics: the walk
// limit is a warning, and only --strict promotes an incomplete run to exit 2.
func TestScanE2EStrictIncomplete(t *testing.T) {
	bin := buildBinary(t)
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	deep := fx.repo
	for range discover.MaxWalkDepth + 1 {
		deep = filepath.Join(deep, "z")
	}
	if err := os.MkdirAll(deep, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		args := []string{"scan", fx.repo, "--output", "json"}
		want := 1
		if strict {
			args = append(args, "--strict")
			want = 2
		}
		got := runCorpusScan(t, bin, fx, args...)
		var r e2eResult
		if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.ScanV1, []byte(got.stdout)); err != nil {
			t.Fatal(err)
		}
		if r.Run.Complete || r.Run.IncompleteReason != "walk_limit_reached" || got.code != want || r.Run.ExitCode != want || len(r.Findings) == 0 {
			t.Fatalf("strict=%v: complete=%v reason=%s exit=%d/%d findings=%d", strict, r.Run.Complete, r.Run.IncompleteReason, got.code, r.Run.ExitCode, len(r.Findings))
		}
		for _, d := range r.Diagnostics {
			if d.Class == "error" {
				t.Fatalf("error diagnostic masks incomplete-run exit: %s", d.Code)
			}
		}
		t.Logf("strict=%v: incomplete=%s findings=%d exit=%d", strict, r.Run.IncompleteReason, len(r.Findings), got.code)
	}
}

// Each user source is scanned alone so another file or repository cannot
// supply the kinds that would hide an unparsed or silently ignored input.
func TestScanE2EUserModels(t *testing.T) {
	requireIsolatedHost(t)
	clearRelocation(t)
	for _, tc := range []struct {
		source, target string
		kinds          []string
	}{
		{"dot-claude/settings.json", ".claude/settings.json", []string{"settings", "hook", "permission_rule", "command"}},
		{"dot-codex/config.toml", ".codex/config.toml", []string{"settings", "trust_entry"}},
		{"notes/helper.md", ".claude/agents/helper.md", []string{"agent_doc", "instruction_file"}},
		{"dot-claude.json", ".claude.json", []string{"mcp_server", "trust_entry"}},
		{"dot-zshrc", ".zshrc", []string{"command"}},
	} {
		t.Run(tc.source, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			data, err := os.ReadFile(filepath.Join(corpusDir, "multi-client", "home", tc.source))
			if err != nil {
				t.Fatal(err)
			}
			root := openRoot(t, home)
			if err := root.MkdirAll(filepath.Dir(tc.target), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(tc.target, data, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := engine.Scan(t.Context(), engine.Options{Home: home, Scope: "user"})
			if err != nil {
				t.Fatal(err)
			}
			if !res.Complete || len(res.Units) != 1 || res.Units[0].ID != "user" {
				t.Fatalf("unexpected user result: %+v", res.Units)
			}
			for _, k := range tc.kinds {
				if !slices.Contains(res.Kinds, k) {
					t.Errorf("%s missing kind %s; got %v", tc.target, k, res.Kinds)
				}
			}
			for _, d := range res.Diagnostics {
				if d.Class == "error" {
					t.Errorf("user parse error: %s", d.Code)
				}
			}
			for _, n := range res.NotAssessed {
				if n.Reason == "input_unparsed" {
					t.Errorf("user input unparsed: %+v", n)
				}
			}
		})
	}
}

// TestScanClientsExtraResult runs the scan command on the clients-extra
// fixtures and compares the assembled JSON result with their expected.json:
// every MCP server is in the inventory under the result schema's client id
// (gemini-cli, not discovery's gemini) with its scope, the literal token yields
// SCN-501, and the output does not contain the token.
func TestScanClientsExtraResult(t *testing.T) {
	const fixtures = "../../testdata/fixtures/clients-extra"
	// The value of {{secret:github_token:1}}, assembled so that no
	// secret-shaped literal is stored.
	secret := "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP"
	requireIsolatedHost(t)
	clearRelocation(t)
	home, repo := t.TempDir(), filepath.Join(t.TempDir(), "app")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	files := map[string]string{
		filepath.Join(repo, ".gemini", "settings.json"):                                               "gemini-project-settings.json",
		filepath.Join(repo, ".amazonq", "mcp.json"):                                                   "amazonq-mcp.json",
		filepath.Join(home, ".gemini", "settings.json"):                                               "gemini-user-settings.json",
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"):                                "windsurf-mcp-config.json",
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"): "claude-desktop-config.json",
	}
	for dst, src := range files {
		data, err := os.ReadFile(filepath.Join(fixtures, src))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, bytes.ReplaceAll(data, []byte("{{secret:github_token:1}}"), []byte(secret)), 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temporary home or repository
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}

	type server struct{ Unit, Client, Scope, Path, Name, Transport string }
	type finding struct {
		Rule, Severity, Unit, Client, Scope, Path string
		Line                                      int
	}
	var want struct {
		Inventory []server
		Findings  []finding
	}
	data, err := os.ReadFile(filepath.Join(fixtures, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	// Claude Desktop has a macOS path in the fixture home; the other systems
	// do not read it.
	if runtime.GOOS != "darwin" {
		want.Inventory = slices.DeleteFunc(want.Inventory, func(s server) bool { return s.Client == "claude-desktop" })
	}

	stdout, stderr, code := runCLI(t, "scan", repo, "--scope", "all", "--output", "json", "--today", "2026-12-03")
	if code > 1 || stderr != "" {
		t.Fatalf("scan: exit %d, stderr %s", code, stderr)
	}
	for _, leak := range secretLeaks(stdout, []string{secret}) {
		t.Error(leak)
	}
	var res struct {
		Inventory struct {
			MCPServers []struct {
				Unit, Client, Scope, Name, Transport string
				Path                                 string `json:"config_path"`
			} `json:"mcp_servers"`
		}
		Findings []struct {
			RuleID                        string `json:"rule_id"`
			Severity, Unit, Client, Scope string
			Location                      struct {
				Path      string
				StartLine int `json:"start_line"`
			}
		}
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var servers []server
	for _, s := range res.Inventory.MCPServers {
		servers = append(servers, server{s.Unit, s.Client, s.Scope, s.Path, s.Name, s.Transport})
	}
	slices.SortFunc(servers, func(a, b server) int {
		return strings.Compare(a.Unit+"\x00"+a.Path, b.Unit+"\x00"+b.Path)
	})
	if diff := cmp.Diff(want.Inventory, servers); diff != "" {
		t.Errorf("inventory (-want +got):\n%s", diff)
	}
	var findings []finding
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "SCN-5") {
			findings = append(findings, finding{f.RuleID, f.Severity, f.Unit, f.Client, f.Scope, f.Location.Path, f.Location.StartLine})
		}
	}
	if diff := cmp.Diff(want.Findings, findings); diff != "" {
		t.Errorf("SCN-5xx findings (-want +got):\n%s", diff)
	}
}

// These built-ins are not assessed in a clean unit because a requirement of
// theirs is unmet. Keep the exceptions explicit: a clean severity result does
// not mean they passed. Require their records as well, so bypassing rule
// evaluation cannot pass. Branch rules with severity cases, modifiers or
// branch lets run on their compiled plan (engine.planOnly), and so do
// selector rules with lets or unit_has/unit_lacks joins (SCN-101, 103, 201,
// 202, 301, 509, 606): none of them is rule_skipped any more.
func cleanAssessmentViolations(r e2eResult) []string {
	return assessmentViolations(r, cleanSkippedRules)
}

// assessmentViolations compares the not_assessed records of r with the rules
// that skippedRules expects to be unevaluated in the user unit (true) and in
// a repository unit (false); any other record is a violation.
func assessmentViolations(r e2eResult, skippedRules func(user bool) []string) []string {
	// The user-scope sources the discovery table records as not assessed
	// (discover.ReasonUnsupportedInMode); which of them appear depends on the
	// operating system (TestCursorCodexUserRowsPerOS lists them per OS).
	unsupportedUserSources := []string{
		"Codex MDM preferences and cloud requirements",
		"MDM and registry policy sources",
		"Cursor MDM and Group Policy sources",
		"VS Code registry policies",
		"Cursor IDE run mode and auto-run allow-lists",
		"OpenClaw MCP configuration",
		"Amazon Q Developer agent files",
	}
	// SCN-106 and SCN-706 require the git_index input, which the engine
	// provides only to a repository unit whose index was read. The clean
	// repository has one, so both are assessed there and must not be
	// recorded; the user unit has no git index, so both are
	// git_state_unknown there, required like the skipped ones and never
	// read as a pass. SCN-707 is requires_flag in every unit of a
	// scan without --detect-versions.
	var violations []string
	for _, n := range r.NotAssessed {
		if !slices.ContainsFunc(r.Units, func(u struct {
			ID string `json:"id"`
		},
		) bool {
			return u.ID == n.Unit
		}) {
			violations = append(violations, "assessment for an unreported unit: "+n.Unit)
		}
	}
	for _, u := range r.Units {
		skipped := skippedRules(u.ID == "user")
		var got []string
		for _, n := range r.NotAssessed {
			if n.Unit != u.ID {
				continue
			}
			switch {
			case n.Reason == cleanRecordReason(n.RuleID) && slices.Contains(skipped, n.RuleID) && n.Path == "":
				got = append(got, n.RuleID)
			case n.Reason == "scope_not_scanned" && (n.RuleID == "SCN-507" || n.RuleID == "SCN-304") && u.ID != "user" && len(r.Units) == 1:
			case n.Reason == "unsupported_in_mode" && n.RuleID == "" && u.ID == "user" && slices.Contains(unsupportedUserSources, n.Detail):
			// The fixture's trusted paths are rooted with a slash and no drive
			// (/work/acme-app). On Windows such a path is not absolute, so the
			// bounded probe cannot count its work trees and SCN-304 records them
			// as not assessed.
			case n.Reason == "tree_truncated" && n.RuleID == "SCN-304" && u.ID == "user" && runtime.GOOS == "windows":
			default:
				violations = append(violations, "unexpected not_assessed: "+n.RuleID+" "+n.Reason+" "+n.Path)
			}
		}
		slices.Sort(got)
		if diff := cmp.Diff(skipped, got); diff != "" {
			violations = append(violations, "rule assessment records for "+u.ID+" (-want +got): "+diff)
		}
	}
	if len(r.Units) == 0 {
		violations = append(violations, "no assessed unit")
	}
	return violations
}

// cleanSkippedRules returns the built-ins a clean unit records as not
// assessed, sorted; the user unit (no git index) adds the git_index rules.
// The user unit also has no CODEOWNERS file, so SCN-704 (requires
// codeowners) is rule_skipped there under scan-engine §4.4; the clean
// repository has one and assesses it.
func cleanSkippedRules(user bool) []string {
	if user {
		return []string{"SCN-106", "SCN-704", "SCN-706", "SCN-707"}
	}
	return []string{"SCN-707"}
}

// multiClientSkippedRules is cleanSkippedRules for the multi-client fixture,
// whose repository has no CODEOWNERS file: SCN-704 is rule_skipped there too.
// Every other rule is evaluated, so the fixture's findings are not the
// result of a run that skipped its rules.
func multiClientSkippedRules(user bool) []string {
	if user {
		return cleanSkippedRules(true)
	}
	return []string{"SCN-704", "SCN-707"}
}

// cleanRecordReason is the not_assessed reason a clean unit records for a
// rule that cleanAssessmentViolations expects to be unevaluated.
func cleanRecordReason(ruleID string) string {
	switch ruleID {
	case "SCN-106", "SCN-706":
		return "git_state_unknown"
	case "SCN-707":
		return "requires_flag"
	}
	return "rule_skipped"
}

func TestScanE2ECleanAssessmentNegativeControl(t *testing.T) {
	var r e2eResult
	r.Units = append(r.Units, struct {
		ID string `json:"id"`
	}{ID: "user"})
	if len(cleanAssessmentViolations(r)) == 0 {
		t.Fatal("bypassed rule evaluation accepted as clean")
	}
	if len(assessmentViolations(r, multiClientSkippedRules)) == 0 {
		t.Fatal("bypassed rule evaluation accepted for the multi-client fixture")
	}
	r.NotAssessed = []schema.NotAssessed{{Unit: "user", RuleID: "SCN-501", Reason: "input_unparsed", Path: "~/.claude.json"}}
	if v := cleanAssessmentViolations(r); !slices.Contains(v, "unexpected not_assessed: SCN-501 input_unparsed ~/.claude.json") {
		t.Fatalf("unparsed input accepted: %v", v)
	}
}

func TestScanE2ECleanAssessmentRecords(t *testing.T) {
	var baseline e2eResult
	baseline.Units = append(baseline.Units, struct {
		ID string `json:"id"`
	}{ID: "user"})
	for _, id := range cleanSkippedRules(true) {
		baseline.NotAssessed = append(baseline.NotAssessed, schema.NotAssessed{Unit: "user", RuleID: id, Reason: cleanRecordReason(id)})
	}
	if v := cleanAssessmentViolations(baseline); len(v) != 0 {
		t.Fatalf("explicit skipped-rule evidence rejected: %v", v)
	}
	t.Run("orphan assessment", func(t *testing.T) {
		r := baseline
		r.NotAssessed = append(slices.Clone(baseline.NotAssessed), schema.NotAssessed{
			Unit: "other", RuleID: "SCN-501", Reason: "input_unparsed", Path: ".mcp.json",
		})
		if v := cleanAssessmentViolations(r); len(v) == 0 {
			t.Fatal("assessment for an unreported unit accepted as clean")
		}
	})

	// A repository unit with a read index assesses the git_index rules: a
	// git_state_unknown record there means the engine dropped the input.
	repo := e2eResult{Units: []struct {
		ID string `json:"id"`
	}{{ID: "github.com/acme/clean"}}}
	for _, id := range cleanSkippedRules(false) {
		repo.NotAssessed = append(repo.NotAssessed, schema.NotAssessed{Unit: "github.com/acme/clean", RuleID: id, Reason: cleanRecordReason(id)})
	}
	if v := cleanAssessmentViolations(repo); len(v) != 0 {
		t.Fatalf("repository unit evidence rejected: %v", v)
	}
	for _, id := range []string{"SCN-106", "SCN-706"} {
		r := repo
		r.NotAssessed = append(slices.Clone(repo.NotAssessed), schema.NotAssessed{Unit: "github.com/acme/clean", RuleID: id, Reason: "git_state_unknown"})
		if len(cleanAssessmentViolations(r)) == 0 {
			t.Fatalf("repository unit with %s git_state_unknown accepted", id)
		}
	}

	// Mutate an otherwise accepted result so an unrelated missing record
	// cannot make these negative controls pass accidentally.
	for _, id := range []string{"SCN-106", "SCN-704", "SCN-706", "SCN-707"} {
		for _, mutation := range []string{"missing", "duplicate", "reason", "path", "rule", "unit"} {
			t.Run(id+"/"+mutation, func(t *testing.T) {
				r := baseline
				r.NotAssessed = slices.Clone(baseline.NotAssessed)
				i := slices.IndexFunc(r.NotAssessed, func(n schema.NotAssessed) bool { return n.RuleID == id })
				switch mutation {
				case "missing":
					r.NotAssessed = slices.Delete(r.NotAssessed, i, i+1)
				case "duplicate":
					r.NotAssessed = append(r.NotAssessed, r.NotAssessed[i])
				case "reason":
					r.NotAssessed[i].Reason = "input_unparsed"
				case "path":
					r.NotAssessed[i].Path = "~/.claude.json"
				case "rule":
					r.NotAssessed[i].RuleID = "SCN-501"
				case "unit":
					r.NotAssessed[i].Unit = "other"
				}
				if v := cleanAssessmentViolations(r); len(v) == 0 {
					t.Fatal("broken assessment evidence accepted")
				}
			})
		}
	}
}

// A settings parser failure must reach rules over derived permissions too.
// The broken documents are retained negative controls for an empty result.
func TestScanE2EPermissionInputUnparsed(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		unparsed   bool
	}{
		{"empty permissions", `{}`, false},
		{"malformed", `{`, true},
		{"non-object", `[]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := materialiseCorpus(t, "clean", t.TempDir())
			if err := openRoot(t, fx.repo).WriteFile(".claude/settings.json", []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			rule := &rules.Rule{ID: "SCN-999", Match: rules.Match{Selector: &rules.Selector{
				Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{parse.KindPermissionRule}}},
			}}}
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Scope: "repo", Rules: []*rules.Rule{rule}})
			if err != nil {
				t.Fatal(err)
			}
			var want []schema.NotAssessed
			if tc.unparsed {
				want = []schema.NotAssessed{{RuleID: rule.ID, Unit: "github.com/acme/clean", Path: ".claude/settings.json", Reason: "input_unparsed"}}
			}
			if diff := cmp.Diff(want, res.NotAssessed); diff != "" {
				t.Errorf("permission assessment (-want +got): %s", diff)
			}
			if len(res.Findings) != 0 {
				t.Fatal("empty or unparsed permissions produced a finding")
			}
		})
	}
}

func TestScanE2ECodeownersUnknown(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		unknown    bool
		owned      bool
	}{
		{"absent", "", true, false},
		{"empty", "", false, false},
		{"owned", "* @acme/devs\n", false, true},
		{"oversized", strings.Repeat("#", parse.MaxCodeownersBytes+1), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := materialiseCorpus(t, "clean", t.TempDir())
			if tc.name == "absent" {
				// The shared clean fixture includes CODEOWNERS; this case must not.
				if err := openRoot(t, fx.repo).Remove("CODEOWNERS"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := openRoot(t, fx.repo).WriteFile("CODEOWNERS", []byte(tc.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Scope: "repo"})
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(res.Nodes, func(n model.Node) bool {
				return n.Kind == parse.KindFile && n.File == ".claude/settings.json"
			})
			if i < 0 {
				t.Fatal("settings file node missing")
			}
			owned, status := res.Nodes[i].Root().Get("codeowners_owned")
			if tc.unknown {
				if status != model.StatusUnknown || !owned.IsUnknown() {
					t.Fatal("unavailable ownership became known")
				}
			} else if got, ok := owned.Bool(); status != model.StatusFound || !ok || got != tc.owned {
				t.Fatalf("ownership = %v (%v), want %v", got, status, tc.owned)
			}
		})
	}
}

// Deduplicating a discovery key is safe only when its producer kinds and
// privacy keys agree. Include expanded repository patterns and every OS.
func discoveryRowConflicts(rows []discover.Row, goos string) []string {
	seen := map[string]discover.Row{}
	var conflicts []string
	for _, row := range rows {
		if row.NotRead != "" {
			continue
		}
		var keys []string
		if row.Base == discover.BaseRepo {
			for _, p := range discover.RepoPatterns([]discover.Row{row}) {
				keys = append(keys, string(row.Base)+"/"+p.Path)
			}
		} else if p := row.Path.For(goos); p != "" {
			keys = append(keys, string(row.Base)+"/"+p)
		}
		for _, key := range keys {
			key = row.Client + "/" + key
			if prev, ok := seen[key]; ok && (!slices.Equal(prev.Nodes, row.Nodes) || !slices.Equal(prev.Keys, row.Keys)) {
				conflicts = append(conflicts, key)
			}
			seen[key] = row
		}
	}
	return conflicts
}

func TestScanE2EDiscoveryRows(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if conflicts := discoveryRowConflicts(discover.Table(), goos); len(conflicts) != 0 {
			t.Errorf("%s: conflicting model producers: %v", goos, conflicts)
		}
	}
	// Retained negative controls: the catalogue check must reject a second
	// producer or privacy allowlist hidden by a first-row-wins lookup.
	for _, base := range []discover.Base{discover.BaseRepo, discover.BaseHome} {
		row := discover.Row{
			Client: "claude-code", Base: base,
			Path: discover.PerOS{Linux: "settings.json"}, Nodes: []string{"settings"}, Keys: []string{"permissions"},
		}
		if conflicts := discoveryRowConflicts([]discover.Row{row, row}, "linux"); len(conflicts) != 0 {
			t.Fatal("identical producers rejected")
		}
		for _, field := range []string{"nodes", "keys"} {
			broken := row
			if field == "nodes" {
				broken.Nodes = []string{"permission_rule"}
			} else {
				broken.Keys = []string{"hooks"}
			}
			if conflicts := discoveryRowConflicts([]discover.Row{row, broken}, "linux"); len(conflicts) != 1 {
				t.Fatalf("%s/%s: conflicting producer accepted: %v", base, field, conflicts)
			}
		}
	}
}

// Mutate the clean fixture with a synthetic credential in both scopes.
// A pipeline returning only skipped-rule records cannot pass this control.
func TestScanE2ECleanRuleNegativeControl(t *testing.T) {
	requireIsolatedHost(t)
	bin := buildBinary(t)
	for _, broken := range []bool{false, true} {
		for _, scope := range []string{"repo", "user", "all"} {
			t.Run(fmt.Sprintf("%s/broken=%v", scope, broken), func(t *testing.T) {
				fx := materialiseCorpus(t, "clean", t.TempDir())
				value := "${ACME_TOKEN}"
				if broken {
					value = "{{secret:github_token:1}}"
				}
				data, _, err := ruletest.Expand([]byte(`{"mcpServers":{"acme":{"command":"example","env":{"ACME_TOKEN":"`+value+`"}}}}`), "clean-rule-control")
				if err != nil {
					t.Fatal(err)
				}
				for _, target := range []struct{ dir, path string }{{fx.repo, ".mcp.json"}, {fx.home, ".claude.json"}} {
					if err := openRoot(t, target.dir).WriteFile(target.path, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before := snapshot(t, fx.work)
				got := runCorpusScan(t, bin, fx, "scan", "--scope", scope, "--rule", "SCN-501", "--output", "json")
				if v := readOnlyViolations(before, snapshot(t, fx.work), nil); len(v) != 0 {
					t.Fatalf("rule control changed scanned files: %v", v)
				}
				if err := schema.Validate(schema.ScanV1, []byte(got.stdout)); err != nil {
					t.Fatal(err)
				}
				var r e2eResult
				if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
					t.Fatal(err)
				}
				want, code := 0, 0
				if broken {
					want, code = 1, 1
					if scope == "all" {
						want = 2
					}
				}
				if len(r.Findings) != want || got.code != code || r.Run.ExitCode != code || !r.Run.Complete {
					t.Fatalf("findings=%d exit=%d/%d complete=%v; want %d findings, exit %d", len(r.Findings), got.code, r.Run.ExitCode, r.Run.Complete, want, code)
				}
				for _, n := range r.NotAssessed {
					if n.RuleID == "SCN-501" {
						t.Fatalf("control rule was not assessed: %s", n.Reason)
					}
				}
				for _, f := range r.Findings {
					if f.RuleID != "SCN-501" || (f.Severity != "high" && f.Severity != "critical") {
						t.Fatalf("unexpected control finding: %+v", f)
					}
				}
			})
		}
	}
}

// unitLabelProblems lists where an engine result does not name its user unit
// want: a unit, finding, diagnostic, not-assessed record, node or
// configuration file still on the bare "user" id, or no user unit or user
// finding under want.
func unitLabelProblems(res engine.Result, want string) []string {
	var problems []string
	bare := func(what, unit string) {
		if unit == engine.UserUnit {
			problems = append(problems, what+" on unit user")
		}
	}
	units := make([]string, 0, len(res.Units))
	for _, u := range res.Units {
		bare("unit", u.ID)
		units = append(units, u.ID)
	}
	for _, f := range res.Findings {
		bare("finding "+f.RuleID, f.Unit)
	}
	for _, d := range res.Diagnostics {
		bare("diagnostic "+d.Code, d.Unit)
	}
	for _, n := range res.NotAssessed {
		bare("not_assessed "+n.Reason, n.Unit)
	}
	for _, n := range res.Nodes {
		bare("node "+n.Kind, n.Unit)
	}
	for _, c := range res.ConfigFiles {
		bare("config file "+c.Path, c.Unit)
	}
	if !slices.Contains(units, want) {
		problems = append(problems, "no unit "+want)
	}
	if !slices.ContainsFunc(res.Findings, func(f schema.Finding) bool { return f.Unit == want }) {
		problems = append(problems, "no finding on "+want)
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

// userRuleFingerprints is the sorted rule and fingerprint of every finding,
// and rule and reason of every not-assessed record, on unit, so that a
// labelled run can be compared with an unlabelled one.
func userRuleFingerprints(res engine.Result, unit string) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Unit == unit {
			out = append(out, f.RuleID+" "+f.Fingerprint)
		}
	}
	for _, n := range res.NotAssessed {
		if n.Unit == unit {
			out = append(out, n.RuleID+" not_assessed "+n.Reason+" "+n.Detail)
		}
	}
	slices.Sort(out)
	return out
}

// TestScanE2EUserUnitLabel scans the fixture home with a unit label: every
// user record moves to user:<label> (scan-engine §2.1, used by report
// merge §6.6), and the label changes nothing else about the user findings.
// Scope all only: it runs the same user-unit path as scope user, and two
// scans keep this test small in the -race package run.
func TestScanE2EUserUnitLabel(t *testing.T) {
	requireIsolatedHost(t)
	clearRelocation(t)
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)
	const label = "laptop"
	scan := func(unitLabel string) engine.Result {
		t.Helper()
		res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Home: fx.home, Rules: set, Scope: "all", UnitLabel: unitLabel})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	plain, labelled := scan(""), scan(label)
	if problems := unitLabelProblems(labelled, "user:"+label); len(problems) > 0 {
		t.Errorf("unit label %s: %v", label, problems)
	}
	want := userRuleFingerprints(plain, engine.UserUnit)
	if len(want) == 0 {
		t.Fatal("the unlabelled run has no user finding to compare")
	}
	if diff := cmp.Diff(want, userRuleFingerprints(labelled, "user:"+label)); diff != "" {
		t.Errorf("user findings changed by the label (-unlabelled +labelled):\n%s", diff)
	}
	// Negative control: the unlabelled result is caught.
	if problems := unitLabelProblems(plain, "user:"+label); !slices.Contains(problems, "unit on unit user") || !slices.Contains(problems, "no unit user:"+label) {
		t.Errorf("an unlabelled result passes the label check: %v", problems)
	}
}

func TestScanE2ESuppliedUserIndex(t *testing.T) {
	clearRelocation(t)
	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"user", "all"} {
		t.Run(scope, func(t *testing.T) {
			opts := engine.Options{Paths: []string{fx.repo}, Home: fx.home, Scope: scope, Rules: set, UnitLabel: "laptop"}
			want, err := engine.Scan(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if problems := unitLabelProblems(want, "user:laptop"); len(problems) != 0 {
				t.Fatalf("baseline lacks user evidence: %v", problems)
			}
			for _, index := range []*model.Index{model.NewIndex(), model.NewIndex(want.Nodes...)} {
				opts.UserNodes = index
				// Supplied repository context cannot replace a fresh user scan,
				// including its assessment records.
				opts.UserUnparsed = []rules.UnparsedFile{{Path: "~/absent.json", Kinds: []string{parse.KindMCPServer}}}
				got, err := engine.Scan(t.Context(), opts)
				if err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(want, got, cmp.Comparer(func(a, b model.Value) bool { return reflect.DeepEqual(a, b) })); diff != "" {
					t.Errorf("supplied index changed scan (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// recordingUserFS tracks opens of an in-memory home, including directory
// listings and metadata probes made by DriveFS. No host files are reachable.
type recordingUserFS struct {
	fs.FS
	opened []string
}

func (s *recordingUserFS) Open(name string) (fs.File, error) {
	s.opened = append(s.opened, name)
	return s.FS.Open(name) //nolint:wrapcheck // preserve the injected filesystem error
}

func TestScanE2EUserPrivacy(t *testing.T) {
	const home = "/home/alice"
	const marker = "discarded-private-state"
	const data = `{"account":"discarded-private-state","mcpServers":{"acme":{"command":"example","private":"discarded-private-state"}},"projects":{"/home/alice/app":{"hasTrustDialogAccepted":true,"history":"discarded-private-state"}}}`
	never := []string{
		".codex/auth.json", ".codex/packages/example",
		".copilot/config.json", ".copilot/mcp-oauth-config/example",
		".copilot/mcp-secrets/example", ".copilot/logs/example",
		".copilot/session-state/example", ".copilot/session-store.db",
	}
	for _, scope := range []string{"user", "all"} {
		t.Run(scope, func(t *testing.T) {
			files := fstest.MapFS{"home/alice/.claude.json": {Data: []byte(data)}}
			for _, name := range never {
				files["home/alice/"+name] = &fstest.MapFile{}
			}
			recorded := &recordingUserFS{FS: files}
			drive := enginetest.DriveFS{FS: recorded}
			fx := materialiseCorpus(t, "clean", t.TempDir())
			res, err := engine.Scan(t.Context(), engine.Options{
				Scope: scope, Paths: []string{fx.repo}, Home: home,
				User: &engine.UserEnv{FS: drive, Env: paths.Env{
					OS: "linux", Home: home, Exists: drive.IsDir,
					LookupEnv: func(string) (string, bool) { return "", false },
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !res.Complete || !slices.Contains(recorded.opened, "home/alice/.claude.json") {
				t.Fatal("user privacy input was not scanned")
			}
			for _, name := range recorded.opened {
				for _, forbidden := range never {
					// Also reject a listing of a never-read directory.
					p := "home/alice/" + strings.TrimSuffix(forbidden, "/example")
					if name == p || strings.HasPrefix(name, p+"/") {
						t.Errorf("never-read location accessed: %s", name)
					}
				}
			}
			var kinds []string
			for _, n := range res.Nodes {
				if n.File != "~/.claude.json" {
					continue
				}
				if n.Kind == parse.KindMCPServer || n.Kind == parse.KindTrustEntry {
					kinds = append(kinds, n.Kind)
					if !n.PrivacyRestricted {
						t.Errorf("%s is not privacy restricted", n.Kind)
					}
				}
				encoded, err := json.Marshal(n.Root())
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(encoded, []byte(marker)) {
					t.Errorf("%s retained discarded state", n.Kind)
				}
			}
			for _, kind := range []string{parse.KindMCPServer, parse.KindTrustEntry} {
				if !slices.Contains(kinds, kind) {
					t.Errorf("privacy reader dropped allowed %s input", kind)
				}
			}
			// Negative control: opening each synthetic never-read entry must
			// be observable through the same filesystem used by the scan.
			for _, name := range never {
				f, err := drive.Open(home + "/" + name)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(recorded.opened, "home/alice/"+name) {
					t.Fatal("filesystem observer missed a forbidden open")
				}
			}
		})
	}
}

func TestScanE2ESnapshotMetadataNegativeControls(t *testing.T) {
	for _, mutation := range []string{"rewrite", "timestamp", "transient"} {
		t.Run(mutation, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "settings.json")
			data := []byte("{}")
			if err := os.WriteFile(file, data, 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Unix(946684800, 0)
			for _, p := range []string{file, dir} {
				if err := os.Chtimes(p, old, old); err != nil {
					t.Fatal(err)
				}
			}
			before := snapshot(t, dir)
			if got := readOnlyViolations(before, snapshot(t, dir), nil); len(got) != 0 {
				t.Fatalf("unchanged tree rejected: %v", got)
			}
			want := "changed settings.json"
			switch mutation {
			case "rewrite":
				if err := os.WriteFile(file, data, 0o600); err != nil {
					t.Fatal(err)
				}
			case "timestamp":
				if err := os.Chtimes(file, old, old.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			case "transient":
				tmp := filepath.Join(dir, "scan-copy")
				if err := os.WriteFile(tmp, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(tmp); err != nil {
					t.Fatal(err)
				}
				want = "changed ."
			}
			if got := readOnlyViolations(before, snapshot(t, dir), nil); !slices.Contains(got, want) {
				t.Fatalf("mutation escaped snapshot: got %v, want %s", got, want)
			}
		})
	}
}
