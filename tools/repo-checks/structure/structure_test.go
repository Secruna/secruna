// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	repositoryRoot = "../../.."
	root           = "github.com/secruna/secruna/"
	b              = root + "pkg/b -> "
)

// TestMain checks that the structure tests leave every file of the work tree byte-identical.
// A snapshot that cannot be taken fails the run as well; the guard never passes on a tree it did not read.
func TestMain(m *testing.M) {
	if err := downloadModules(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "structure tests: %v\n", err)
		os.Exit(kit.ExitCannotRun)
	}

	before, err := snapshot(repositoryRoot)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "structure tests: no snapshot of the work tree before the tests: %v\n", err)
		os.Exit(kit.ExitCannotRun)
	}

	code := m.Run()

	if after, err := snapshot(repositoryRoot); err != nil || after != before {
		_, _ = fmt.Fprintf(os.Stderr, "structure tests: the work tree changed during the tests (%v):\nbefore: %s\nafter:  %s\n",
			err, before, after)

		code = kit.ExitViolation
	}

	os.Exit(code)
}

// downloadModules fetches the dependencies of the module into the module cache, as make lint-repo does before the
// check, because the check loads the repository with GOPROXY=off. Compiling this test fetches only what the
// structure package imports; without this step the tests on the repository depend on whatever else ran first
// With a filled cache nothing is fetched. It writes only to GOMODCACHE. GOWORK=off: the check loads the
// module without a workspace, and so does this step.
func downloadModules() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "go", "mod", "download")
	cmd.Dir, cmd.Env = repositoryRoot, append(os.Environ(), "GOWORK=off")

	if out, err := cmd.CombinedOutput(); err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")

		return fmt.Errorf("go mod download: %w: %s", err, strings.Join(lines[max(0, len(lines)-20):], "\n"))
	}

	return nil
}

// snapshot hashes the path, type, mode and content of every file under root, ignored files too, except the
// directories .cache/ and .git/ at the top, which the go command and git write to. A listing or read error, or a
// tree with no file, is an error and not an empty hash.
func snapshot(root string) (string, error) {
	tree, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}

	defer func() { _ = tree.Close() }()

	return hashTree(tree.FS())
}

// hashTree is snapshot on the file system tree: each directory counts by its path and mode, each symbolic link by
// its target, each regular file by its content, and anything else (a FIFO, a socket, a device) by its path and
// mode only, so that the guard never blocks reading it.
func hashTree(tree fs.FS) (string, error) {
	sum, files := sha256.New(), 0

	err := fs.WalkDir(tree, ".", func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case path == ".cache" || path == ".git": // .git is a file in a linked work tree
			if entry.IsDir() {
				return fs.SkipDir
			}

			return nil
		case entry.IsDir():
			info, err := entry.Info()
			if err == nil {
				_, _ = fmt.Fprintf(sum, "%q %v\n", path, info.Mode())
			}

			return err
		}

		info, err := entry.Info()

		var data []byte

		switch {
		case err != nil:
		case entry.Type()&fs.ModeSymlink != 0:
			var target string

			target, err = fs.ReadLink(tree, path)
			data = []byte(target)
		case !entry.Type().IsRegular(): // a FIFO, socket or device: by its mode only, never opened
		default:
			data, err = fs.ReadFile(tree, path)
		}

		if err != nil {
			return err
		}

		files++
		_, _ = fmt.Fprintf(sum, "%q %v %x\n", path, info.Mode(), sha256.Sum256(data))

		return nil
	})
	if err == nil && files == 0 {
		err = errors.New("no file under the root: the snapshot would hash nothing")
	}

	return fmt.Sprintf("%x, %d files", sum.Sum(nil), files), err
}

// The guard of TestMain, and its own negative control: it fails on a tree that cannot be listed or holds no file,
// sees a new, an edited and a re-moded file, ignored ones too, and ignores only .cache/ and .git/ at the top.
func TestSnapshotGuardSeesEveryFileAndFailsOnNothingToHash(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	write := func(name, content string, mode os.FileMode) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content), 0o600),
			os.Chmod(path, mode)); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := snapshot(dir); err == nil {
		t.Error("an empty tree: no error, want one, as the guard hashed nothing")
	}

	write(".cache/go-build/x", "x", 0o600)
	write(".git/index", "x", 0o600)

	if _, err := snapshot(dir); err == nil {
		t.Error("a tree with files only under .cache/ and .git/: no error, want one")
	}

	if _, err := snapshot(filepath.Join(dir, "absent")); err == nil {
		t.Error("a root that does not exist: no error, want one")
	}

	write(".gitignore", "/ignored/\n", 0o600)

	base, err := snapshot(dir)
	if err != nil {
		t.Fatal(err)
	}

	write(".cache/go-build/y", "y", 0o600)
	write(".git/index", "y", 0o600)

	if got, err := snapshot(dir); err != nil || got != base {
		t.Errorf("a write under .cache/ or .git/ changed the snapshot: %s, want %s (%v)", got, base, err)
	}

	for _, change := range []struct{ name, file, content string }{
		{"an ignored new file", "ignored/x", "x"},
		{"an edited file", ".gitignore", "/other/\n"},
		{"a nested .cache is not skipped", "pkg/.cache/x", "x"},
	} {
		before, _ := snapshot(dir)
		write(change.file, change.content, 0o600)

		if after, err := snapshot(dir); err != nil || after == before {
			t.Errorf("%s: the snapshot did not change (%v)", change.name, err)
		}
	}

	before, _ := snapshot(dir)
	write("ignored/x", "x", 0o700)

	if after, err := snapshot(dir); err != nil || after == before {
		t.Errorf("a changed mode: the snapshot did not change (%v)", err)
	}

	// A test that leaves an empty directory behind changes the work tree as well.
	before, _ = snapshot(dir)
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}

	if after, err := snapshot(dir); err != nil || after == before {
		t.Errorf("a new empty directory: the snapshot did not change (%v)", err)
	}

	// So does a test that changes the permissions of a directory. Windows keeps no such bits.
	before, _ = snapshot(dir)
	if err := os.Chmod(filepath.Join(dir, "empty"), 0o500); err != nil {
		t.Fatal(err)
	}

	if after, err := snapshot(dir); err != nil || after == before && runtime.GOOS != "windows" {
		t.Errorf("a changed directory mode: the snapshot did not change (%v)", err)
	}

	// Injected faults, the same on every platform and for every user, root included: a
	// directory that cannot be listed and a file that cannot be read fail the snapshot instead of being skipped. A
	// FIFO counts by its mode and is never opened, so the guard cannot block on it.
	tree := fstest.MapFS{"a/file": {Data: []byte("x")}, "locked/file": {Data: []byte("y")}, "fifo": {Mode: fs.ModeNamedPipe}}

	for _, fail := range []string{"locked", "a/file"} {
		if _, err := hashTree(faultFS{tree, fail}); !errors.Is(err, errInjected) {
			t.Errorf("%s cannot be listed or read: error %v, want the injected fault", fail, err)
		}
	}

	if got, err := hashTree(faultFS{tree, "fifo"}); err != nil || !strings.HasSuffix(got, ", 3 files") {
		t.Errorf("a FIFO: %s (%v), want it counted by its mode and never opened", got, err)
	}

	if _, err := hashTree(fstest.MapFS{"empty": {Mode: fs.ModeDir}}); err == nil {
		t.Error("a tree of directories only: no error, want one, as the guard hashed no file")
	}
}

// errInjected is the fault that faultFS injects.
var errInjected = errors.New("injected fault")

// faultFS is a file system on which listing or opening the path fail fails: the injected fault of the guard's
// negative control.
type faultFS struct {
	fstest.MapFS

	fail string
}

func (f faultFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == f.fail {
		return nil, errInjected
	}

	return f.MapFS.ReadDir(name)
}

func (f faultFS) Open(name string) (fs.File, error) {
	if name == f.fail {
		return nil, errInjected
	}

	return f.MapFS.Open(name)
}

func (f faultFS) ReadFile(name string) ([]byte, error) {
	if name == f.fail {
		return nil, errInjected
	}

	return f.MapFS.ReadFile(name)
}

// gitIn runs git in dir without the variables that would point it at another repository or index (a test run
// from a git hook inherits them), so that a fixture never touches the repository.
func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(v string) bool {
		return strings.HasPrefix(v, "GIT_DIR=") || strings.HasPrefix(v, "GIT_INDEX_FILE=") || strings.HasPrefix(v, "GIT_WORK_TREE=")
	})

	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// fixture unpacks testdata/base.txtar and then the overlay testdata/<name>.txtar into a new git work tree, every
// file added to the index. An entry with no content removes the file of the base.
func fixture(t *testing.T, name string) string {
	t.Helper()

	dir := t.TempDir()

	tree, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = tree.Close() })

	for _, archive := range []string{"base", name} {
		data, err := os.ReadFile(filepath.Join("testdata", archive+".txtar"))
		if err != nil {
			t.Fatal(err)
		}

		// The text before the first entry is a comment. A CRLF checkout must not turn an empty entry into "\r".
		_, body, _ := strings.Cut("\n"+strings.ReplaceAll(string(data), "\r\n", "\n"), "\n-- ")
		for entry := range strings.SplitSeq(body, "\n-- ") {
			file, content, _ := strings.Cut(entry, " --")
			path := filepath.FromSlash(file)

			if content = strings.Trim(content, "\n"); content == "" {
				err = tree.Remove(path)
			} else {
				err = errors.Join(tree.MkdirAll(filepath.Dir(path), 0o750), tree.WriteFile(path, []byte(content+"\n"), 0o600))
			}

			if err != nil {
				t.Fatalf("%s.txtar: %v", archive, err)
			}
		}
	}

	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "add", "-A")

	return dir
}

// check runs the check on dir with a generator that changes nothing (on the repository the rule tests
// never run the real make gen) and returns its exit code and its output, stdout before stderr.
func check(t *testing.T, dir string) (int, string) {
	t.Helper()

	return checkWith(t, dir, unchanged)
}

// checkWith runs the check with the generator regenerate; nil makes R10 exit 2 where generated files exist.
func checkWith(t *testing.T, dir string, regenerate Regenerator) (int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := Run(t.Context(), dir, regenerate, &stdout, &stderr)

	return code, stdout.String() + stderr.String()
}

// unchanged stands in for make gen: it changes nothing, so every generated file is reported unchanged.
func unchanged(context.Context, string, string) error { return nil }

// writes stands in for make gen on a fixture: it writes content to name in the copy, or deletes name.
func writes(name, content string) Regenerator {
	return func(_ context.Context, _, dir string) error {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if content == "" {
			return os.Remove(path)
		}

		return os.WriteFile(path, []byte(content), 0o600)
	}
}

func hasLine(out, prefix string) bool { return strings.Contains("\n"+out, "\n"+prefix) }

// passed reports whether the rule holds; for R10 a tree without any generated file holds as well.
func passed(out, rule string) bool {
	return hasLine(out, rule+": ok, ") || rule == "R10" && hasLine(out, "R10: no generated files yet")
}

// registered lists the rules that the check registers, in the order of its output.
func registered() []string {
	return []string{"R1", "R3", "R4", "R5", "SEC-36", "R10", "SEC-7", "SEC-19"}
}

// anyRule reports whether the output has a result line of a registered rule.
func anyRule(out string) bool {
	return slices.ContainsFunc(registered(), func(r string) bool { return hasLine(out, r+": ") })
}

// testRule asserts that the rule holds on the repository and on the clean base fixture, and that each negative
// control violates exactly this rule, naming the import chain.
func testRule(t *testing.T, rule string, controls map[string]string) {
	t.Helper()
	t.Parallel()

	for _, dir := range []string{repositoryRoot, fixture(t, "base")} {
		if code, out := check(t, dir); code != kit.ExitClean || !passed(out, rule) {
			t.Errorf("%s: exit code %d, want 0 and %q:\n%s", dir, code, rule+": ok, ", out)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(controls)) {
		violates(t, name, rule, controls[name])
	}
}

// violates asserts that the fixture makes the check exit 1 with a line of the rule that starts with want, that
// each rule in also fails as well, and that every other rule passes. It returns the output.
func violates(t *testing.T, name, rule, want string, also ...string) string {
	t.Helper()

	return violatesWith(t, name, fixture(t, name), unchanged, rule, want, also...)
}

// violatesWith is violates on the tree dir, with the generator regenerate.
func violatesWith(t *testing.T, name, dir string, regenerate Regenerator, rule, want string, also ...string) string {
	t.Helper()

	code, out := checkWith(t, dir, regenerate)
	if code != kit.ExitViolation || !hasLine(out, rule+": "+want) {
		t.Errorf("%s: exit code %d, want 1 and a line %q:\n%s", name, code, rule+": "+want, out)
	}

	for _, other := range registered() {
		if other != rule && passed(out, other) == slices.Contains(also, other) {
			t.Errorf("%s: %s passed = %v; the control violates only %s and %q:\n%s", name, other, passed(out, other), rule, also, out)
		}
	}

	return out
}

func TestRaceConstrainedFiles(t *testing.T) {
	t.Parallel()

	t.Run("allowed", func(t *testing.T) {
		code, out := check(t, fixture(t, "race-allowed"))
		if code != kit.ExitClean {
			t.Fatalf("race-constrained file: exit code %d, want 0:\n%s", code, out)
		}
		for _, rule := range []string{"R1", "R3"} {
			if !passed(out, rule) {
				t.Errorf("race-constrained file: %s was not checked:\n%s", rule, out)
			}
		}
	})

	t.Run("r3-race-tag", func(t *testing.T) {
		out := violates(t, "r3-race-tag", "R3", b+"os/exec on ")
		if !strings.Contains(out, " with tags race") {
			t.Errorf("want the race graph named in the violation:\n%s", out)
		}
	})
}

// Rule R1 (ADR 0030): no Go file, go.mod or go.work of the tree references the platform repository or the former ee
// module. The rule reads the text, so a reference in a string, a comment or a directive counts as an import does, in
// test code and behind a build tag as well. The fixtures plant the references; this file names neither path, since
// R1 reads it on the repository.
func TestR1NoReferenceToThePlatformRepository(t *testing.T) {
	const found = ": references the platform repository or module: "

	testRule(t, "R1", map[string]string{
		// A go:generate line naming a command of the platform module in a Go file.
		"r1-go-file": "internal/cli/cli.go:2" + found,
		// A test file naming the module path that the platform code had in this tree.
		"r1-test-file": "internal/cli/cli_test.go:1" + found,
		// A file behind a build tag, with the owner in another case: R1 reads every Go file, whatever its constraints.
		"r1-race-tag": "internal/cli/race_test.go:5" + found,
		// A go.work that the check does not load (GOWORK=off) is read all the same.
		"r1-go-work": "go.work:3" + found,
	})

	// An import of the platform module through a require and a replace directive: go.mod, the module file of the copy
	// and the importing file each fail.
	out := violates(t, "r1-go-mod-replace", "R1", "go.mod:8"+found)
	for _, want := range []string{"go.mod:13" + found, "thirdparty/platform/go.mod:1" + found, "internal/cli/cli.go:1" + found} {
		if !hasLine(out, "R1: "+want) {
			t.Errorf("r1-go-mod-replace: no line %q:\n%s", "R1: "+want, out)
		}
	}

	// The directory of the boundary check holds its patterns and planted references: R1 skips it, as that check does.
	if code, out := check(t, fixture(t, "r1-boundary-exempt")); code != kit.ExitClean || !passed(out, "R1") {
		t.Errorf("r1-boundary-exempt: exit code %d, want 0 and R1 ok:\n%s", code, out)
	}
}

func TestR3PkgImportsNoInternalNetHTTPOsExecDatabaseSQLOrUnlistedModule(t *testing.T) {
	testRule(t, "R3", map[string]string{
		"r3-internal":     b + root + "internal/platform/paths on ",
		"r3-root-tools":   b + root + "tools/gen on ",
		"r3-net-http":     b + "net/http on ",
		"r3-os-exec":      b + "os/exec on ",
		"r3-database-sql": b + "database/sql on ",
		// The bans cover the packages under net/http and database/sql; neither of these imports its parent.
		"r3-net-http-subpackage":   b + "net/http/httptrace on ",
		"r3-database-sql-driver":   b + "database/sql/driver on ",
		"r3-unlisted-module":       b + "example.com/leftpad on ",
		"r3-transitive":            b + "expvar -> net/http on ",
		"r3-through-listed-module": root + "pkg/a -> github.com/google/uuid -> expvar -> net/http on ",
		"r3-test-file":             b + "os/exec on ",
		"r3-xtest-file":            b + "os/exec on ",
		"r3-darwin-only":           b + "os/exec on darwin/arm64\n", // only the graph of that platform has the file
		"r3-linux-only":            b + "os/exec on linux/amd64\n",
		"r3-windows-only":          b + "os/exec on windows/amd64\n",
		// pkg-thirdparty.txt lists rapid for tests only; base.txtar imports it in a test.
		"r3-test-only-module": b + "pgregory.net/rapid on ",
	})

	// The allow-list covers what pkg/* imports itself, not what a listed module imports, and the output says so. The
	// packages banned by name are followed through a listed module (r3-through-listed-module above).
	if code, out := check(t, fixture(t, "r3-module-of-listed-module")); code != kit.ExitClean || !passed(out, "R3") ||
		!strings.Contains(out, "or, directly, an unlisted third-party module") {
		t.Errorf("r3-module-of-listed-module: exit code %d, want 0, R3 ok and the word directly:\n%s", code, out)
	}

	// No package under pkg/: R3 checked nothing, which is no pass. SEC-7 has no pkg/sign either.
	violates(t, "no-pkg", "R3", "no package of "+root+"pkg/* in the import graph", "SEC-7", "SEC-19")

	// A file behind a sabotage tag (sabotage_*) is checked in a graph loaded with the tag.
	if out := violates(t, "r3-sabotage-tag", "R3", b+"os/exec on "); !strings.Contains(out, " with tags sabotage_x") {
		t.Errorf("r3-sabotage-tag: want the platforms with tags sabotage_x named:\n%s", out)
	}

	// A file behind a registered developer tag (release, updatevectors, netns, keychain_os) is checked in a graph loaded with the tag.
	if out := violates(t, "r3-release-tag", "R3", b+"os/exec on "); !strings.Contains(out, " with tags release") {
		t.Errorf("r3-release-tag: want the platforms with tags release named:\n%s", out)
	}

	// A developer tag combined with a platform constraint is built in the graphs of those platforms only: the whole
	// line names darwin/arm64 and windows/amd64 with the tag, and no other platform.
	violates(t, "r3-keychain-os-tag", "R3", b+"os/exec on darwin/arm64 with tags keychain_os, windows/amd64 with tags keychain_os\n")

	// So is a test file behind the tag integration or e2e.
	out := violates(t, "r3-integration-tag", "R3", b+"os/exec on ")
	if want := "R3: " + root + "pkg/c -> net/http on "; !hasLine(out, want) || !strings.Contains(out, " with tags e2e,integration") {
		t.Errorf("r3-integration-tag: want the line %q and the platforms with tags e2e,integration named:\n%s", want, out)
	}
}

// Rule R4: the hook reaches a network package only through internal/controlclient. base.txtar
// takes that route; each control takes another one.
func TestR4HookReachesNetworkOnlyThroughControlclient(t *testing.T) {
	const hook, state = root + "internal/guard/hook -> ", root + "internal/guard/state -> "

	// controlclient is reached only from the hook and imported only by its importers (controlclientImporters): the
	// walk stops at controlclient wherever it meets it, so a route through another package is caught on the edge.
	const importer = state + root + "internal/controlclient, which only " + root + "internal/guard/hook, " + root +
		"internal/cli may import (tech-stack.md §3.1) on "

	testRule(t, "R4", map[string]string{
		"r4-hook-tls": hook + "crypto/tls on ", // a network package by its import of net, not by its name
		// controlclient is imported as well; the route around it still counts.
		"r4-hook-net-http":      hook + state + "net/http on ",
		"r4-hook-x509":          hook + "crypto/x509 on ", // x509 imports net
		"r4-importer":           importer,
		"r4-importer-test-file": importer, // test code is in scope, as for R5
		// A net/http import planted in the code that spawns secruna sync is on the local decision path.
		"r4-hook-spawn-net-http": hook + "net/http on ",
	})
	// Without the hook neither R4 nor SEC-36 checks anything.
	violates(t, "r4-no-hook", "R4", "no package of "+root+"internal/guard/hook in the import graph", "SEC-36")
}

// Rule SEC-36: the code of the hook that ships reaches no os/exec, so neither exec.LookPath nor a start by a
// relative name is reachable from it; it starts secruna sync with os.StartProcess by an absolute path. The hook's
// tests may use os/exec.
func TestSEC36HookReachesNoOsExec(t *testing.T) {
	const hook = root + "internal/guard/hook -> "

	const outside = " outside startSync of the hook (only secruna sync is started) on "

	testRule(t, "SEC-36", map[string]string{
		"sec36-os-exec":    hook + "os/exec on ",
		"sec36-transitive": hook + root + "internal/guard/state -> os/exec on ",
		// The call-graph half: no process start is named outside startSync, in the hook or in what it reaches.
		"sec36-start-process":       "internal/guard/hook/run.go: os.StartProcess" + outside,
		"sec36-start-value":         "internal/guard/hook/run.go: os.StartProcess" + outside,
		"sec36-transitive-forkexec": "internal/guard/state/state.go: syscall.ForkExec" + outside,
		"sec36-dot-import":          "internal/guard/hook/run.go: dot import of os hides its process starts on ",
	})

	for _, name := range []string{"sec36-test-file", "sec36-spawn"} {
		if code, out := check(t, fixture(t, name)); code != kit.ExitClean || !passed(out, "SEC-36") {
			t.Errorf("%s: exit code %d, want 0 and SEC-36 ok:\n%s", name, code, out)
		}
	}
}

// Rule R5: (a) internal/scan/* reaches a network package only through github, introspect or
// feed, and (b) those three are imported only by their importers (exemptImporters). base.txtar uses each exception.
func TestR5ScanReachesNetworkOnlyThroughGithubIntrospectFeed(t *testing.T) {
	const discover, scan = root + "internal/scan/discover -> ", root + "internal/scan/"

	testRule(t, "R5", map[string]string{
		"r5-scan-net":      discover + "net on ",
		"r5-net-textproto": discover + "net/textproto on ",
		"r5-x-net":         discover + "golang.org/x/net/http2 on ",
		"r5-transitive":    discover + root + "internal/platform/paths -> net/http on ",
		"r5-log-syslog":    discover + "log/syslog on ",
		"r5-test-file":     discover + "net/http/httptest on ", // test code is in scope, as for R1 and R3
		// An importer of the exempt packages is not exempt itself.
		"r5-engine-net": scan + "engine -> net/http on ",
		"r5-importer": scan + "report -> " + scan + "feed, which only " + scan + "engine, " + root +
			"internal/cli may import (tech-stack.md §3.1) on ",
		"r5-importer-test-file": scan + "report -> " + scan + "feed, which only " + scan + "engine, " + root +
			"internal/cli may import (tech-stack.md §3.1) on ", // R5 (b) on test code
		"r5-importer-outside-scan": root + "internal/mcpserver -> " + scan + "github, which only " + scan +
			"engine may import (tech-stack.md §3.1) on ",
		// A sub-package of an exempt package has the importers of its package.
		"r5-importer-subpackage": scan + "report -> " + scan + "github/ghsim, which only " + scan +
			"engine may import (tech-stack.md §3.1) on ",
	})

	// Without internal/scan, SEC-19 checks no renderer file either, which is not a pass.
	violates(t, "no-scan", "R5", "no package of "+scan+"* in the import graph", "SEC-19")
}

// Rule R5 (b) lets the test variant of the Scan v0.2 acceptance package, and nothing else outside the scan engine,
// import internal/scan/introspect, so that the suite drives the introspection client end to end. Its non-test
// code may not, and a test of another acceptance package may not either.
func TestR5IntrospectTestImporterIsOneTestPackage(t *testing.T) {
	t.Parallel()

	const scan = root + "internal/scan/"

	if code, out := check(t, fixture(t, "r5-acceptance-test-file")); code != kit.ExitClean || !passed(out, "R5") {
		t.Errorf("r5-acceptance-test-file: exit code %d, want 0 and R5 ok:\n%s", code, out)
	}

	for name, from := range map[string]string{
		"r5-acceptance-non-test": root + "test/acceptance/scan-v02",
		"r5-acceptance-other":    root + "test/acceptance/other",
	} {
		violates(t, name, "R5", from+" -> "+scan+"introspect, which only "+scan+"engine may import (tech-stack.md §3.1) on ")
	}
}

// The exemptions of R4 and R5 are separate: the hook may not reach the network through an exempt scan package, and
// a scan package may not reach it through internal/controlclient.
func TestR4AndR5ExemptionsDoNotCross(t *testing.T) {
	t.Parallel()

	const hook, scan = root + "internal/guard/hook -> ", root + "internal/scan/"

	out := violates(t, "r4-hook-through-feed", "R4", hook+scan+"feed -> net/http on ", "R5")
	if want := "R5: " + hook + scan + "feed, which only " + scan + "engine, " + root + "internal/cli may import"; !hasLine(out, want) {
		t.Errorf("r4-hook-through-feed: no line %q:\n%s", want, out)
	}

	// discover is not an importer of controlclient either, so R4 fails as well.
	out = violates(t, "r5-through-controlclient", "R5", scan+"discover -> "+root+"internal/controlclient -> net/http on ", "R4")
	if want := "R4: " + scan + "discover -> " + root + "internal/controlclient, which only " + root + "internal/guard/hook"; !hasLine(out, want) {
		t.Errorf("r5-through-controlclient: no line %q:\n%s", want, out)
	}
}

// The network set comes from the graph, not from a list. A synthetic standard-library
// package with a name no list would hold counts once it imports net, and not before. A third-party package that
// imports net is not itself a network package, but the chain through it still reaches net.
func TestNetworkSetIsDerivedFromTheGraph(t *testing.T) {
	t.Parallel()

	const discover, hook, synthetic = root + "internal/scan/discover", root + "internal/guard/hook", "encoding/newwire"

	for _, test := range []struct {
		name     string
		imports  []string
		standard bool
		want     []string
	}{
		{"imports net", []string{"net"}, true, []string{hook + " -> " + synthetic, discover + " -> " + synthetic}},
		{"imports nothing", nil, true, nil},
		{"third party", []string{"net"}, false, []string{hook + " -> " + synthetic + " -> net", discover + " -> " + synthetic + " -> net"}},
	} {
		g := &graph{
			platform: "test/graph",
			imports: map[string][]string{
				discover: {synthetic}, hook: {synthetic}, synthetic: test.imports, "net": nil,
			},
			standard: map[string]bool{synthetic: test.standard, "net": true},
			module:   map[string]string{},
			files:    map[string]bool{},
		}

		var got []string

		// R3 finds no source package in this graph and fails for that; only R4 and R5 are asserted.
		for _, res := range evaluate([]*graph{g}, rules(map[string]bool{})) {
			for _, v := range res.violations {
				if res.id == "R4" || res.id == "R5" {
					got = append(got, strings.TrimSuffix(v, " on test/graph"))
				}
			}
		}

		if !slices.Equal(got, test.want) {
			t.Errorf("%s: violations %q, want %q", test.name, got, test.want)
		}
	}
}

// The allow-list parses; it lists uuid for all code, rapid for tests only (its row: "test-only dependency") and
// go-cmp not at all; a malformed line is an error.
func TestR3AllowListNamesTheRowThatPinsEachModule(t *testing.T) {
	t.Parallel()

	listed, err := allowList(pkgThirdParty)
	uuidTestOnly, uuid := listed["github.com/google/uuid"]
	rapidTestOnly, rapid := listed["pgregory.net/rapid"]
	_, cmp := listed["github.com/google/go-cmp"]

	if err != nil || !uuid || uuidTestOnly || !rapid || !rapidTestOnly || cmp {
		t.Errorf("pkg-thirdparty.txt: %v, %v; want uuid listed, rapid listed for tests only and go-cmp not", listed, err)
	}

	for _, line := range []string{
		"example.com/a\n",
		"example.com/a # a comment that names no row\n",
		"example.com/a example.com/b # tech-stack.md §2.2: example.com/a\n",
		"example.com/a test # tech-stack.md §2.2: example.com/a\n",
		// The row must be the row of the module on the line, not of another or of one whose path only starts the same.
		"example.com/a # tech-stack.md §2.2: example.com/b (the row of another module)\n",
		"example.com/a # tech-stack.md §2.2: example.com/ab\n",
		// A second line for a module would widen or narrow the first; neither wins.
		"example.com/a tests # tech-stack.md §2.2: example.com/a\nexample.com/a # tech-stack.md §2.2: example.com/a\n",
	} {
		if _, err := allowList("# comment\n" + line); err == nil {
			t.Errorf("allowList(%q): no error, want one", line)
		}
	}
}

// A malformed allow-list fails the whole check closed: exit 2 and no rule result. Not parallel: it replaces the
// embedded list, which the parallel tests read; Go runs the parallel top-level tests after this one.
func TestMalformedAllowListExits2(t *testing.T) {
	saved := pkgThirdParty
	pkgThirdParty += "example.com/unpinned\n"

	t.Cleanup(func() { pkgThirdParty = saved })

	code, out := check(t, fixture(t, "base"))
	if code != kit.ExitCannotRun || !strings.Contains(out, "pkg-thirdparty.txt") || anyRule(out) {
		t.Errorf("exit code %d, want 2, the name of the list and no rule result:\n%s", code, out)
	}
}

// One line per rule, R4, R5 and R10 included, and no other line:
// no rule is left that is not registered. The repository has a generated file
// (THIRD_PARTY_NOTICES), so R10 copies the tree; the injected generator changes nothing.
func TestRepositoryOutputHasOneLinePerRule(t *testing.T) {
	t.Parallel()

	code, out := check(t, repositoryRoot) // the release build that make lint-repo checks

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != kit.ExitClean || len(lines) != len(registered()) || strings.Contains(out, "not registered") {
		t.Errorf("exit code %d, want 0 and exactly one line per rule %q:\n%s", code, registered(), out)
	}

	for i, rule := range registered() { // "ok, ": on the repository R10 has a generated file, so it really runs
		if i >= len(lines) || !strings.HasPrefix(lines[i], rule+": ok, ") {
			t.Errorf("line %d: want %q:\n%s", i+1, rule+": ok, ", out)
		}
	}
}

// A generator that edits, deletes or creates a generated file fails R10, naming the file.
func TestR10GeneratedFilesUnchangedAfterMakeGen(t *testing.T) {
	const edited, generated = "pkg/a/version.gen.go", "package a; const Version = \"generated\"\n"

	const changes = "make gen changes the tree: "

	testRule(t, "R10", map[string]string{}) // the repository and the base fixture hold; testRule makes it parallel

	if code, out := checkWith(t, fixture(t, "base"), nil); code != kit.ExitClean || !hasLine(out, "R10: no generated files yet") {
		t.Errorf("no generated file: exit code %d, want 0 and R10: no generated files yet:\n%s", code, out)
	}

	violatesWith(t, "edited", fixture(t, "r10-edited-generated"), writes(edited, generated), "R10", changes+"modified "+edited)
	violatesWith(t, "deleted", fixture(t, "r10-edited-generated"), writes(edited, ""), "R10", changes+"deleted "+edited)
	violatesWith(t, "created", fixture(t, "r10-edited-generated"), writes("pkg/a/new.gen.go", generated), "R10",
		changes+"created pkg/a/new.gen.go")
	violatesWith(t, "notices", fixture(t, "r10-notices"), writes("THIRD_PARTY_NOTICES", "edited\n"), "R10",
		changes+"modified THIRD_PARTY_NOTICES")
	// Not only the generated set: make gen may change no file of the tree.
	violatesWith(t, "other file", fixture(t, "r10-notices"), writes("README.md", "new\n"), "R10", changes+"created README.md")

	// The copy holds the files as they are on disk: an edit that is not staged is what make gen must reproduce.
	dir := fixture(t, "r10-edited-generated")
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(edited)), []byte(generated), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, out := checkWith(t, dir, writes(edited, generated)); code != kit.ExitClean || !hasLine(out, "R10: ok, 1 generated files") {
		t.Errorf("unchanged on disk: exit code %d, want 0 and R10 ok:\n%s", code, out)
	}
}

// A generator that fails, no generator, no generated set, a hidden index flag or no git checkout: exit 2 and no
// rule result, never a pass.
func TestR10CannotCheckExits2(t *testing.T) {
	t.Parallel()

	const edited = "pkg/a/version.gen.go"

	for _, test := range []struct {
		name, fixture, flag, want string
		regenerate                Regenerator
	}{
		{"failing generator", "r10-edited-generated", "", "structure: R10: make gen failed", func(context.Context, string, string) error {
			return errors.New("make gen failed")
		}},
		{"no generator", "r10-edited-generated", "", "structure: R10: generated files and no generator", nil},
		{"no Makefile", "no-makefile", "", "structure: R10: reading the Makefile: ", unchanged},
		{"assume-unchanged", "r10-edited-generated", "--assume-unchanged", "hides changes to: " + edited, unchanged},
		{"skip-worktree", "r10-edited-generated", "--skip-worktree", "hides changes to: " + edited, unchanged},
		{"not a git checkout", "r10-edited-generated", "no .git", "structure: R10: listing the files: ", unchanged},
	} {
		dir := fixture(t, test.fixture)

		switch test.flag {
		case "":
		case "no .git":
			// The fixture lies inside another git repository: git must not find that one instead.
			if err := os.RemoveAll(filepath.Join(dir, ".git")); err != nil {
				t.Fatal(err)
			}

			gitIn(t, filepath.Dir(dir), "init", "-q")
		default:
			gitIn(t, dir, "update-index", test.flag, edited)
		}

		code, out := checkWith(t, dir, test.regenerate)
		if code != kit.ExitCannotRun || !strings.Contains(out, test.want) {
			t.Errorf("%s: exit code %d, want 2 and %q:\n%s", test.name, code, test.want, out)
		}

		if anyRule(out) {
			t.Errorf("%s: a rule result, want none:\n%s", test.name, out)
		}
	}
}

// Hidden index entries must be refused even before the first generated file exists.
// This is a negative control for the early "no generated files yet" return.
func TestR10HiddenIndexFlagsWithoutGeneratedFiles(t *testing.T) {
	t.Parallel()

	for _, flag := range []string{"--assume-unchanged", "--skip-worktree"} {
		t.Run(flag, func(t *testing.T) {
			dir := fixture(t, "base")
			gitIn(t, dir, "update-index", flag, "go.mod")
			code, out := checkWith(t, dir, unchanged)
			if code != kit.ExitCannotRun || !strings.Contains(out, "hides changes to: go.mod") || anyRule(out) {
				t.Errorf("exit code %d, want 2, the hidden file and no rule result:\n%s", code, out)
			}
		})
	}
}

// Documentation pages, nested testdata and symbolic links of the generated set must each trigger R10.
func TestR10AdditionalGeneratedPaths(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"docs/rules/example.md", "pkg/a/testdata/example.gen.go", "example.gen.go"} {
		t.Run(path, func(t *testing.T) {
			dir := fixture(t, "base")
			file := filepath.Join(dir, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if path == "example.gen.go" {
				if err := os.Symlink("go.mod", file); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(file, []byte("original\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			called := false
			res, err := checkGenerated(t.Context(), dir, func(_ context.Context, _, copyDir string) error {
				called = true
				return os.Remove(filepath.Join(copyDir, filepath.FromSlash(path)))
			})
			if err != nil || !called || len(res.violations) != 1 || !strings.Contains(res.violations[0], "deleted "+path) {
				t.Errorf("generated path %s: called=%v, result=%+v, error=%v; want deletion reported", path, called, res, err)
			}
		})
	}
}

// A symbolic link whose target is absolute or leaves the tree is not recreated in the copy, where make gen could
// write through it into the work tree or elsewhere: R10 exits 2 naming the link. A link inside the
// tree is copied (TestR10AdditionalGeneratedPaths).
func TestR10RefusesASymbolicLinkThatLeavesTheTree(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()

	for _, test := range []struct{ name, link, target string }{
		{"absolute", "pkg/a/abs", filepath.Join(outside, "file")},
		{"up and out", "pkg/a/up", "../../../outside"},
		{"absolute directory", "out", outside},
	} {
		dir := fixture(t, "r10-edited-generated")
		if err := os.Symlink(test.target, filepath.Join(dir, filepath.FromSlash(test.link))); err != nil {
			t.Fatal(err)
		}

		called := false
		code, out := checkWith(t, dir, func(context.Context, string, string) error { called = true; return nil })

		if want := "structure: R10: copying the work tree: " + test.link + ": "; code != kit.ExitCannotRun || called ||
			!strings.Contains(out, want) || anyRule(out) {
			t.Errorf("%s: exit code %d, generator called %v; want 2, no generator run and %q:\n%s", test.name, code, called, want, out)
		}
	}
}

// The copy is bounded: a file above 64 MiB, or files above 1 GiB together, exit 2 before anything is copied. The
// files have no blocks on disk (Truncate), so the test writes nothing of that size.
func TestR10RefusesToCopyBeyondTheLimits(t *testing.T) {
	t.Parallel()

	const limit = 64 << 20

	for _, test := range []struct {
		name  string
		files int
		size  int64
		want  string
	}{
		{"one file", 1, limit + 1, "big-00: larger than 67108864 bytes"},
		{"the files together", 17, limit, "the files are larger than 1073741824 bytes together"},
	} {
		dir := fixture(t, "r10-edited-generated")

		for i := range test.files {
			name := filepath.Join(dir, fmt.Sprintf("big-%02d", i))
			if err := errors.Join(os.WriteFile(name, nil, 0o600), os.Truncate(name, test.size)); err != nil {
				t.Fatal(err)
			}
		}

		called := false

		res, err := checkGenerated(t.Context(), dir, func(context.Context, string, string) error { called = true; return nil })
		if err == nil || called || !strings.Contains(err.Error(), "R10: copying the work tree: "+test.want) {
			t.Errorf("%s: %+v, %v, generator called %v; want no generator run and %q", test.name, res, err, called, test.want)
		}
	}
}

// A path that git lists but that is no regular file on disk (here a directory in the place of a tracked file) is
// refused by name, not skipped.
func TestR10RefusesASpecialFile(t *testing.T) {
	t.Parallel()

	const tracked = "tracked"

	dir := fixture(t, "r10-edited-generated")
	path := filepath.Join(dir, tracked)

	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	gitIn(t, dir, "add", tracked)

	if err := errors.Join(os.Remove(path), os.Mkdir(path, 0o700)); err != nil {
		t.Fatal(err)
	}

	res, err := checkGenerated(t.Context(), dir, unchanged)
	if want := "R10: copying the work tree: tracked: not a regular file"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("checkGenerated = %+v, %v; want the error %q", res, err, want)
	}
}

// The result does not depend on the ignore file of the user who runs the check: a file that make gen creates is
// reported although that file matches it. Not parallel: it sets a variable.
func TestR10DisregardsTheIgnoreFileOfTheUser(t *testing.T) {
	for _, test := range []struct{ name, file, content string }{
		{"default ignore file", "ignore", "new.txt\n"},
		{"core.excludesFile", "config", ""},
	} {
		config := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", config)

		if test.content == "" {
			excludes := filepath.Join(config, "excludes")
			if err := os.WriteFile(excludes, []byte("new.txt\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			test.content = fmt.Sprintf("[core]\n\texcludesFile = %q\n", filepath.ToSlash(excludes))
		}

		if err := errors.Join(os.Mkdir(filepath.Join(config, "git"), 0o700),
			os.WriteFile(filepath.Join(config, "git", test.file), []byte(test.content), 0o600)); err != nil {
			t.Fatal(err)
		}

		violatesWith(t, test.name, fixture(t, "r10-edited-generated"), writes("new.txt", "new\n"), "R10",
			"make gen changes the tree: created new.txt")
	}
}

// A file of the generated set that .gitignore matches still counts ("no generated files yet" only when
// none of the set exists), is copied and compared; a new one that make gen creates is reported.
func TestR10SeesIgnoredGeneratedFiles(t *testing.T) {
	t.Parallel()

	const ignored = "pkg/a/ignored.gen.go"

	for _, test := range []struct {
		name       string
		regenerate Regenerator
		code       int
		want       string
	}{
		{"unchanged", unchanged, kit.ExitClean, "R10: ok, 1 generated files unchanged after make gen"},
		{"deleted", writes(ignored, ""), kit.ExitViolation, "R10: make gen changes the tree: deleted " + ignored},
		{"edited", writes(ignored, "edited\n"), kit.ExitViolation, "R10: make gen changes the tree: modified " + ignored},
	} {
		dir := fixture(t, "base")
		if err := errors.Join(os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*.gen.go\n"), 0o600),
			os.WriteFile(filepath.Join(dir, filepath.FromSlash(ignored)), []byte("package a\n"), 0o600)); err != nil {
			t.Fatal(err)
		}

		if code, out := checkWith(t, dir, test.regenerate); code != test.code || !hasLine(out, test.want) {
			t.Errorf("an ignored generated file, %s: exit code %d, want %d and %q:\n%s", test.name, code, test.code, test.want, out)
		}
	}

	dir := fixture(t, "r10-edited-generated")
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("new.gen.go\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	violatesWith(t, "an ignored new generated file", dir, writes("pkg/a/new.gen.go", "new\n"), "R10",
		"make gen changes the tree: created pkg/a/new.gen.go")

	// Outside the generated set, a new file that the tree's own .gitignore matches is build output of make gen.
	dir = fixture(t, "r10-edited-generated")
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("/out/\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	build := func(ctx context.Context, root, copyDir string) error {
		return errors.Join(os.Mkdir(filepath.Join(copyDir, "out"), 0o700), writes("out/tool", "built\n")(ctx, root, copyDir))
	}

	if code, out := checkWith(t, dir, build); code != kit.ExitClean || !hasLine(out, "R10: ok, 1 generated files") {
		t.Errorf("ignored build output: exit code %d, want 0 and R10 ok:\n%s", code, out)
	}
}

// R10 compares bytes, not what git status reports after its filters, and its baseline is not the copy's index, which
// make gen could change: a generator that changes only line endings under "* text=auto", or that stages or hides its
// own change, still fails R10.
func TestR10ComparesBytesWhateverGitReports(t *testing.T) {
	t.Parallel()

	const edited = "pkg/a/version.gen.go"

	git := func(args ...string) func(ctx context.Context, dir string) error {
		return func(ctx context.Context, dir string) error {
			cmd := exec.CommandContext(ctx, "git", args...)
			cmd.Dir = dir
			cmd.Env = childEnv(cmd.Environ(), dir)

			return cmd.Run()
		}
	}

	for _, test := range []struct {
		name, content, want string
		then                func(ctx context.Context, dir string) error
	}{
		{"CRLF under text=auto", "package a; const Version = \"edited by hand\"\r\n", "modified " + edited, nil},
		{"staged edit", "edited\n", "modified " + edited, git("add", "-A")},
		{"assume-unchanged edit", "edited\n", "modified " + edited, git("update-index", "--assume-unchanged", edited)},
		{"staged deletion", "", "deleted " + edited, git("add", "-A")},
		{"staged new file", "new.gen.go", "created pkg/a/new.gen.go", git("add", "-A")},
	} {
		dir := fixture(t, "r10-edited-generated")
		if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("* text=auto\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		file, content := edited, test.content
		if content == "new.gen.go" {
			file, content = "pkg/a/new.gen.go", "new\n"
		}

		violatesWith(t, test.name, dir, func(ctx context.Context, root, copyDir string) error {
			if err := writes(file, content)(ctx, root, copyDir); err != nil || test.then == nil {
				return err
			}

			return test.then(ctx, copyDir)
		}, "R10", "make gen changes the tree: "+test.want)
	}
}

// Every git variable is cleared in a child, not only GIT_DIR, GIT_INDEX_FILE and GIT_WORK_TREE: the object and
// common directories and the configuration passed in the environment redirect writes or change the result too.
// GIT_CEILING_DIRECTORIES keeps git from finding a repository above dir.
func TestChildEnvironmentHasNoGitVariable(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "tree")

	environ := []string{
		"PATH=/bin", "GIT_DIR=x", "git_work_tree=x", "GIT_INDEX_FILE=x", "GIT_OBJECT_DIRECTORY=x",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=x", "GIT_COMMON_DIR=x", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.bare",
		"GIT_CONFIG_VALUE_0=true", "GIT_CONFIG_PARAMETERS='core.bare'='true'", "GIT_CONFIG_GLOBAL=x", "GIT_NAMESPACE=x",
		"GIT_QUARANTINE_PATH=x", "GIT_CEILING_DIRECTORIES=/", "HOME=/home", "GOFLAGS=-mod=mod",
	}

	want := []string{"PATH=/bin", "HOME=/home", "GOFLAGS=-mod=mod", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(dir)}
	if got := childEnv(environ, dir); !slices.Equal(got, want) {
		t.Errorf("childEnv = %q, want %q", got, want)
	}
}

// Main runs the real make gen on fixtures, including deliberately broken generators that edit, delete or create
// generated files.
func TestR10MainRunsRealGenerator(t *testing.T) {
	for _, test := range []struct {
		name, recipe, status string
		code                 int
	}{
		{"unchanged", "@true", "R10: ok, 1 generated files", kit.ExitClean},
		{"edited", "@printf 'changed\\n' > pkg/a/version.gen.go", "modified pkg/a/version.gen.go", kit.ExitViolation},
		{"deleted", "@rm pkg/a/version.gen.go", "deleted pkg/a/version.gen.go", kit.ExitViolation},
		{"created", "@printf 'new\\n' > pkg/a/new.gen.go", "created pkg/a/new.gen.go", kit.ExitViolation},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := fixture(t, "r10-edited-generated")
			makefile := "gen:\n\t" + test.recipe + "\n\ngenerated: gen\n\t@git diff --exit-code -- '*.gen.go'\n"
			if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := snapshot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)
			var stdout, stderr bytes.Buffer
			code := Main(t.Context(), nil, &stdout, &stderr)
			out := stdout.String() + stderr.String()
			if code != test.code || !strings.Contains(out, test.status) {
				t.Errorf("exit code %d, want %d and %q:\n%s", code, test.code, test.status, out)
			}
			if after, err := snapshot(dir); err != nil || before != after {
				t.Errorf("Main changed its source fixture: %v; before=%s after=%s", err, before, after)
			}
		})
	}
}

// The generated set is the one of the Makefile recipe "generated" (G17), and the
// list below; a Makefile whose recipe has no such line, or a path R10 cannot read, gives no set.
func TestR10GeneratedSetIsTheMakefileRecipe(t *testing.T) {
	t.Parallel()

	makefile, err := os.ReadFile(filepath.Join(repositoryRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}

	recipe := makeRules(string(makefile))["generated"].recipe

	var fromRecipe []string

	for _, line := range recipe {
		if _, paths, ok := strings.Cut(line, "git diff --exit-code -- "); ok {
			fromRecipe = append(fromRecipe, strings.Fields(strings.ReplaceAll(paths, "'", ""))...)
		}
	}

	// G17; the rule pages and the limits page are generated below docs/scan.
	// The generated web client left with the platform code (ADR 0030).
	want := []string{"*.gen.go", "docs/scan/rules", "docs/scan/limits.md", "THIRD_PARTY_NOTICES"}

	got, err := generatedSet(string(makefile))
	if err != nil || !slices.Equal(got, want) || !slices.Equal(got, fromRecipe) {
		t.Errorf("generatedSet = %q (%v); want %q, the recipe of generated: %q", got, err, want, fromRecipe)
	}

	const line = "\t@git diff --exit-code -- '*.gen.go' docs/scan/rules docs/scan/limits.md THIRD_PARTY_NOTICES\n"
	if strings.Count(string(makefile), line) != 1 {
		t.Fatalf("the recipe line %q is not once in the Makefile, so the controls test nothing", line)
	}

	for name, text := range map[string]string{
		"no target":          strings.Replace(string(makefile), "\ngenerated:", "\nregenerated:", 1),
		"no diff line":       strings.Replace(string(makefile), line, "\t@true\n", 1),
		"no paths":           strings.Replace(string(makefile), line, "\t@git diff --exit-code -- \n", 1),
		"a variable":         strings.Replace(string(makefile), line, "\t@git diff --exit-code -- $(GENERATED)\n", 1),
		"recipe of a target": "other:\n" + line,
		// make runs the last recipe of a target defined twice; R10 refuses rather than guess.
		"defined twice":       string(makefile) + "\ngenerated:\n\t@git diff --exit-code -- other\n",
		"defined twice, CRLF": "generated:\r\n" + line + "generated:\r\n\t@git diff --exit-code -- other\r\n",
		// A diff line that R10 cannot read is refused, also after one that it can: skipped, its paths would be lost.
		"a variable in a second line": "generated:\n" + line + "\t@git diff --exit-code -- $(MORE)\n",
		"no paths in a second line":   "generated:\n" + line + "\t@git diff --exit-code --\n",
		"another form":                "generated:\n" + line + "\t@git diff --quiet -- other\n",
		"behind another command":      "generated:\n" + line + "\t@cd web && git diff --exit-code -- other\n",
		"behind an echo":              "generated:\n" + line + "\t@echo diff; git diff --exit-code -- other\n",
		"a continued line":            "generated:\n\t@git diff --exit-code -- a \\\n\t  b\n",
		"a command after the paths":   "generated:\n\t@git diff --exit-code -- a || true\n",
	} {
		if got, err := generatedSet(text); err == nil {
			t.Errorf("%s: generatedSet = %q, want an error", name, got)
		}
	}
}

// Every diff line of the recipe counts, also after a blank or a comment line, which do not end a recipe for make.
// The recipe ends at the next rule, whose diff lines do not count.
func TestR10GeneratedSetReadsEveryDiffLineOfTheRecipe(t *testing.T) {
	t.Parallel()

	const makefile = "generated: gen\n\t@echo \"== git diff on generated paths\"\n\t@git diff --exit-code -- '*.gen.go' a\n" +
		"\n# a comment\n\t@git diff --exit-code -- b\n\nother:\n\t@git diff --exit-code -- c\n"

	want := []string{"*.gen.go", "a", "b"}
	if got, err := generatedSet(makefile); err != nil || !slices.Equal(got, want) {
		t.Errorf("generatedSet = %q, %v; want %q", got, err, want)
	}
}

// generatedSet never panics, and a set it returns holds no quote, no variable and no empty path.
func FuzzGeneratedSet(f *testing.F) {
	f.Add("generated: gen\n\t@git diff --exit-code -- '*.gen.go' docs/rules THIRD_PARTY_NOTICES\n")
	f.Add("generated:\n\t@git diff --exit-code -- $(X)\n")
	f.Add("generated:\r\n\t@git diff --exit-code -- a\r\n")
	f.Fuzz(func(t *testing.T, makefile string) {
		paths, err := generatedSet(makefile)
		if err == nil && (len(paths) == 0 || slices.ContainsFunc(paths, func(p string) bool {
			return p == "" || strings.ContainsAny(p, "'$")
		})) {
			t.Errorf("generatedSet(%q) = %q, want a set without quotes, variables or empty paths", makefile, paths)
		}
	})
}

// A Makefile beyond 1 MiB is not read: R10 exits 2, also when its recipe would give a set.
func TestR10RefusesAMakefileBeyondTheLimit(t *testing.T) {
	t.Parallel()

	dir := fixture(t, "r10-notices")

	tree, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	data, err := tree.ReadFile("Makefile")
	if err == nil {
		err = tree.WriteFile("Makefile", append(data, bytes.Repeat([]byte("# padding\n"), maxMakefile/10+1)...), 0o600)
	}

	if err = errors.Join(err, tree.Close()); err != nil {
		t.Fatal(err)
	}

	if code, out := checkWith(t, dir, unchanged); code != kit.ExitCannotRun || !strings.Contains(out, "R10: reading the Makefile: larger than") {
		t.Errorf("exit code %d, want 2 and the refusal of the Makefile:\n%s", code, out)
	}
}

// R10 refuses a temporary directory inside the work tree before it creates anything there.
// Not parallel: it sets TMPDIR.
func TestR10RefusesATemporaryDirectoryInsideTheWorkTree(t *testing.T) {
	dir := fixture(t, "r10-edited-generated")

	inside := filepath.Join(dir, "tmp")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(inside)
	if err != nil {
		t.Fatal(err)
	}

	// The refusal goes by file identity, not by spelling: on a case-insensitive file system (darwin by default) the
	// path in other case, and on darwin the path through the firmlink of the data volume, name the same directory.
	swapped := strings.Map(func(r rune) rune {
		if unicode.IsUpper(r) {
			return unicode.ToLower(r)
		}

		return unicode.ToUpper(r)
	}, inside)

	// A symbolic link outside the work tree that points into it, on every platform: without
	// resolving the link, its lexical parents lie outside the tree.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}

	// Resolve /var to /private/var before using the data-volume alias on darwin.
	for i, spelling := range []string{inside, swapped, "/System/Volumes/Data" + resolved, link} {
		for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
			t.Setenv(name, spelling)
		}

		code, out := checkWith(t, dir, unchanged)

		entries, err := os.ReadDir(inside)
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		if code != kit.ExitCannotRun || err != nil || len(entries) > 0 || anyRule(out) {
			t.Errorf("%s: exit code %d, want 2 and no rule result; entries created inside %q (%v):\n%s", spelling, code, names, err, out)
		}

		// Where the spelling names the directory at all, the refusal says why; elsewhere it does not resolve (exit 2).
		if a, errA := os.Stat(spelling); errA == nil {
			b, errB := os.Stat(inside)
			if errB != nil || !os.SameFile(a, b) {
				t.Fatalf("alias %d does not name the fixture directory: %v", i, errB)
			}
			t.Logf("alias %d resolves to the fixture directory", i)
			if !strings.Contains(out, "lies inside the work tree") {
				t.Errorf("alias %d: want the containment refusal:\n%s", i, out)
			}
		}
	}
}

// GIT_DIR, GIT_INDEX_FILE and GIT_WORK_TREE are cleared in every child (inside a git hook they point at the
// real repository). Each is set alone, then all together, to a decoy repository. A deliberately unsanitized
// child must fail the recipe's environment check; R10 must reach generation and leave the decoy byte-identical.
// Not parallel: it sets variables.
func TestR10ClearsEveryGitVariableInItsChildren(t *testing.T) {
	// The object and common directories redirect writes as well.
	keys := []string{"GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"}

	for _, name := range append(slices.Clone(keys), "all") {
		t.Run(name, func(t *testing.T) {
			decoy := t.TempDir()
			gitIn(t, decoy, "init", "-q")

			if err := os.WriteFile(filepath.Join(decoy, "README.md"), []byte("decoy\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			gitIn(t, decoy, "add", "-A")

			values := map[string]string{
				"GIT_DIR": filepath.Join(decoy, ".git"), "GIT_INDEX_FILE": filepath.Join(decoy, ".git", "index"), "GIT_WORK_TREE": decoy,
				"GIT_OBJECT_DIRECTORY": filepath.Join(decoy, ".git", "objects"), "GIT_COMMON_DIR": filepath.Join(decoy, ".git"),
			}

			dir := fixture(t, "r10-make-gen")
			repository, err := snapshot(filepath.Join(decoy, ".git"))
			if err != nil {
				t.Fatal(err)
			}
			tree, err := snapshot(decoy)
			if err != nil {
				t.Fatal(err)
			}

			for _, key := range keys {
				t.Setenv(key, values[key]) // cleanup restores the inherited environment
				if name != key && name != "all" {
					if err := os.Unsetenv(key); err != nil {
						t.Fatal(err)
					}
				}
			}

			// Negative control: bypass run's environment filtering. This recipe must
			// refuse before it writes anything or invokes git against the decoy.
			broken := exec.CommandContext(t.Context(), "make", "gen")
			broken.Dir = dir
			if out, err := broken.CombinedOutput(); err == nil || !strings.Contains(string(out), "gen: a git variable is set") {
				t.Fatalf("unsanitized child: %v, want the recipe's git-variable refusal:\n%s", err, out)
			}

			violatesWith(t, name, dir, makeGen, "R10", "make gen changes the tree: modified pkg/a/version.gen.go")

			if got, err := snapshot(filepath.Join(decoy, ".git")); err != nil || got != repository {
				t.Errorf("%s: the decoy repository changed (%v)", name, err)
			}

			if got, err := snapshot(decoy); err != nil || got != tree {
				t.Errorf("%s: the decoy work tree changed (%v)", name, err)
			}
		})
	}
}

// make gen in the copy gets BIN of the work tree for its pinned tools. The copy keeps the modification times, so a
// timestamp rule of the Makefile sees an up-to-date tool as up to date; a make gen that still writes into the work
// tree (outside .cache/ and .git/) exits 2 naming the file. Not parallel with the variable-setting tests.
func TestR10MakeGenNeverWritesIntoTheWorkTree(t *testing.T) {
	older, newer := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)

	for _, test := range []struct {
		name          string
		gomod, tool   time.Time
		code          int
		want, content string
	}{
		{"tool up to date", older, newer, kit.ExitClean, "R10: ok, 1 generated files", "pinned\n"},
		{"tool out of date", newer, older, kit.ExitCannotRun, "structure: R10: make gen wrote into the work tree: bin/tool", "rebuilt\n"},
	} {
		dir := fixture(t, "r10-make-gen-bin")
		tool := filepath.Join(dir, "bin", "tool")

		if err := errors.Join(os.Mkdir(filepath.Dir(tool), 0o700), os.WriteFile(tool, []byte("pinned\n"), 0o600),
			os.Chtimes(tool, test.tool, test.tool), os.Chtimes(filepath.Join(dir, "go.mod"), test.gomod, test.gomod)); err != nil {
			t.Fatal(err)
		}

		code, out := checkWith(t, dir, makeGen)
		if data, err := os.ReadFile(tool); code != test.code || !hasLine(out, test.want) || err != nil || string(data) != test.content {
			t.Errorf("%s: exit code %d, want %d and %q; bin/tool %q (%v):\n%s", test.name, code, test.code, test.want, data, err, out)
		}
	}

	// An injected generator that creates, edits or deletes a file of the work tree itself, ignored ones too.
	for _, change := range []struct{ name, file, content string }{
		{"created", "bin/new", "new\n"}, {"edited", "pkg/a/version.gen.go", "edited\n"}, {"deleted", "pkg/a/version.gen.go", ""},
	} {
		code, out := checkWith(t, fixture(t, "r10-edited-generated"), func(_ context.Context, root, _ string) error {
			path := filepath.Join(root, filepath.FromSlash(change.file))
			if change.content == "" {
				return os.Remove(path)
			}

			return errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(change.content), 0o600))
		})
		_, written, _ := strings.Cut(out, "make gen wrote into the work tree: ")
		if want := change.file; code != kit.ExitCannotRun || !slices.Contains(strings.Split(strings.TrimSpace(written), ", "), want) || anyRule(out) {
			t.Errorf("%s: exit code %d, want 2 and %q:\n%s", change.name, code, want, out)
		}
	}
}

// The real make gen (on fixtures only) runs in the copy without inherited git variables and with
// GOPROXY=off and GOFLAGS=-mod=readonly; a generator that fails or needs a download exits 2, quoting at most 20
// lines of its stderr without the path of the copy or of the home directory. Not parallel: it sets variables.
func TestR10MakeGenRunsInTheCopyWithoutDownloads(t *testing.T) {
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "index")) // would point git at another index
	t.Setenv("GOPRIVATE", "example.com/absent")                     // would send the download past GOPROXY=off

	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(name, "http://127.0.0.1:9")
	}

	dir := fixture(t, "r10-make-gen")
	violatesWith(t, "r10-make-gen", dir, makeGen, "R10", "make gen changes the tree: modified pkg/a/version.gen.go")

	if err := os.WriteFile(filepath.Join(dir, "pkg", "a", "version.gen.go"), []byte("package a; const Version = \"generated\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, out := checkWith(t, dir, makeGen); code != kit.ExitClean || !hasLine(out, "R10: ok, 1 generated files") {
		t.Errorf("r10-make-gen regenerated: exit code %d, want 0:\n%s", code, out)
	}

	home, _ := os.UserHomeDir()
	temp, _ := filepath.EvalSymlinks(os.TempDir())

	code, out := checkWith(t, fixture(t, "r10-make-gen-fails"), makeGen)
	if code != kit.ExitCannotRun || strings.Count(out, "gen line ") > maxLines || !strings.Contains(out, "gen line 30 in <temp>") ||
		strings.Contains(out, "gen line 1 in") || strings.Contains(out, home) || strings.Contains(out, temp) || hasLine(out, "R10: ") {
		t.Errorf("r10-make-gen-fails: exit code %d, want 2 and the last lines of stderr without paths:\n%s", code, out)
	}

	code, out = checkWith(t, fixture(t, "r10-make-gen-download"), makeGen)
	if want := "module lookup disabled by GOPROXY=off"; code != kit.ExitCannotRun || !strings.Contains(out, want) || hasLine(out, "R10: ") {
		t.Errorf("r10-make-gen-download: exit code %d, want 2 and %q:\n%s", code, want, out)
	}
}

// GOPROXY=off covers the go command only. make gen also gets a proxy on a closed local port, whatever the
// environment names, and npm and pnpm in offline mode, so a generator that honours these cannot download either.
// Not parallel: it sets variables.
func TestR10MakeGenPointsOtherToolsAtNoNetwork(t *testing.T) {
	want := map[string]string{"npm_config_offline": "true", "COREPACK_ENABLE_NETWORK": "0", "NO_PROXY": "", "no_proxy": ""}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		want[name] = "http://127.0.0.1:9"
	}

	recipe := "gen:\n"

	for _, name := range slices.Sorted(maps.Keys(want)) {
		t.Setenv(name, "http://proxy.example.com")

		recipe += fmt.Sprintf("\t@test \"$$%s\" = '%s' || (echo \"gen: %s=$$%s\" >&2; exit 1)\n", name, want[name], name, name)
	}

	dir := fixture(t, "r10-edited-generated")
	makefile := recipe + "\ngenerated: gen\n\t@git diff --exit-code -- '*.gen.go'\n"

	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, out := checkWith(t, dir, makeGen); code != kit.ExitClean || !hasLine(out, "R10: ok, 1 generated files") {
		t.Errorf("exit code %d, want 0 and R10 ok:\n%s", code, out)
	}
}

// A graph that cannot be loaded, or a Go file that no loaded graph builds, is never a pass. The message has at most
// 20 lines in all, and it carries no path of the machine.
func TestUnloadableGraphFailsClosed(t *testing.T) {
	t.Parallel()

	home, _ := os.UserHomeDir()

	if runtime.GOOS == "aix" { // the graph of the host would build the file of unbuilt-platform
		t.Errorf("the fixture unbuilt-platform needs a host other than aix")
	}

	for _, test := range []struct{ name, want, notWant string }{
		{"unloadable", "found packages a (a.go) and b (b.go)", ""},
		{"unloadable-windows", "cannot be loaded on windows/amd64", "cannot be loaded on linux/amd64"},
		{"no-go-mod", "directory prefix . does not contain main module", ""}, // GOWORK=off: no workspace names one
		{"not-in-cache", "GOPROXY=off", ""},
		{"many-problems", " more lines", ""},
		{"many-stderr", " earlier lines left out", ""}, // go list fails: the cap holds for the whole message
		{"unbuilt-custom-tag", "\n  pkg/b/b_release.go", ""},
		{"unbuilt-platform", "\n  pkg/b/b_other.go", ""},           // aix/ppc64: no host of the project
		{"unbuilt-package", "\n  internal/release/release.go", ""}, // go list ./... skips it silently
		{"unbuilt-nested-module", "\n  cmd/x/x.go", ""},            // a second module: in no graph
		{"unbuilt-cgo", "\n  pkg/b/b_cgo.go", ""},                  // loaded with CGO_ENABLED=0
		// Built as a dependency, so its non-test file is checked; its test file is not.
		{"unbuilt-replaced-module-test", "\n  internal/shim/shim_test.go", "shim/shim.go"},
	} {
		dir := fixture(t, test.name)
		resolved, _ := filepath.EvalSymlinks(dir)

		var stdout, stderr bytes.Buffer

		code := Run(t.Context(), dir, unchanged, &stdout, &stderr)
		out := stdout.String() + stderr.String()

		if code != kit.ExitCannotRun || !strings.Contains(out, test.want) || anyRule(out) {
			t.Errorf("%s: exit code %d, want 2, %q and no rule result:\n%s", test.name, code, test.want, out)
		}

		if test.notWant != "" && strings.Contains(out, test.notWant) || strings.Count(stderr.String(), "\n") > maxLines {
			t.Errorf("%s: %q, or more than %d lines on stderr:\n%s", test.name, test.notWant, maxLines, out)
		}

		for _, path := range []string{dir, resolved, home, os.TempDir()} {
			if path != "" && strings.Contains(out, path) {
				t.Errorf("%s: the output contains the path %s:\n%s", test.name, path, out)
			}
		}
	}
}

// Nothing is downloaded, whatever the go environment says. The go command fetches a module that GOPRIVATE
// or GONOPROXY matches directly, past GOPROXY=off, and an empty variable falls back to the go env file (GOENV). The
// proxy variables point at a closed local port, so that a fetch the check does not stop fails without the network,
// with another message. Not parallel: it sets variables of the process.
func TestNothingIsDownloadedWhateverTheGoEnvironmentSays(t *testing.T) {
	goenv := filepath.Join(t.TempDir(), "go.env")
	if err := os.WriteFile(goenv, []byte("GOPRIVATE=example.com/absent\nGONOPROXY=example.com/absent\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		vars []string
	}{
		{"GOPRIVATE", []string{"GOPRIVATE", "example.com/absent"}},
		{"GONOPROXY", []string{"GONOPROXY", "example.com/absent"}},
		{"go env file", []string{"GOPRIVATE", "", "GONOPROXY", "", "GOENV", goenv}}, // empty: the file decides
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
				t.Setenv(name, "http://127.0.0.1:9")
			}

			t.Setenv("NO_PROXY", "")
			t.Setenv("no_proxy", "")

			for i := 0; i+1 < len(test.vars); i += 2 {
				t.Setenv(test.vars[i], test.vars[i+1])
			}

			code, out := check(t, fixture(t, "not-in-cache"))
			if want := "module lookup disabled by GOPROXY=off"; code != kit.ExitCannotRun || !strings.Contains(out, want) {
				t.Errorf("exit code %d, want 2 and %q (no direct fetch):\n%s", code, want, out)
			}
		})
	}
}

// Messages never carry the work tree, the temporary directory or the home directory, also with links resolved.
func TestRedactorStripsWorkTreeTemporaryAndHomeDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	home, homeErr := os.UserHomeDir()

	got := redactor(dir)(dir + "/a " + resolved + "/b " + os.TempDir() + "/c " + home + "/d")
	if want := "<work tree>/a <work tree>/b <temp>/c ~/d"; errors.Join(err, homeErr) != nil || got != want {
		t.Errorf("redact = %q, want %q (%v, %v)", got, want, err, homeErr)
	}
}

// An error of go list quotes at most the last 20 lines of its stderr.
func TestGoListErrorQuotesAtMost20LinesOfStderr(t *testing.T) {
	t.Parallel()

	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("nosuch/q%02d", i))
	}

	_, err := goList(t.Context(), repositoryRoot, []string{"GOPROXY=off"}, names...)
	if err == nil || !strings.Contains(err.Error(), "nosuch/q") || strings.Count(err.Error(), "\n")+1 > maxLines {
		t.Errorf("goList: %v; want an error with at most %d lines", err, maxLines)
	}
}

// makeRule is a rule of the Makefile: its prerequisites and its recipe lines, trimmed.
type makeRule struct{ prerequisites, recipe []string }

// makeRules reads the explicit rules "target: prerequisites ## help" and their tab-indented recipes. It knows only
// the forms the Makefile uses, and those that would hide a rule: a continued line is one line, the body of a define
// block is text, and the rules of a "target::" add up. A variable assignment ("NAME := value") is not a rule, and
// neither is a target-specific assignment ("target: [export|override] NAME [:+?]= value", an "=" before any "#"),
// which neither starts nor replaces the rule of its target. It does not evaluate conditionals or includes.
func makeRules(text string) map[string]makeRule {
	rules := map[string]makeRule{}
	target, defines := "", 0

	for _, line := range makeLines(text) {
		if strings.HasPrefix(line, "\t") && target != "" {
			r := rules[target]
			r.recipe = append(r.recipe, strings.TrimSpace(line))
			rules[target] = r

			continue
		}

		target = ""

		code, _, _ := strings.Cut(line, "#")
		words := strings.Fields(strings.NewReplacer("override ", "", "export ", "").Replace(code))

		switch {
		case len(words) > 0 && words[0] == "define":
			defines++
		case defines > 0:
			if len(words) > 0 && words[0] == "endef" {
				defines--
			}
		default:
			name, rest, isRule := strings.Cut(code, ":")
			if !isRule || name == "" || strings.ContainsAny(name, " \t$") || strings.Contains(rest, "=") {
				continue
			}

			prerequisites, isDouble := strings.CutPrefix(rest, ":")
			r := makeRule{prerequisites: strings.Fields(prerequisites)}

			if isDouble {
				r.prerequisites = append(rules[name].prerequisites, r.prerequisites...)
				r.recipe = rules[name].recipe
			}

			target, rules[name] = name, r
		}
	}

	return rules
}

// makeLines returns the lines of a Makefile without their newline; a line that ends in an odd number of backslashes
// is joined with the next one by a space, as make does outside recipes. In a recipe the shell joins them.
func makeLines(text string) []string {
	var lines []string

	continued := false

	for line := range strings.Lines(strings.ReplaceAll(text, "\r\n", "\n")) {
		line = strings.TrimSuffix(line, "\n")
		continues := (len(line)-len(strings.TrimRight(line, `\`)))%2 == 1

		if continues {
			line = strings.TrimRight(strings.TrimSuffix(line, `\`), " \t")
		}

		if continued {
			lines[len(lines)-1] += " " + strings.TrimSpace(line)
		} else {
			lines = append(lines, line)
		}

		continued = continues
	}

	return lines
}

// reaches reports whether make target runs want: want is target or a prerequisite of it, at any depth.
func reaches(rules map[string]makeRule, target, want string) bool {
	seen := map[string]bool{}

	for queue := []string{target}; len(queue) > 0; queue = queue[1:] {
		if queue[0] == want {
			return true
		}

		if !seen[queue[0]] {
			seen[queue[0]] = true
			queue = append(queue, rules[queue[0]].prerequisites...)
		}
	}

	return false
}

// ciJob returns the lines of a job of a GitHub workflow, trimmed, from its key at an indent of two spaces to the
// next line at that indent or less.
func ciJob(workflow, job string) []string {
	var lines []string

	in := false

	for line := range strings.Lines(strings.ReplaceAll(workflow, "\r\n", "\n")) {
		line = strings.TrimRight(line, "\n")
		indent := len(line) - len(strings.TrimLeft(line, " "))

		switch {
		case line != "" && indent <= 2:
			in = line == "  "+job+":"
		case in:
			lines = append(lines, strings.TrimSpace(line))
		}
	}

	return lines
}

// wiring returns what keeps the structure check from running in every gate: make lint and make check reach lint-repo, which
// builds the repo-checks binary first, fetches the dependencies of the module, and then calls the binary with
// "structure" (no "-" that ignores the exit code, no "|| true"); no .IGNORE and no MAKEFLAGS option that ignores
// errors (a short option could be -i, so only long options pass); and the job structure of ci.yml, under that
// status-check name, runs make lint-repo with no condition, no dependency on a job that could be skipped, and no
// ignored failure. test-go fetches the dependencies before its first go test, for the structure tests.
func wiring(makefile, workflow string) []string {
	var problems []string

	rules := makeRules(makefile)
	for _, target := range []string{"lint", "check"} {
		if !reaches(rules, target, "lint-repo") {
			problems = append(problems, "make "+target+" does not run lint-repo")
		}
	}

	if !slices.Contains(rules["lint-repo"].prerequisites, "repo-checks") {
		problems = append(problems, "lint-repo does not build the binary first")
	}

	if !slices.Contains(rules["repo-checks"].recipe, `@$(GO) build -o "$(CHECKS)" ./tools/repo-checks`) {
		problems = append(problems, "repo-checks does not build $(CHECKS) from ./tools/repo-checks")
	}

	recipe := rules["lint-repo"].recipe

	run := slices.Index(recipe, `@"$(CHECKS)" structure`)
	if run < 0 {
		problems = append(problems, `lint-repo does not run @"$(CHECKS)" structure`)
	}

	if i := slices.Index(recipe, "@$(GO) mod download"); i < 0 || i > run {
		problems = append(problems, "lint-repo does not run @$(GO) mod download before structure")
	}

	// The structure tests in make test load the module on four platforms with GOPROXY=off as well; the jobs that run
	// make test do not run lint-repo, so test-go fetches the dependencies before its first go test.
	test := rules["test-go"].recipe
	first := slices.IndexFunc(test, func(line string) bool { return strings.Contains(line, "$(GO) test ") })

	if i := slices.Index(test, "@$(GO) mod download"); i < 0 || first < 0 || i > first {
		problems = append(problems, "test-go does not run @$(GO) mod download before go test")
	}

	if _, ok := rules[".IGNORE"]; ok {
		problems = append(problems, "the Makefile ignores errors with .IGNORE")
	}

	for line := range strings.Lines(makefile) {
		if name, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "="); ok && strings.HasPrefix(name, "MAKEFLAGS") {
			for _, option := range strings.Fields(value) {
				if !strings.HasPrefix(option, "--") || option == "--ignore-errors" {
					problems = append(problems, "MAKEFLAGS has an option that may ignore errors: "+option)
				}
			}
		}
	}

	job := ciJob(workflow, "structure")
	if !slices.Contains(job, "name: structure") || !slices.Contains(job, "run: make lint-repo") {
		problems = append(problems, "ci.yml has no job structure that runs make lint-repo")
	}

	for _, line := range job {
		line = strings.TrimPrefix(line, "- ")
		if strings.HasPrefix(line, "if:") || strings.HasPrefix(line, "continue-on-error:") || strings.HasPrefix(line, "needs:") {
			problems = append(problems, "the job structure has a condition, a dependency or ignores a failure: "+line)
		}
	}

	return problems
}

// make lint and make check run the check through the built repo-checks binary, and the
// job ci / structure runs it. Each negative control breaks one link of that chain and must be caught.
func TestStructureRunsInMakeLintMakeCheckAndTheCIJob(t *testing.T) {
	t.Parallel()

	makefile, err := os.ReadFile(filepath.Join(repositoryRoot, "Makefile"))
	workflow, errCI := os.ReadFile(filepath.Join(repositoryRoot, ".github", "workflows", "ci.yml"))

	if err = errors.Join(err, errCI); err != nil {
		t.Fatal(err)
	}

	if problems := wiring(string(makefile), string(workflow)); len(problems) > 0 {
		t.Errorf("the repository: %q, want none", problems)
	}

	const run, job, step = "\t@\"$(CHECKS)\" structure\n", "  structure:\n    name: structure\n", "      - name: Repository layout"

	const download = "\t@$(GO) mod download\n"

	// The rule lines of lint and check as the Makefile has them; the controls drop a prerequisite from each.
	lintLine, checkLine := ruleLine(string(makefile), "lint"), ruleLine(string(makefile), "check")

	for _, control := range []struct{ name, file, old, new string }{
		{"no structure in lint-repo", "Makefile", run, ""},
		{"exit code ignored", "Makefile", run, "\t-@\"$(CHECKS)\" structure\n"},
		{"exit code swallowed", "Makefile", run, "\t@\"$(CHECKS)\" structure || true\n"},
		{"behind a continued line", "Makefile", run, "\t@true || \\\n" + run},
		{"lint-repo only in a comment of lint", "Makefile", lintLine, strings.Replace(lintLine, " lint-repo", " # lint-repo", 1)},
		{"go run instead of the binary", "Makefile", run, "\t@$(GO) run ./tools/repo-checks structure\n"},
		{"binary not built", "Makefile", "lint-repo: repo-checks\n", "lint-repo:\n"},
		{"lint without lint-repo", "Makefile", lintLine, strings.Replace(lintLine, " lint-repo", "", 1)},
		{"check without lint", "Makefile", checkLine, strings.Replace(checkLine, " lint ", " ", 1)},
		{"job runs another target", "ci", "run: make lint-repo\n", "run: make lint-go\n"},
		{"job renamed", "ci", job, "  structure:\n    name: layout\n"},
		{"job skipped", "ci", job, job + "    if: false\n"},
		{"job may fail", "ci", job, job + "    continue-on-error: true\n"},
		{"step skipped, condition first", "ci", step, "      - if: false\n        name: Repository layout"},
		{"step may fail, first key", "ci", step, "      - continue-on-error: true\n        name: Repository layout"},
		{"step in another job", "ci", "  structure:\n", "  structure-old:\n"},
		{"no module download", "Makefile", download + run, run},
		{"download after the check", "Makefile", download + run, run + download},
		{"tests without the download", "Makefile", "test-go:\n" + download, "test-go:\n"},
		{"tests before the download", "Makefile", "test-go:\n" + download, "test-go:\n\t@$(GO) test ./pkg/...\n" + download},
		{"make ignores errors", "Makefile", "MAKEFLAGS += --no-builtin-rules", "MAKEFLAGS += -i --no-builtin-rules"},
		{"make ignores errors, long", "Makefile", "MAKEFLAGS += --no-builtin-rules", "MAKEFLAGS += --ignore-errors --no-builtin-rules"},
		{"make ignores lint-repo", "Makefile", lintLine, ".IGNORE: lint-repo\n\n" + lintLine},
		{"job needs a job", "ci", job, job + "    needs: [lint-type]\n"},
	} {
		texts := map[string]string{"Makefile": string(makefile), "ci": string(workflow)}
		if strings.Count(texts[control.file], control.old) != 1 {
			t.Errorf("%s: %q is not once in %s, so the control tests nothing", control.name, control.old, control.file)

			continue
		}

		texts[control.file] = strings.Replace(texts[control.file], control.old, control.new, 1)
		if problems := wiring(texts["Makefile"], texts["ci"]); len(problems) == 0 {
			t.Errorf("%s: not caught", control.name)
		}
	}
}

// ruleLine returns the first line of the Makefile that starts the rule of target, with its newline, or "" without one.
func ruleLine(makefile, target string) string {
	for line := range strings.Lines(makefile) {
		if strings.HasPrefix(line, target+":") {
			return line
		}
	}

	return ""
}

// A target-specific variable line after a rule (the Makefile's "lint-repo: export PATH = ...") is an assignment:
// the rule's prerequisites and recipe survive it, and a recipe line after it is not added to the rule.
func TestMakeRulesIgnoresTargetSpecificVariables(t *testing.T) {
	t.Parallel()

	const rule = "lint-repo: repo-checks ## help\n\t@step one\n\t@step two\n"

	for _, assignment := range []string{
		"lint-repo: export PATH = /bin\n", "lint-repo: override X := y\n", "lint-repo: X ?= y ## not help\n",
		"lint-repo: X += y\n", "lint-repo:X=y\n",
	} {
		got := makeRules(rule + "\n" + assignment + "\t@not a recipe line\n")["lint-repo"]
		want := makeRule{prerequisites: []string{"repo-checks"}, recipe: []string{"@step one", "@step two"}}

		if !slices.Equal(got.prerequisites, want.prerequisites) || !slices.Equal(got.recipe, want.recipe) {
			t.Errorf("after %q: got %+v, want %+v", assignment, got, want)
		}
	}

	if got := makeRules(rule)["lint-repo"]; len(got.recipe) != 2 {
		t.Errorf("without an assignment: recipe %q, want two lines, so the control above tests something", got.recipe)
	}
}

// The forms of make beyond a one-line rule: a continued line is one line, the body of a define block is text, the
// recipes of a "::" target all count, and a comment names no prerequisite. Read line by line, most of these texts
// would show a prerequisite or a recipe line that make does not run.
func TestMakeRulesReadsContinuationsDefinesAndDoubleColons(t *testing.T) {
	t.Parallel()

	const rule = "lint: a\n\t@step\n"

	step := makeRule{prerequisites: []string{"a"}, recipe: []string{"@step"}}

	for _, test := range []struct {
		name, text string
		want       makeRule
	}{
		{"continued prerequisites", "lint: a \\\n\tb \\\n  c ## help\n\t@step\n", makeRule{[]string{"a", "b", "c"}, []string{"@step"}}},
		{"continued prerequisites, CRLF", "lint: a \\\r\n\tb\r\n\t@step\r\n", makeRule{[]string{"a", "b"}, []string{"@step"}}},
		{"continued recipe line", "lint: a\n\t@true || \\\n\t@step\n\t@next\n", makeRule{[]string{"a"}, []string{"@true || @step", "@next"}}},
		{"an escaped backslash continues nothing", "lint: a\n\t@echo \\\\\n\t@step\n", makeRule{[]string{"a"}, []string{`@echo \\`, "@step"}}},
		{"continued comment", rule + "# old: \\\nlint: b\n\t@other\n", step},
		{"comment after the prerequisites", "lint: a # b\n\t@step\n", step},
		{"continued assignment", rule + "X = 1 \\\nlint: b\n", step},
		{"define", rule + "define TEXT\nlint: b\n\t@other\nendef\n", step},
		{"define with a modifier, nested", rule + "override define TEXT =\ndefine INNER\nendef\nlint: b\nendef # TEXT\n", step},
		{"define without an end", rule + "define TEXT\nlint: b\n", step},
		{"rule after a define", "define TEXT\nlint: b\nendef\n" + rule, step},
		{"a target named like the keyword", "define: b\n" + rule, step},
		{"double colon", "lint:: a\n\t@step\nlint:: b ## help\n\t@next\n", makeRule{[]string{"a", "b"}, []string{"@step", "@next"}}},
		{"double-colon assignment", rule + "lint ::= b\nlint::=b\n", step},
	} {
		got := makeRules(test.text)["lint"]
		if !slices.Equal(got.prerequisites, test.want.prerequisites) || !slices.Equal(got.recipe, test.want.recipe) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}

// The limits of go list, through goList: at most 10 minutes and 256 MiB; a cancelled context or the limit on time
// stops it, and output beyond the limit fails the write, and with it the child process. The same call within the
// limits succeeds, so each failure comes from its limit.
func TestGoListLimitsOnTimeAndOutput(t *testing.T) {
	t.Parallel()

	if timeout > 10*time.Minute || maxOutput > 256<<20 {
		t.Errorf("timeout %v, maxOutput %d bytes; want at most 10 minutes and 256 MiB", timeout, maxOutput)
	}

	if out, err := goList(t.Context(), repositoryRoot, nil, "-json", "std"); err != nil || len(out) <= 1<<10 {
		t.Errorf("goList -json std within the limits: %d bytes, %v; want more than 1 KiB and no error", len(out), err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if out, err := goList(ctx, repositoryRoot, nil, "std"); err == nil || len(out) > 0 {
		t.Errorf("goList with a cancelled context: %d bytes, %v; want an error and no output", len(out), err)
	}

	ctx = withLimits(t.Context(), limits{time: time.Nanosecond, output: maxOutput})
	if out, err := goList(ctx, repositoryRoot, nil, "std"); err == nil || len(out) > 0 {
		t.Errorf("goList with a limit of 1 ns: %d bytes, %v; want an error and no output", len(out), err)
	}

	ctx = withLimits(t.Context(), limits{time: timeout, output: 1 << 10})
	if out, err := goList(ctx, repositoryRoot, nil, "-json", "std"); err == nil || len(out) > 0 {
		t.Errorf("goList with a limit of 1 KiB: %d bytes, %v; want an error and no output", len(out), err)
	}

	c := capped{max: maxOutput}
	if n, err := c.Write(make([]byte, maxOutput+1)); err == nil || n != 0 || c.buf.Len() != 0 {
		t.Errorf("a write beyond maxOutput: %d bytes, %v; want 0 and an error", n, err)
	}

	if n, err := c.Write([]byte("{}")); err != nil || n != 2 {
		t.Errorf("a write within maxOutput: %d bytes, %v; want 2 and no error", n, err)
	}
}

// git and make gen run within the limits of the context as well, and an error keeps the end of stderr and counts the
// lines it leaves out. The same command within the limits succeeds, so each failure comes from its limit.
func TestRunLimitsOnTimeAndOutput(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	makefile := "loud:\n\t@printf '%2000s' x\n\nfails:\n\t@i=0; while [ $$i -lt 30 ]; do i=$$((i+1)); echo \"line $$i.\" >&2; done; exit 1\n"

	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		limits limits
		ok     bool
	}{
		{"within the limits", limits{time: timeout, output: maxOutput}, true},
		{"1 ns", limits{time: time.Nanosecond, output: maxOutput}, false},
		{"1 KiB", limits{time: timeout, output: 1 << 10}, false},
	} {
		out, err := run(withLimits(t.Context(), test.limits), dir, "make", "loud")
		if (err == nil) != test.ok || (len(out) == 2000) != test.ok {
			t.Errorf("%s: %d bytes, %v; want success %v", test.name, len(out), err, test.ok)
		}
	}

	_, err := run(t.Context(), dir, "make", "fails")
	if err == nil || !strings.Contains(err.Error(), "earlier lines left out") || !strings.Contains(err.Error(), "line 30.") ||
		strings.Contains(err.Error(), "line 1.") || strings.Count(err.Error(), "\n")+1 > maxLines {
		t.Errorf("run: %v; want the last lines of stderr, at most %d, and the count of the others", err, maxLines)
	}
}

// A stopped make gen does not hold the check until the commands it started end: they inherit its output, and the
// check waits for that only for a short time. The recipe marks its start, so that it is stopped while it runs, and
// its end, which the check must not have waited for.
func TestRunDoesNotWaitForTheChildrenOfAStoppedProcess(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte("gen:\n\t@: > started; sleep 60; : > ended\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
				cancel()
			}

			time.Sleep(10 * time.Millisecond)
		}
	}()

	_, err := run(ctx, dir, "make", "gen")
	_, started := os.Stat(filepath.Join(dir, "started"))

	if _, ended := os.Stat(filepath.Join(dir, "ended")); err == nil || started != nil || !errors.Is(ended, fs.ErrNotExist) {
		t.Errorf("run: %v; started: %v, ended: %v; want an error before the recipe ends", err, started, ended)
	}
}

// load, the real path, runs go list with the limits of its context, and without them with 10 minutes and 256 MiB: a
// load with a limit of 1 ns or of 1 KiB fails, and the same load within the limits succeeds, so each failure comes
// from its limit and load cannot pass other limits to go list.
func TestLoadPassesItsLimitsToGoList(t *testing.T) {
	t.Parallel()

	if got := limitsOf(t.Context()); got != (limits{time: 10 * time.Minute, output: 256 << 20}) {
		t.Errorf("limitsOf without limits = %+v, want 10 minutes and 256 MiB", got)
	}

	dir, err := filepath.EvalSymlinks(fixture(t, "base"))
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		limits limits
		ok     bool
	}{
		{"within the limits", limits{time: timeout, output: maxOutput}, true},
		{"1 ns", limits{time: time.Nanosecond, output: maxOutput}, false},
		{"1 KiB", limits{time: timeout, output: 1 << 10}, false},
	} {
		g, err := load(withLimits(t.Context(), test.limits), dir, "linux/amd64")
		if (err == nil) != test.ok || (g != nil) != test.ok {
			t.Errorf("%s: load = %v, %v; want success %v", test.name, g != nil, err, test.ok)
		}
	}
}

// The whole check hands the limits of its context to every load: within them the clean base passes, and with a limit
// of 1 ns or of 1 KiB no import graph loads, on no platform, so the check exits 2 without a rule result.
func TestCheckPassesItsLimitsToEveryLoad(t *testing.T) {
	t.Parallel()

	dir := fixture(t, "base")

	for _, test := range []struct {
		name   string
		limits limits
		code   int
	}{
		{"within the limits", limits{time: timeout, output: maxOutput}, kit.ExitClean},
		{"1 ns", limits{time: time.Nanosecond, output: maxOutput}, kit.ExitCannotRun},
		{"1 KiB", limits{time: timeout, output: 1 << 10}, kit.ExitCannotRun},
	} {
		var stdout, stderr bytes.Buffer

		code := Run(withLimits(t.Context(), test.limits), dir, unchanged, &stdout, &stderr)
		message, _, _ := strings.Cut(stderr.String(), ", so no rule was checked")
		failed := test.code == kit.ExitCannotRun

		if code != test.code || anyRule(stdout.String()) == failed {
			t.Errorf("%s: exit code %d, want %d:\n%s%s", test.name, code, test.code, stdout.String(), stderr.String())
		}

		for _, platform := range []string{"darwin/arm64", "linux/amd64", "windows/amd64"} {
			if strings.Contains(message, platform) != failed {
				t.Errorf("%s: %s named as failed = %v, want %v:\n%s", test.name, platform, !failed, failed, stderr.String())
			}
		}
	}
}

// A failure of go list keeps the end of its stderr, where the go command names the cause, in the order go wrote it:
// cutting the message at its head would drop the last of the 30 unknown directives.
func TestGoListErrorKeepsTheCauseInItsOrder(t *testing.T) {
	t.Parallel()

	code, out := check(t, fixture(t, "many-stderr"))

	var seen []int

	for line := range strings.Lines(out) {
		var n int
		if _, after, ok := strings.Cut(line, "unknown directive: bad"); ok && len(after) >= 2 {
			_, _ = fmt.Sscanf(after[:2], "%d", &n)
			seen = append(seen, n)
		}
	}

	if code != kit.ExitCannotRun || len(seen) == 0 || seen[len(seen)-1] != 30 || !slices.IsSorted(seen) ||
		!strings.Contains(out, "earlier lines left out") {
		t.Errorf("exit code %d, directives %v; want 2, the directives in ascending order up to bad30, and the count "+
			"of the lines left out:\n%s", code, seen, out)
	}
}

// No line of a message is longer than 4 KiB, whatever one line of go list's stderr holds: a directive of 100 KiB in
// go.mod, which the go command echoes, is cut, and the cut says how much it left out.
func TestMessageLinesAreCutAt4KiB(t *testing.T) {
	t.Parallel()

	dir := fixture(t, "base")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/secruna/secruna\n\ngo 1.27.0\n\n"+
		strings.Repeat("x", 100<<10)+" y\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := check(t, dir)

	longest := slices.MaxFunc(strings.Split(out, "\n"), func(a, b string) int { return len(a) - len(b) })
	if code != kit.ExitCannotRun || len(longest) > 4<<10+64 || !strings.Contains(out, "bytes cut") {
		t.Errorf("exit code %d, longest line %d bytes; want 2, at most 4 KiB and a note of the cut:\n%.300s", code,
			len(longest), out)
	}

	// cut stops at the start of a character: a line of 4 KiB minus one byte and a two-byte character keeps neither
	// byte of the character.
	if got := cut(strings.Repeat("x", maxLineLen-1) + "é"); !strings.HasPrefix(got, strings.Repeat("x", maxLineLen-1)+" ... (2 bytes cut)") {
		t.Errorf("cut splits a character: %q", got[maxLineLen-8:])
	}
}

// A long line is cut after redaction: a cut first could split a path, and the redactor would miss the part that
// stays. The directive holds the path of the tree over and over, so that such a cut would fall into one of the copies.
func TestMessageLinesAreCutAfterRedaction(t *testing.T) {
	t.Parallel()

	dir := fixture(t, "base")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/secruna/secruna\n\ngo 1.27.0\n\n"+
		strings.Repeat(dir+"x", 1000)+" y\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out := check(t, dir)
	if code != kit.ExitCannotRun || !strings.Contains(out, "<work tree>x<work tree>x") || !strings.Contains(out, "bytes cut") {
		t.Fatalf("exit code %d; want 2, the redacted path and a note of the cut:\n%.300s", code, out)
	}

	// What is left of the last copy is a part of "<work tree>x", never of the path or of the temporary directory.
	kept, _, _ := strings.Cut(out, " ... (")
	if tail := kept[strings.LastIndex(kept, "<work tree>x")+len("<work tree>x"):]; !strings.HasPrefix("<work tree>x", tail) {
		t.Errorf("the cut line ends in %q, want a part of %q", tail, "<work tree>x")
	}
}

// sabotageTags reads at most maxHeader bytes of a file: a constraint after them is not seen, so its file stays
// unbuilt and fails the check. A file that cannot be opened gives no tag.
func TestSabotageTagsReadsAtMostTheHeaderOfAFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	padding := "// " + strings.Repeat("x", maxHeader) + "\n"

	err := errors.Join(
		os.WriteFile(filepath.Join(dir, "a.go"), []byte("//go:build sabotage_a\n\npackage a\n"), 0o600),
		os.WriteFile(filepath.Join(dir, "b.go"), []byte(padding+"//go:build sabotage_b\n\npackage a\n"), 0o600),
	)
	if got := sabotageTags(dir, []string{"a.go", "b.go", "absent.go"}); err != nil || got != "sabotage_a" {
		t.Errorf("sabotageTags = %q (%v), want sabotage_a only", got, err)
	}
}
