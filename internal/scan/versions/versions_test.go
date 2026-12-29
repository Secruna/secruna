// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestMain turns the test binary into a fake client when it is started as
// "<dir>/<program> --version". What the fake does is named by its
// directory: "version" prints a version, "sleep" sleeps 5 s, "env" writes
// its environment to env.out, "sentinel" creates the file sentinel. No
// shell is involved anywhere.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		os.Exit(fakeClient(os.Args[0]))
	}

	os.Exit(m.Run())
}

func fakeClient(self string) int {
	dir := filepath.Dir(self)

	switch filepath.Base(dir) {
	case "sleep":
		time.Sleep(5 * time.Second)
	case "env":
		environ := os.Environ()                                                                                         //nolint:forbidigo // the fake client reports the environment it was started with (criterion 5)
		if err := os.WriteFile(filepath.Join(dir, "env.out"), []byte(strings.Join(environ, "\n")), 0o600); err != nil { //nolint:gosec // G703: the fake writes next to itself in a test directory
			return 3
		}
	case "sentinel":
		if err := os.WriteFile(filepath.Join(dir, "sentinel"), nil, 0o600); err != nil { //nolint:gosec // G703: the fake writes next to itself in a test directory
			return 3
		}
	}

	_, _ = io.WriteString(os.Stdout, "2.0.14 (Claude Code)\n")

	return 0
}

// exe is the file name of program: with .exe on Windows, where Detect
// looks for that name.
func exe(program string) string {
	if runtime.GOOS == "windows" {
		return program + ".exe"
	}

	return program
}

// fake copies the test binary to <parent>/<mode>/<program> (exe) and
// returns the directory.
func fake(t *testing.T, parent, mode, program string) string {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("test binary: %v", err)
	}

	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("read test binary: %v", err)
	}

	dir := filepath.Join(parent, mode)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create %s: %v", dir, err)
	}

	// A process that a parallel test forks while the file is open for writing
	// inherits the descriptor until its exec, and Linux refuses to start a
	// program that is open for writing. The lock keeps forks out of the write.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()

	if err := os.WriteFile(filepath.Join(dir, exe(program)), data, 0o700); err != nil { //nolint:gosec // G703: writes the fake client into the test's own temporary directory
		t.Fatalf("write fake: %v", err)
	}

	return dir
}

// env returns a Getenv over the given variables.
func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// call is one recorded Runner call.
type call struct {
	path string
	args []string
	env  []string
}

// recorder records every call and returns out.
type recorder struct {
	mu    sync.Mutex
	calls []call
	out   []byte
}

func (r *recorder) Run(_ context.Context, path string, args, env []string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.calls = append(r.calls, call{path, slices.Clone(args), slices.Clone(env)})

	return r.out, nil
}

// failRunner fails the test when it is called.
type failRunner struct{ t *testing.T }

func (f failRunner) Run(_ context.Context, path string, _, _ []string) ([]byte, error) {
	f.t.Errorf("a program was run: %s", path)
	return nil, errors.New("must not run")
}

func realPath(t *testing.T, p string) string {
	t.Helper()

	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatalf("resolve %s: %v", p, err)
	}

	return r
}

// TestNeverExecutesFromScannedRoot is criterion 2 and SEC-13: with a PATH
// whose first entry is a directory inside the scanned repository holding a
// fake claude, that file is not executed (its sentinel does not exist), the
// version stays unknown and a diagnostic says why.
func TestNeverExecutesFromScannedRoot(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	planted := fake(t, filepath.Join(repo, "bin"), "sentinel", "claude")
	trusted := fake(t, t.TempDir(), "version", "claude")

	res := Detect(t.Context(), Options{
		Roots:  []string{repo},
		Getenv: env(map[string]string{"PATH": planted + string(os.PathListSeparator) + trusted}),
		Runner: ExecRunner{},
	})

	if _, err := os.Stat(filepath.Join(planted, "sentinel")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the fake claude inside the scanned root was executed (sentinel: %v)", err)
	}

	if len(res.Executed) != 0 {
		t.Errorf("executed = %q, want nothing", res.Executed)
	}

	if slices.ContainsFunc(res.Versions, func(v Version) bool { return v.Program == "claude" }) {
		t.Errorf("versions = %+v, want claude unknown", res.Versions)
	}

	i := slices.IndexFunc(res.Refused, func(r Refusal) bool { return r.Program == "claude" })
	if i < 0 {
		t.Fatalf("refused = %+v, want a refusal for claude", res.Refused)
	}

	if !strings.Contains(res.Refused[i].Reason, "scanned root") || res.Refused[i].Path == "" {
		t.Errorf("refusal = %+v, want the path and the reason inside a scanned root", res.Refused[i])
	}
}

// TestNeverExecutesRelativePath is SEC-13 condition 3 in the form of the
// classic example (PATH=./bin:$PATH): a program found through a relative or
// empty PATH entry is refused with a reason and never run; the entry is
// skipped, so the trusted program in a later absolute entry is run.
func TestNeverExecutesRelativePath(t *testing.T) {
	work := t.TempDir()
	planted := fake(t, work, "sentinel", "claude")
	trusted := fake(t, t.TempDir(), "version", "claude")
	want := filepath.Join(trusted, exe("claude"))

	t.Chdir(work)

	check := func(name, path, refusedPath string) {
		t.Helper()

		rec := &recorder{out: []byte("2.0.14 (Claude Code)\n")}
		res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": path}), Runner: rec})

		if !slices.ContainsFunc(res.Refused, func(r Refusal) bool {
			return r.Program == "claude" && r.Path == refusedPath && strings.Contains(r.Reason, "relative")
		}) {
			t.Errorf("%s: refused = %+v, want claude at %s refused as relative", name, res.Refused, refusedPath)
		}

		var paths []string
		for _, c := range rec.calls {
			paths = append(paths, c.path)
		}

		if resolved, err := filepath.EvalSymlinks(want); err != nil || !slices.Equal(paths, []string{resolved}) {
			t.Errorf("%s: runs = %v, want only the trusted %s", name, paths, want)
		}
	}

	for _, entry := range []string{"./sentinel", "sentinel"} {
		check("PATH entry "+entry, entry+string(os.PathListSeparator)+trusted, filepath.Join(entry, exe("claude")))
	}

	// The empty entry is the working directory: a claude there is refused.
	t.Chdir(planted)
	check("empty PATH entry", string(os.PathListSeparator)+trusted, exe("claude"))

	// The real runner must not start the planted file either.
	Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": string(os.PathListSeparator)}), Runner: ExecRunner{}})

	if _, err := os.Stat(filepath.Join(planted, "sentinel")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the fake claude behind a relative PATH entry was executed (sentinel: %v)", err)
	}
}

// TestNeverExecutesSymlinkIntoScannedRoot: a link outside every root that
// resolves into a scanned root is refused (the resolved path counts).
func TestNeverExecutesSymlinkIntoScannedRoot(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	planted := fake(t, repo, "sentinel", "claude")
	link := t.TempDir()

	if err := os.Symlink(filepath.Join(planted, exe("claude")), filepath.Join(link, exe("claude"))); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	res := Detect(t.Context(), Options{
		Roots: []string{repo}, Getenv: env(map[string]string{"PATH": link}), Runner: failRunner{t},
	})

	if !slices.ContainsFunc(res.Refused, func(r Refusal) bool { return r.Program == "claude" }) {
		t.Errorf("refused = %+v, want claude refused", res.Refused)
	}
}

// TestNeverExecutesWritableByOthers: a file or directory that a user other
// than the current user or root can write is refused (SEC-13 condition 2).
func TestNeverExecutesWritableByOthers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		dir, other bool
	}{
		{"group-writable file", false, false},
		{"other-writable file", false, true},
		{"group-writable directory", true, false},
		{"other-writable directory", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := fake(t, t.TempDir(), "sentinel", "codex")
			target := filepath.Join(dir, exe("codex"))
			if tc.dir {
				target = dir
			}

			allowWriteByOthers(t, target, tc.dir, tc.other)

			res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: failRunner{t}})

			if !slices.ContainsFunc(res.Refused, func(r Refusal) bool {
				return r.Program == "codex" && strings.Contains(r.Reason, "writable")
			}) {
				t.Errorf("refused = %+v, want codex refused as writable by others", res.Refused)
			}
		})
	}
}

// TestReducedEnvironment is criterion 5: the child's environment holds only
// PATH and HOME (the fake prints its environment), and PATH holds no entry
// inside a scanned root and no relative entry.
func TestReducedEnvironment(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	// repo/bin exists, so that only the inside-a-root filter removes it.
	if err := os.MkdirAll(filepath.Join(repo, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}

	dir := fake(t, t.TempDir(), "env", "claude")
	path := strings.Join([]string{filepath.Join(repo, "bin"), "rel", "", dir}, string(os.PathListSeparator))

	res := Detect(t.Context(), Options{
		Roots: []string{repo},
		Getenv: env(map[string]string{
			"PATH": path, "HOME": "/home/alice", "USERPROFILE": `C:\Users\alice`, "SystemRoot": `C:\Windows`,
			"SECRET_TOKEN": "x", "NODE_OPTIONS": "--require=/x",
		}),
		Runner: ExecRunner{},
	})

	data, err := os.ReadFile(filepath.Join(dir, "env.out"))
	if err != nil {
		t.Fatalf("the fake did not run: %v (result %+v)", err, res)
	}

	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	slices.Sort(got)

	want := []string{"HOME=/home/alice", "PATH=" + dir}
	if runtime.GOOS == "windows" {
		want = []string{"HOME=/home/alice", "PATH=" + dir, `SystemRoot=C:\Windows`, `USERPROFILE=C:\Users\alice`}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("child environment (-want +got):\n%s", diff)
	}
}

// TestEnvironmentPerOS checks the allowed variables of each platform.
func TestEnvironmentPerOS(t *testing.T) {
	t.Parallel()

	vars := env(map[string]string{
		"PATH": "/usr/bin", "HOME": "/home/alice", "USERPROFILE": `C:\Users\alice`, "SystemRoot": `C:\Windows`, "OTHER": "x",
	})

	if diff := cmp.Diff([]string{"PATH=/usr/bin", "HOME=/home/alice"}, childEnv("linux", "/usr/bin", vars)); diff != "" {
		t.Errorf("linux (-want +got):\n%s", diff)
	}

	want := []string{"PATH=/usr/bin", "HOME=/home/alice", `USERPROFILE=C:\Users\alice`, `SystemRoot=C:\Windows`}
	if diff := cmp.Diff(want, childEnv("windows", "/usr/bin", vars)); diff != "" {
		t.Errorf("windows (-want +got):\n%s", diff)
	}
}

// TestTimeout is criterion 3: a fake client that sleeps 5 s is killed after
// 2 s and the version stays unknown.
func TestTimeout(t *testing.T) {
	t.Parallel()

	dir := fake(t, t.TempDir(), "sleep", "claude")
	resolved := realPath(t, filepath.Join(dir, exe("claude")))
	start := time.Now()

	res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: ExecRunner{}})

	if took := time.Since(start); took < Timeout || took > Timeout+2*time.Second {
		t.Errorf("the run took %v, want about %v", took, Timeout)
	}

	if len(res.Versions) != 0 {
		t.Errorf("versions = %+v, want claude unknown", res.Versions)
	}

	if diff := cmp.Diff([]string{resolved + " --version"}, res.Executed); diff != "" {
		t.Errorf("executed (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]Failure{{Program: "claude", Path: resolved, Reason: "it was stopped after 2s"}}, res.Failed); diff != "" {
		t.Errorf("failed (-want +got):\n%s", diff)
	}
}

// TestDeadlineIsTwoSeconds: every run gets its own deadline of Timeout.
func TestDeadlineIsTwoSeconds(t *testing.T) {
	t.Parallel()

	if Timeout != 2*time.Second {
		t.Fatalf("Timeout = %v, want 2s (FR-1.7)", Timeout)
	}

	dir := fake(t, t.TempDir(), "version", "claude")

	synctest.Test(t, func(t *testing.T) {
		r := runnerFunc(func(ctx context.Context, _ string, _, _ []string) ([]byte, error) {
			d, ok := ctx.Deadline()
			if !ok || time.Until(d) != 2*time.Second {
				t.Error("expected an exact two-second deadline")
			}
			return nil, nil
		})
		Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: r})
	})
}

type runnerFunc func(ctx context.Context, path string, args, env []string) ([]byte, error)

func (f runnerFunc) Run(ctx context.Context, path string, args, env []string) ([]byte, error) {
	return f(ctx, path, args, env)
}

// TestExecutedAbsolutePaths is criterion 4: every program run is listed
// with its absolute path, and the parsed version fills the client.
func TestExecutedAbsolutePaths(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	dir := fake(t, parent, "version", "claude")
	fake(t, parent, "version", "codex")

	rec := &recorder{out: []byte("2.0.14\n")}
	res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: rec})

	want := []string{realPath(t, filepath.Join(dir, exe("claude"))) + " --version", realPath(t, filepath.Join(dir, exe("codex"))) + " --version"}
	if diff := cmp.Diff(want, res.Executed); diff != "" {
		t.Errorf("executed (-want +got):\n%s", diff)
	}

	for _, c := range rec.calls {
		if !filepath.IsAbs(c.path) {
			t.Errorf("run with a relative path %q", c.path)
		}
	}

	wantV := []Version{{Client: "claude-code", Program: "claude", Version: "2.0.14"}, {Client: "codex", Program: "codex", Version: "2.0.14"}}
	if diff := cmp.Diff(wantV, res.Versions); diff != "" {
		t.Errorf("versions (-want +got):\n%s", diff)
	}
}

// TestNoShell: the program is started directly with the single argument
// --version, never through a shell.
func TestNoShell(t *testing.T) {
	t.Parallel()

	dir := fake(t, t.TempDir(), "version", "copilot")
	rec := &recorder{}

	Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: rec})

	if len(rec.calls) != 1 {
		t.Fatalf("calls = %+v, want one", rec.calls)
	}

	if diff := cmp.Diff([]string{"--version"}, rec.calls[0].args); diff != "" {
		t.Errorf("args (-want +got):\n%s", diff)
	}

	path := realPath(t, filepath.Join(dir, exe("copilot")))
	cmd := command(t.Context(), path, []string{"PATH=/usr/bin"})

	if cmd.Path != path || !slices.Equal(cmd.Args, []string{path, "--version"}) || cmd.Dir != filepath.Dir(path) {
		t.Errorf("command = %s %q in %s, want %s --version, no shell", cmd.Path, cmd.Args, cmd.Dir, path)
	}
}

// TestDetectorRunsOnce: a Detector shared by several units runs every
// program once and reports the result to its first caller only.
func TestDetectorRunsOnce(t *testing.T) {
	t.Parallel()

	dir := fake(t, t.TempDir(), "version", "claude")
	rec := &recorder{out: []byte("2.0.14\n")}
	d := NewDetector(Options{Getenv: env(map[string]string{"PATH": dir}), Runner: rec})

	first, ok1 := d.Detect(t.Context())
	_, ok2 := d.Detect(t.Context())

	if !ok1 || ok2 || len(rec.calls) != 1 || len(first.Executed) != 1 {
		t.Errorf("first %v, second %v, calls %d, executed %q; want one run reported once", ok1, ok2, len(rec.calls), first.Executed)
	}
}

// TestDetectorChecksLateRoots: a root first named on a later call cannot
// undo a run, but the version of a program inside it, or of one that could
// have started an interpreter from it, is withheld from then on and
// reported once; a program that has nothing to do with it keeps its version.
func TestDetectorChecksLateRoots(t *testing.T) {
	t.Parallel()

	first, unrelated := t.TempDir(), t.TempDir()

	// linked holds claude as a link into the late root, so that only the
	// resolved path tells; its PATH entry itself is outside.
	linked := func(t *testing.T) (string, string) {
		t.Helper()

		late, dir := t.TempDir(), fake(t, t.TempDir(), "version", "codex")
		if err := os.Symlink(filepath.Join(fake(t, late, "version", "claude"), exe("claude")), filepath.Join(dir, exe("claude"))); err != nil {
			t.Fatal(err)
		}

		return late, dir
	}
	inPath := func(t *testing.T) (string, string) {
		t.Helper()

		late := t.TempDir()
		list := []string{fake(t, t.TempDir(), "version", "claude"), fake(t, t.TempDir(), "version", "codex"), filepath.Join(late, "bin")}
		if err := os.Mkdir(list[2], 0o700); err != nil {
			t.Fatal(err)
		}

		return late, strings.Join(list, string(os.PathListSeparator))
	}

	for _, tc := range []struct {
		name     string
		setup    func(*testing.T) (late, path string)
		late     func(late string) string
		withheld map[string]string // program to reason
		kept     []string
	}{
		{"program inside", linked, func(l string) string { return l }, map[string]string{"claude": "inside a scanned root"}, []string{"codex"}},
		{"interpreter directory inside", inPath, func(l string) string { return l }, map[string]string{"claude": "its PATH", "codex": "its PATH"}, nil},
		{"root that cannot be checked", linked, func(l string) string { return filepath.Join(l, "missing") }, map[string]string{"claude": "cannot be verified", "codex": "cannot be verified"}, nil},
		{"unrelated root", linked, func(string) string { return unrelated }, nil, []string{"claude", "codex"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			late, path := tc.setup(t)
			rec := &recorder{out: []byte("2.0.14\n")}
			d := NewDetector(Options{Getenv: env(map[string]string{"PATH": path}), Runner: rec})

			res, _ := d.Detect(t.Context(), first)
			if len(res.Versions) != 2 || len(res.Withheld) != 0 {
				t.Fatalf("first call = %+v, want two versions and nothing withheld", res)
			}

			for call, roots := range [][]string{{first, tc.late(late)}, {first}, {tc.late(late)}} {
				got, again := d.Detect(t.Context(), roots...)
				if again {
					t.Errorf("late call %d reported as the first", call)
				}

				var kept []string
				for _, v := range got.Versions {
					kept = append(kept, v.Program)
				}

				if diff := cmp.Diff(tc.kept, kept); diff != "" {
					t.Errorf("late call %d: versions kept (-want +got):\n%s", call, diff)
				}

				want := 0
				if call == 0 {
					want = len(tc.withheld)
				}

				if len(got.Withheld) != want {
					t.Errorf("late call %d: withheld = %+v, want %d", call, got.Withheld, want)
				}

				for _, w := range got.Withheld {
					if reason := tc.withheld[w.Program]; reason == "" || !strings.Contains(w.Reason, reason) || !filepath.IsAbs(w.Path) {
						t.Errorf("late call %d: withheld %+v, want reasons %v and an absolute path", call, w, tc.withheld)
					}
				}
			}

			if len(rec.calls) != 2 || len(res.Versions) != 2 {
				t.Errorf("calls %d, versions of the first result %d; want no second run and an unchanged first result", len(rec.calls), len(res.Versions))
			}
		})
	}
}

// TestNotFoundStaysUnknown: a program absent from PATH is neither run nor
// refused, and no version is reported.
func TestNotFoundStaysUnknown(t *testing.T) {
	t.Parallel()

	res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": t.TempDir()}), Runner: failRunner{t}})

	if len(res.Executed)+len(res.Versions)+len(res.Refused) != 0 {
		t.Errorf("result = %+v, want empty", res)
	}
}

func TestChildPathResolvesLinks(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	link := filepath.Join(t.TempDir(), "bin")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	if got := safePath(link, resolveRoots([]string{repo})); got != "" {
		t.Fatalf("child PATH retained a link into a scanned root: %q", got)
	}
}

// Identity containment must work even when path spellings are unrelated.
// A directory symlink provides a portable alias with real filesystem identity;
// insideAny itself must not rely on the caller normalising the spelling.
func TestContainmentUsesDirectoryIdentity(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	bin := fake(t, repo, "sentinel", "claude")
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(repo, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, root string
	}{
		{"candidate alias", filepath.Join(alias, "sentinel", exe("claude")), repo},
		{"root alias", filepath.Join(bin, exe("claude")), alias},
		{"directory alias", filepath.Join(alias, "sentinel"), repo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !insideAny(tc.path, []string{tc.root}) {
				t.Fatal("filesystem alias escaped scanned-root containment")
			}
		})
	}
}

func TestContainmentFailsClosed(t *testing.T) {
	t.Parallel()
	root, outside := t.TempDir(), t.TempDir()
	for _, tc := range []struct {
		name, path, root string
	}{
		{"missing root", outside, filepath.Join(root, "missing")},
		{"missing candidate", filepath.Join(outside, "missing"), root},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !insideAny(tc.path, []string{tc.root}) {
				t.Fatal("unverifiable containment treated as outside scanned roots")
			}
		})
	}
	if insideAny(outside, []string{root}) {
		t.Fatal("unrelated directory refused")
	}
}

// On case-insensitive volumes this exercises an alias that EvalSymlinks
// leaves unchanged. The symlink case also runs on case-sensitive volumes.
func TestNeverExecutesRootAlias(t *testing.T) {
	t.Parallel()
	repo := filepath.Join(t.TempDir(), "repo")
	planted := fake(t, repo, "sentinel", "claude")
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	aliases := []string{link}
	caseAlias := filepath.Join(filepath.Dir(repo), "REPO")
	if _, err := os.Stat(caseAlias); err == nil {
		aliases = append(aliases, caseAlias)
	} else if errors.Is(err, os.ErrNotExist) {
		t.Log("case-sensitive volume: directory identity covered by symlink alias")
	} else {
		t.Fatal(err)
	}
	for _, alias := range aliases {
		path := filepath.Join(alias, "sentinel")
		res := Detect(t.Context(), Options{
			Roots: []string{repo}, Getenv: env(map[string]string{"PATH": path}), Runner: failRunner{t},
		})
		if len(res.Executed) != 0 || len(res.Versions) != 0 || len(res.Refused) != 1 ||
			res.Refused[0].Program != "claude" || res.Refused[0].Path != filepath.Join(path, exe("claude")) ||
			!strings.Contains(res.Refused[0].Reason, "scanned root") {
			t.Fatalf("alias detection = %+v, want unknown version and scanned-root refusal", res)
		}
		if got := safePath(path, resolveRoots([]string{repo})); got != "" {
			t.Fatalf("child PATH retained a scanned-root alias: %q", got)
		}
	}
	if _, err := os.Stat(filepath.Join(planted, "sentinel")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("alias client ran: sentinel stat = %v", err)
	}
}

func TestOutputBomb(t *testing.T) {
	t.Parallel()
	var out capped
	bomb := []byte(strings.Repeat("x", maxOutput*100))
	n, err := out.Write(bomb)
	if n != len(bomb) || err != nil || len(out.buf) != maxOutput {
		t.Fatalf("write = %d, %v; kept %d bytes", n, err, len(out.buf))
	}
	if _, ok := Parse("claude", out.buf); ok {
		t.Fatal("output bomb parsed as a version")
	}
}

// TestNotStartedIsNotExecuted: a program the operating system refuses to
// start did not run, so it is not listed as executed; the failure keeps it
// visible.
func TestNotStartedIsNotExecuted(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, exe("claude"))
	if err := os.WriteFile(path, []byte("not a program"), 0o700); err != nil {
		t.Fatal(err)
	}

	res := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: ExecRunner{}})

	if len(res.Executed)+len(res.Ran)+len(res.Versions) != 0 {
		t.Errorf("result = %+v, want nothing executed", res)
	}

	if diff := cmp.Diff([]Failure{{Program: "claude", Path: realPath(t, path), Reason: "it could not be started"}}, res.Failed); diff != "" {
		t.Errorf("failed (-want +got):\n%s", diff)
	}
}

// TestUnparsedOrFailedStaysUnknown: a program that was run and gave no
// version is recorded as run, its version stays unknown, and the failure
// says why without repeating the program's output.
func TestUnparsedOrFailedStaysUnknown(t *testing.T) {
	t.Parallel()
	dir := fake(t, t.TempDir(), "version", "claude")
	path := realPath(t, filepath.Join(dir, exe("claude")))
	for _, tc := range []struct {
		name, out string
		err       error
		reason    string
	}{
		{"empty", "", nil, "its output is not a version"},
		{"malformed", "unrecognised", nil, "its output is not a version"},
		{"failed", "1.2.3", errors.New("failed"), "it ended with an error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runnerFunc(func(context.Context, string, []string, []string) ([]byte, error) { return []byte(tc.out), tc.err })
			got := Detect(t.Context(), Options{Getenv: env(map[string]string{"PATH": dir}), Runner: r})
			if len(got.Executed) != 1 || len(got.Versions) != 0 {
				t.Fatalf("result = %+v", got)
			}
			if diff := cmp.Diff([]Failure{{Program: "claude", Path: path, Reason: tc.reason}}, got.Failed); diff != "" {
				t.Errorf("failed (-want +got):\n%s", diff)
			}
		})
	}
}
