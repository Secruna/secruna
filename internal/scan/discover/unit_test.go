// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The repository has no go-cmp dependency yet, so the tests compare with
// reflect.DeepEqual and print both values.

// tempRoot returns a fresh directory with symbolic links resolved (on macOS
// the temporary directory lies behind /var -> /private/var).
func tempRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
}

// makeRepo creates <dir>/.git as a directory; config is written to
// <dir>/.git/config unless it is empty.
func makeRepo(t *testing.T, dir, config string) {
	t.Helper()
	mkdir(t, filepath.Join(dir, ".git"))
	if config != "" {
		writeFile(t, filepath.Join(dir, ".git", "config"), config)
	}
}

func originConfig(url string) string {
	return "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = " + url +
		"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
}

func mustResolve(t *testing.T, path string) Unit {
	t.Helper()
	u, err := Resolve(context.Background(), path)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", path, err)
	}
	return u
}

// TestRemoteNormalisation quotes scan-engine §2.1: "The normalised origin
// remote read from <git-dir>/config: scheme, user information and the .git
// suffix removed, host lower-cased, scp form git@host:owner/repo rewritten to
// host/owner/repo; example github.com/acme/app. ... The unit id never contains
// an absolute path or credentials."
func TestRemoteNormalisation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		url    string
		want   string
		wantOK bool
	}{
		// Acceptance criterion 1: host lower-cased, path case kept.
		{"https://user@GitHub.com/Acme/App.git", "github.com/Acme/App", true},
		{"git@github.com:acme/app.git", "github.com/acme/app", true},
		{"ssh://git@github.com:22/acme/app.git", "github.com/acme/app", true},
		{"https://alice:{{secret:github_pat:1}}@example.com/acme/app", "example.com/acme/app", true},
		{"https://example.com/acme/app/", "example.com/acme/app", true},
		{"git://Example.COM/acme/app.git", "example.com/acme/app", true},
		{"https://example.com/group/sub/app.git", "example.com/group/sub/app", true},
		{"  git@example.com:acme/app.git\n", "example.com/acme/app", true},
		// Not a network remote, or not normalisable: no id from the remote.
		{"", "", false},
		{"/srv/git/app.git", "", false},
		{"file:///srv/git/app.git", "", false},
		{"../app.git", "", false},
		{`C:\git\app`, "", false},
		// A drive letter is a local path, not an scp host.
		{"C:/git/app", "", false},
		{"c:/git/app.git", "", false},
		{"D:git/app", "", false},
		{"https://example.com/", "", false},
		{"https://example.com/acme/../app", "", false},
		{"https://example.com/acme app", "", false},
		{"https:///acme/app", "", false},
		{".:000", "", false}, // found by FuzzNormaliseRemote
		{"..:acme/app", "", false},
		// Unicode white space, control and format characters, invalid UTF-8.
		{"https://example.com/acme/a\u00a0b", "", false},
		{"https://example.com/acme/a\u2028b", "", false},
		{"https://example.com/acme/a\u009bb", "", false},
		{"https://example.com/acme/a\u202eb", "", false},
		{"https://example.com/acme/a\u200bb", "", false},
		{"https://example.com/acme/a\xffb", "", false},
		{"git@exam\u200bple.com:acme/app.git", "", false},
		// Other Unicode text is kept, and percent escapes are not decoded.
		{"https://example.com/acme/caf\u00e9.git", "example.com/acme/caf\u00e9", true},
		{"https://example.com/acme/a%20b.git", "example.com/acme/a%20b", true},
	}
	for _, tt := range tests {
		got, ok := normaliseRemote(tt.url)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("normaliseRemote(%q) = %q, %v; want %q, %v", tt.url, got, ok, tt.want, tt.wantOK)
		}
	}
}

// TestUnitIDFromConfig covers acceptance criterion 1 end to end through
// <git-dir>/config, and the local/<basename> form without origin.
func TestUnitIDFromConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"https-origin", originConfig("https://user@GitHub.com/Acme/App.git"), "github.com/Acme/App"},
		{"scp-origin", originConfig("git@github.com:acme/app.git"), "github.com/acme/app"},
		{"no-origin", "[remote \"upstream\"]\n\turl = https://example.com/acme/app.git\n", "local/no-origin"},
		{"no-config", "", "local/no-config"},
		{"local-path-origin", originConfig("/srv/git/app.git"), "local/local-path-origin"},
		{"quoted-and-comment", "# comment\n[Remote \"origin\"]\n\tURL = \"git@example.com:acme/app.git\" ; note\n", "example.com/acme/app"},
		{"first-url-wins", "[remote \"origin\"]\nurl = git@example.com:acme/one.git\nurl = git@example.com:acme/two.git\n", "example.com/acme/one"},
		{"subsection-case-sensitive", "[remote \"Origin\"]\nurl = git@example.com:acme/app.git\n", "local/subsection-case-sensitive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(tempRoot(t), tt.name)
			makeRepo(t, root, tt.config)
			u := mustResolve(t, root)
			if u.ID != tt.want {
				t.Errorf("ID = %q, want %q", u.ID, tt.want)
			}
			if strings.Contains(u.ID, root) {
				t.Errorf("ID %q contains the absolute root", u.ID)
			}
		})
	}
}

// TestOriginURLSyntax covers the value and header syntax of git-config(1).
func TestOriginURLSyntax(t *testing.T) {
	t.Parallel()
	const header = "[remote \"origin\"]\n"
	const want = "git@example.com:acme/app.git"
	for name, tt := range map[string]struct{ config, want string }{
		"plain":                 {header + "url = " + want + "\n", want},
		"no final newline":      {header + "url=" + want, want},
		"crlf":                  {"[remote \"origin\"]\r\n\turl = " + want + "\r\n", want},
		"byte-order mark":       {"\xef\xbb\xbf" + header + "url = " + want + "\n", want},
		"key on header line":    {"[remote \"origin\"] url = " + want + "\n", want},
		"dotted header":         {"[remote.origin]\nurl = " + want + "\n", want},
		"escaped subsection":    {"[remote \"o\\rigin\"]\nurl = " + want + "\n", want},
		"bracket in subsection": {"[remote \"origin]\"]\nurl = git@example.com:acme/x.git\n" + header + "url = " + want + "\n", want},
		"continuation":          {header + "url = git@example.com:\\\nacme/app.git\n", want},
		"continuation crlf":     {header + "url = git@example.com:\\\r\nacme/app.git\r\n", want},
		"partly quoted":         {header + "url = git@\"example.com\":acme/app.git # note\n", want},
		"quoted comment char":   {header + "url = \"https://example.com/a#b\" ; note\n", "https://example.com/a#b"},
		"escapes":               {header + "url = \"a\\\\b\\\"c\\td\"\n", "a\\b\"c\td"},
		"inner space":           {header + "url = a b  \n", "a b"},
		"continuation at end":   {header + "url = " + want + "\\", want},
		"key without value":     {header + "url\nurl = " + want + "\n", want},

		// Text that only looks like the key.
		"continued other value": {header + "fetch = a\\\nurl = git@example.com:acme/x.git\nurl = " + want + "\n", want},
		"commented header":      {"# " + header + "url = git@example.com:acme/x.git\n", ""},
		"comment is one line":   {header + "# note \\\nurl = " + want + "\n", want},
		"comment after key":     {header + "x # y = \"z \\\nurl = " + want + "\n", want},
		"next section":          {header + "[core]\nurl = " + want + "\n", ""},

		// Values git refuses give no origin, never a guess.
		"unclosed quote":   {header + "url = \"" + want + "\nurl = git@example.com:acme/x.git\n", ""},
		"unknown escape":   {header + "url = C:\\git\\app\n", ""},
		"unclosed header":  {"[remote \"origin\"\nurl = " + want + "\n", ""},
		"text after quote": {"[remote \"origin\" x]\nurl = " + want + "\n", ""},
	} {
		if got := originURL([]byte(tt.config)); got != tt.want {
			t.Errorf("%s: originURL = %q, want %q", name, got, tt.want)
		}
	}
}

// TestLocalIDIsSanitised: the local/<basename> form passes the
// same safety rule as a remote-derived id; whitespace, control characters,
// backslashes and @ become _, and a root without a usable basename gives
// local/_ instead of local//.
func TestLocalIDIsSanitised(t *testing.T) {
	t.Parallel()
	gitDir := tempRoot(t) // no config: the local form is used
	for root, want := range map[string]string{
		"/srv/app":           "local/app",
		"/srv/my app":        "local/my_app",
		"/srv/tab\there\x7f": "local/tab_here_",
		"/srv/a@b":           "local/a_b",
		"/":                  "local/_",
		"/srv/a\u00a0b":      "local/a_b",
		"/srv/a\u009bb":      "local/a_b",
		"/srv/a\u202eb":      "local/a_b",
		"/srv/a\xffb":        "local/a_b",
		"/srv/caf\u00e9":     "local/caf\u00e9",
	} {
		got, err := unitID(root, gitDir)
		if err != nil || got != want {
			t.Errorf("unitID(%q) = %q, %v; want %q", root, got, err, want)
		}
		if rest, _ := strings.CutPrefix(got, "local/"); rest == "" || !safe(rest) || strings.Contains(rest, "/") {
			t.Errorf("unitID(%q) = %q is not one safe segment after local/", root, got)
		}
	}

	// End to end through Resolve with a directory name holding a space.
	root := filepath.Join(tempRoot(t), "my app")
	makeRepo(t, root, "")
	if u := mustResolve(t, root); u.ID != "local/my_app" {
		t.Errorf("Resolve(%q).ID = %q, want local/my_app", root, u.ID)
	}
}

// TestPathInsideWorkTree covers acceptance criterion 2.
func TestPathInsideWorkTree(t *testing.T) {
	t.Parallel()
	root := filepath.Join(tempRoot(t), "app")
	makeRepo(t, root, originConfig("git@example.com:acme/app.git"))
	deep := filepath.Join(root, "a", "b", "c")
	mkdir(t, deep)

	u := mustResolve(t, deep)
	want := Unit{ID: "example.com/acme/app", Root: root, GitDir: filepath.Join(root, ".git"), Path: "a/b/c"}
	if !reflect.DeepEqual(u, want) {
		t.Fatalf("Resolve = %+v, want %+v", u, want)
	}
	rel, err := u.Rel(filepath.Join(deep, ".mcp.json"))
	if err != nil || rel != "a/b/c/.mcp.json" {
		t.Errorf("Rel = %q, %v; want %q", rel, err, "a/b/c/.mcp.json")
	}
	if _, err := u.Rel(filepath.Dir(root)); err == nil {
		t.Errorf("Rel outside the unit root: want an error")
	}

	top := mustResolve(t, root)
	if top.Path != "" || top.Root != root {
		t.Errorf("Resolve(root) = %+v, want Root %q and empty Path", top, root)
	}
}

// TestNearestAncestorWins: a nested work tree is its own unit.
func TestNearestAncestorWins(t *testing.T) {
	t.Parallel()
	outer := filepath.Join(tempRoot(t), "outer")
	makeRepo(t, outer, originConfig("git@example.com:acme/outer.git"))
	inner := filepath.Join(outer, "vendor", "inner")
	makeRepo(t, inner, "")
	mkdir(t, filepath.Join(inner, "x"))

	u := mustResolve(t, filepath.Join(inner, "x"))
	if u.Root != inner || u.ID != "local/inner" || u.Path != "x" {
		t.Errorf("Resolve = %+v, want Root %q, ID local/inner, Path x", u, inner)
	}
}

// TestLinkedWorkTree covers acceptance criterion 3: a .git file with a
// gitdir: line; the origin comes from the common directory's config.
func TestLinkedWorkTree(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	main := filepath.Join(base, "main")
	makeRepo(t, main, originConfig("https://example.com/acme/app.git"))
	gitDir := filepath.Join(main, ".git", "worktrees", "feature")
	writeFile(t, filepath.Join(gitDir, "commondir"), "../..\n")

	for name, line := range map[string]string{
		"relative": "gitdir: ../main/.git/worktrees/feature\n",
		"absolute": "gitdir: " + gitDir + "\r\n",
	} {
		wt := filepath.Join(base, "wt-"+name)
		writeFile(t, filepath.Join(wt, ".git"), line)
		mkdir(t, filepath.Join(wt, "src"))
		u := mustResolve(t, filepath.Join(wt, "src"))
		want := Unit{ID: "example.com/acme/app", Root: wt, GitDir: gitDir, Path: "src"}
		if !reflect.DeepEqual(u, want) {
			t.Errorf("%s: Resolve = %+v, want %+v", name, u, want)
		}
	}

	// A linked work tree without commondir reads <git-dir>/config itself.
	solo := filepath.Join(base, "solo")
	soloGit := filepath.Join(base, "solo-gitdir")
	writeFile(t, filepath.Join(soloGit, "config"), originConfig("git@example.com:acme/solo.git"))
	writeFile(t, filepath.Join(solo, ".git"), "gitdir: ../solo-gitdir")
	if u := mustResolve(t, solo); u.ID != "example.com/acme/solo" || u.GitDir != soloGit {
		t.Errorf("solo: Resolve = %+v", u)
	}
}

// TestBrokenGitFileFailsClosed: a .git file that cannot be resolved is an
// error, never a unit. The broken work trees sit inside an outer repository:
// skipping the broken .git file and searching on upward would
// find the outer unit or end in ErrNoUnit, and both are refused here.
func TestBrokenGitFileFailsClosed(t *testing.T) {
	t.Parallel()
	outer := filepath.Join(tempRoot(t), "outer")
	makeRepo(t, outer, originConfig("git@example.com:acme/outer.git"))
	for name, content := range map[string]string{
		"no-gitdir-line": "this is not a git file\n",
		"missing-target": "gitdir: ../does-not-exist\n",
		"empty":          "",
		"too-large":      "gitdir: " + strings.Repeat("a", 5000) + "\n",
	} {
		wt := filepath.Join(outer, name)
		writeFile(t, filepath.Join(wt, ".git"), content)
		mkdir(t, filepath.Join(wt, "src"))
		u, err := Resolve(context.Background(), filepath.Join(wt, "src"))
		if err == nil || errors.Is(err, ErrNoUnit) || u != (Unit{}) {
			t.Errorf("%s: Resolve = %+v, %v; want an empty unit and an error other than ErrNoUnit", name, u, err)
		}
	}
	// Positive control: the outer repository itself resolves.
	if u := mustResolve(t, outer); u.ID != "example.com/acme/outer" {
		t.Errorf("outer: Resolve = %+v", u)
	}
}

// TestSearchIsBoundedTo32Levels: the start directory and at most 32
// ancestors are examined.
func TestSearchIsBoundedTo32Levels(t *testing.T) {
	t.Parallel()
	root := filepath.Join(tempRoot(t), "deep")
	makeRepo(t, root, "")
	dir := root
	for range 33 {
		dir = filepath.Join(dir, "d")
	}
	mkdir(t, dir)

	if u, err := Resolve(context.Background(), filepath.Dir(dir)); err != nil || u.Root != root {
		t.Errorf("32 levels below the root: Resolve = %+v, %v; want root %q", u, err, root)
	}
	if u, err := Resolve(context.Background(), dir); !errors.Is(err, ErrNoUnit) {
		t.Errorf("33 levels below the root: Resolve = %+v, %v; want ErrNoUnit", u, err)
	}
}

// TestNoWorkTree puts everything above its own directory on another device, so
// the result does not depend on where the temporary directory lies.
func TestNoWorkTree(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	dir := filepath.Join(base, "plain")
	mkdir(t, dir)
	device := func(path string, _ fs.FileInfo) (any, bool) {
		return path == base || path == dir, true
	}
	if u, err := resolve(context.Background(), dir, device); !errors.Is(err, ErrNoUnit) {
		t.Errorf("resolve = %+v, %v; want ErrNoUnit", u, err)
	}
}

// TestParentStatFailureIsNotNoUnit: a parent that cannot be examined is an
// error of its own; "not inside a git work tree" is said only when the search
// has ended.
func TestParentStatFailureIsNotNoUnit(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	device := func(string, fs.FileInfo) (any, bool) { return 1, true }
	if same, err := sameDevice(filepath.Join(base, "absent"), 1, device); same || !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNoUnit) {
		t.Errorf("sameDevice(absent) = %v, %v; want false and the stat error", same, err)
	}
	for dev, want := range map[int]bool{1: true, 2: false} {
		if same, err := sameDevice(base, dev, device); err != nil || same != want {
			t.Errorf("sameDevice(device %d) = %v, %v; want %v", dev, same, err, want)
		}
	}
}

func TestPathMustBeADirectory(t *testing.T) {
	t.Parallel()
	root := filepath.Join(tempRoot(t), "app")
	makeRepo(t, root, "")
	file := filepath.Join(root, "README.md")
	writeFile(t, file, "x")
	for _, p := range []string{file, filepath.Join(root, "missing")} {
		u, err := Resolve(context.Background(), p)
		if err == nil || errors.Is(err, ErrNoUnit) || u != (Unit{}) {
			t.Errorf("Resolve(%s) = %+v, %v; want an empty unit and an error other than ErrNoUnit", p, u, err)
		}
	}
	// Positive control: the directory holding the file resolves,
	// so an always-erroring Resolve cannot pass this test.
	if u := mustResolve(t, root); u.Root != root {
		t.Errorf("Resolve(%s) = %+v, want root %q", root, u, root)
	}
}

func TestResolveHonoursCancellation(t *testing.T) {
	t.Parallel()
	root := filepath.Join(tempRoot(t), "app")
	makeRepo(t, root, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Resolve(ctx, root); !errors.Is(err, context.Canceled) {
		t.Errorf("Resolve with a cancelled context: err = %v, want context.Canceled", err)
	}
}

// TestSearchNeverCrossesADevice injects the device of each directory.
func TestSearchNeverCrossesADevice(t *testing.T) {
	t.Parallel()
	root := filepath.Join(tempRoot(t), "app")
	makeRepo(t, root, "")
	mount := filepath.Join(root, "mnt")
	inner := filepath.Join(mount, "a")
	mkdir(t, inner)

	onMount := func(path string, _ fs.FileInfo) (any, bool) {
		if path == mount || strings.HasPrefix(path, mount+string(filepath.Separator)) {
			return 2, true
		}
		return 1, true
	}
	if u, err := resolve(context.Background(), inner, onMount); !errors.Is(err, ErrNoUnit) {
		t.Errorf("across a device: resolve = %+v, %v; want ErrNoUnit", u, err)
	}

	sameDevice := func(string, fs.FileInfo) (any, bool) { return 1, true }
	if u, err := resolve(context.Background(), inner, sameDevice); err != nil || u.Root != root {
		t.Errorf("same device: resolve = %+v, %v; want root %q", u, err, root)
	}

	// An unknown device is treated as a boundary (fail closed): only the
	// start directory itself can be the root.
	unknown := func(string, fs.FileInfo) (any, bool) { return nil, false }
	if u, err := resolve(context.Background(), inner, unknown); !errors.Is(err, ErrNoUnit) {
		t.Errorf("unknown device: resolve = %+v, %v; want ErrNoUnit", u, err)
	}
	if u, err := resolve(context.Background(), root, unknown); err != nil || u.Root != root {
		t.Errorf("unknown device at the root: resolve = %+v, %v; want root %q", u, err, root)
	}
}

// TestRealDeviceIsKnown runs on every platform of platforms.yml (Windows
// included): the device of a real directory must be known, otherwise the
// upward search stops at the start directory.
func TestRealDeviceIsKnown(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	d1, ok := deviceOf(dir, fi)
	if !ok {
		t.Fatalf("deviceOf: device unknown on this platform")
	}
	parent := filepath.Dir(dir)
	pfi, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if d2, ok := deviceOf(parent, pfi); !ok || d2 != d1 {
		t.Errorf("deviceOf(parent) = %v, %v; want %v, true", d2, ok, d1)
	}
}

// noSysInfo is a FileInfo without a platform stat structure, as on Windows.
type noSysInfo struct{ fs.FileInfo }

func (noSysInfo) Sys() any { return nil }

// TestDeviceFallsBackToTheVolume: without a Dev field the volume name of the
// path is the device (Windows); a path without a volume name stays unknown,
// which resolve treats as a boundary (fail closed).
func TestDeviceFallsBackToTheVolume(t *testing.T) {
	t.Parallel()
	dir := tempRoot(t)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	d, ok := deviceOf(dir, noSysInfo{fi})
	if filepath.VolumeName(dir) == "" {
		if ok {
			t.Errorf("deviceOf without Sys and volume = %v, true; want unknown", d)
		}
		return
	}
	if !ok {
		t.Fatalf("deviceOf without Sys: unknown, want the volume of %s", dir)
	}
	if d2, ok := deviceOf(filepath.Dir(dir), noSysInfo{fi}); !ok || d2 != d {
		t.Errorf("deviceOf(parent) = %v, %v; want %v, true", d2, ok, d)
	}
}

// TestGitFilesAreNotFollowed: <git-dir>/config and commondir are
// read only as regular files; a symbolic link (here one that leaves the scan
// root) or a non-regular file is refused, never followed or parsed.
func TestGitFilesAreNotFollowed(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	outside := filepath.Join(base, "outside-config")
	writeFile(t, outside, originConfig("git@example.com:acme/elsewhere.git"))
	outsideDir := filepath.Join(base, "outside-dir")
	mkdir(t, outsideDir)

	tests := map[string]func(t *testing.T, root string){
		"config-symlink": func(t *testing.T, root string) {
			symlink(t, outside, filepath.Join(root, ".git", "config"))
		},
		"config-relative-symlink": func(t *testing.T, root string) {
			symlink(t, "../../outside-config", filepath.Join(root, ".git", "config"))
		},
		"config-directory": func(t *testing.T, root string) {
			mkdir(t, filepath.Join(root, ".git", "config"))
		},
		"commondir-symlink": func(t *testing.T, root string) {
			writeFile(t, outsideDir+"-commondir", outsideDir+"\n")
			symlink(t, outsideDir+"-commondir", filepath.Join(root, ".git", "commondir"))
		},
	}
	for name, setup := range tests {
		root := filepath.Join(base, name)
		makeRepo(t, root, "")
		setup(t, root)
		if u, err := Resolve(context.Background(), root); err == nil {
			t.Errorf("%s: Resolve = %+v, want an error", name, u)
		}
	}
}

// Explicit gitdir/commondir paths may leave the work tree for linked work
// trees, but symbolic links in those paths must not redirect metadata reads.
func TestGitDirectoryLinksAreNotFollowed(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"dotgit", "gitdir", "commondir"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			base := tempRoot(t)
			root := filepath.Join(base, "app")
			outside := filepath.Join(base, "outside")
			writeFile(t, filepath.Join(outside, "metadata", "config"), originConfig("git@example.com:acme/outside.git"))
			link := filepath.Join(base, "link")
			symlink(t, outside, link)
			switch kind {
			case "dotgit":
				mkdir(t, root)
				symlink(t, filepath.Join(outside, "metadata"), filepath.Join(root, ".git"))
			case "gitdir":
				writeFile(t, filepath.Join(root, ".git"), "gitdir: ../link/metadata\n")
			case "commondir":
				makeRepo(t, root, "")
				writeFile(t, filepath.Join(root, ".git", "commondir"), "../../link/metadata\n")
			}
			if u, err := Resolve(context.Background(), root); err == nil || u != (Unit{}) {
				t.Fatalf("Resolve = %+v, %v; want empty unit and error", u, err)
			}
		})
	}
}

func TestReadLimitedRejectsSymlinkedParent(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	writeFile(t, filepath.Join(base, "outside", "config"), "data")
	symlink(t, filepath.Join(base, "outside"), filepath.Join(base, "link"))
	if data, err := readLimited(filepath.Join(base, "link", "config"), 10); err == nil || data != nil {
		t.Fatalf("readLimited = %q, %v; want no data and error", data, err)
	}
}

func TestParseScope(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]Scope{"repo": ScopeRepo, "user": ScopeUser, "all": ScopeAll} {
		if got, err := ParseScope(in); err != nil || got != want {
			t.Errorf("ParseScope(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "REPO", "everything", "repo "} {
		if got, err := ParseScope(in); err == nil {
			t.Errorf("ParseScope(%q) = %q, want an error", in, got)
		}
	}
}

// TestCandidatePatternTable: the pattern table holds exactly one row.
func TestCandidatePatternTable(t *testing.T) {
	t.Parallel()
	want := []Pattern{{Path: ".mcp.json", Client: "claude-code", Scope: FindingProject, Format: "json"}}
	if got := Patterns(); !reflect.DeepEqual(got, want) {
		t.Errorf("Patterns() = %+v, want %+v", got, want)
	}
}

func TestListCandidates(t *testing.T) {
	t.Parallel()
	base := tempRoot(t)
	outside := filepath.Join(base, "outside.json")
	writeFile(t, outside, "{}")
	row := Pattern{Path: ".mcp.json", Client: "claude-code", Scope: FindingProject, Format: "json"}

	tests := []struct {
		name  string
		setup func(t *testing.T, root string)
		path  string // PATH below the root
		want  []Candidate
	}{
		{"absent", func(*testing.T, string) {}, "", []Candidate{}},
		{"regular", func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, ".mcp.json"), `{"mcpServers":{}}`)
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Size: 17}}},
		{"outside-path", func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, ".mcp.json"), "{}")
			mkdir(t, filepath.Join(root, "a", "b", "c"))
		}, "a/b/c", []Candidate{}},
		{"directory-named-like-a-candidate", func(t *testing.T, root string) {
			mkdir(t, filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{}},
		{"link-inside", func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "conf", "mcp.json"), "{}")
			symlink(t, "conf/mcp.json", filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Size: 2, Mode: fs.ModeSymlink, Symlink: true, LinkTarget: LinkInside}}},
		{"link-outside", func(t *testing.T, root string) {
			symlink(t, "../outside.json", filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Mode: fs.ModeSymlink, Symlink: true, LinkTarget: LinkOutside}}},
		{"link-absolute", func(t *testing.T, root string) {
			symlink(t, outside, filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Mode: fs.ModeSymlink, Symlink: true, LinkTarget: LinkAbsolute}}},
		{"link-dangling", func(t *testing.T, root string) {
			symlink(t, "missing.json", filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Mode: fs.ModeSymlink, Symlink: true, LinkTarget: LinkDangling}}},
		{"link-directory", func(t *testing.T, root string) {
			mkdir(t, filepath.Join(root, "conf"))
			symlink(t, "conf", filepath.Join(root, ".mcp.json"))
		}, "", []Candidate{{Path: ".mcp.json", Pattern: row, Mode: fs.ModeSymlink, Symlink: true, LinkTarget: LinkDirectory}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := filepath.Join(base, tt.name)
			makeRepo(t, root, "")
			tt.setup(t, root)
			u := mustResolve(t, filepath.Join(root, filepath.FromSlash(tt.path)))
			got, err := ListCandidates(context.Background(), u)
			if err != nil {
				t.Fatalf("ListCandidates: %v", err)
			}
			for i := range got {
				got[i].Mode = got[i].Mode.Type() // permission bits depend on the umask
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ListCandidates = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// pipeInfo reports its file as a named pipe (a FIFO cannot be made without
// syscall, which the structure test forbids).
type pipeInfo struct{ fs.FileInfo }

func (pipeInfo) Mode() fs.FileMode { return fs.ModeNamedPipe | 0o600 }

// targetFS injects what Stat (which follows the link) sees.
type targetFS struct {
	linkFS
	stat func(fi fs.FileInfo) (fs.FileInfo, error)
}

func (f targetFS) Stat(name string) (fs.FileInfo, error) {
	fi, err := f.linkFS.Stat(name)
	if err != nil {
		return nil, err
	}
	return f.stat(fi)
}

// TestCandidateLinkTargetClass: a link inside the root whose
// target is not a regular file is no candidate, like such an entry itself;
// a target that cannot be resolved for a reason other than escaping the root
// is not reported as outside_root. Neither is ever LinkInside.
func TestCandidateLinkTargetClass(t *testing.T) {
	t.Parallel()
	root := tempRoot(t)
	writeFile(t, filepath.Join(root, "conf", "mcp.json"), "{}")
	symlink(t, "conf/mcp.json", filepath.Join(root, ".mcp.json"))
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	row := Patterns()[0]

	fifo := targetFS{rootFS{r}, func(fi fs.FileInfo) (fs.FileInfo, error) { return pipeInfo{fi}, nil }}
	if c, ok, err := candidate(fifo, row); err != nil || ok {
		t.Errorf("link to a FIFO: candidate = %+v, %v, %v; want no candidate", c, ok, err)
	}

	denied := targetFS{rootFS{r}, func(fs.FileInfo) (fs.FileInfo, error) { return nil, fs.ErrPermission }}
	c, ok, err := candidate(denied, row)
	if err != nil || !ok || c.LinkTarget != LinkDangling || c.Size != 0 {
		t.Errorf("unresolvable link: candidate = %+v, %v, %v; want LinkDangling, size 0", c, ok, err)
	}

	if c, ok, err := candidate(rootFS{r}, row); err != nil || !ok || c.LinkTarget != LinkInside || c.Size != 2 {
		t.Errorf("link to a regular file: candidate = %+v, %v, %v; want LinkInside, size 2", c, ok, err)
	}
}

// swapFS changes the tree once, just before the named step of the link
// classification.
type swapFS struct {
	linkFS
	step string
	swap func()
}

func (f *swapFS) at(step string) {
	if f.step == step && f.swap != nil {
		f.swap()
		f.swap = nil
	}
}

func (f *swapFS) Readlink(name string) (string, error) {
	f.at("readlink")
	return f.linkFS.Readlink(name)
}

func (f *swapFS) Stat(name string) (fs.FileInfo, error) {
	f.at("stat")
	return f.linkFS.Stat(name)
}

// TestCandidateChangedDuringClassification: an entry that is replaced or
// removed while its link is classified is an error, never a candidate with the
// facts of two different entries.
func TestCandidateChangedDuringClassification(t *testing.T) {
	t.Parallel()
	replace := func(t *testing.T, root string) {
		if err := os.Rename(filepath.Join(root, "next"), filepath.Join(root, ".mcp.json")); err != nil {
			t.Errorf("Rename: %v", err)
		}
	}
	changes := map[string]func(t *testing.T, root string){
		"regular-file": func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "next"), "{}")
			replace(t, root)
		},
		"other-link": func(t *testing.T, root string) {
			symlink(t, "conf/other.json", filepath.Join(root, "next"))
			replace(t, root)
		},
		"removed": func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, ".mcp.json")); err != nil {
				t.Errorf("Remove: %v", err)
			}
		},
	}
	for name, change := range changes {
		for _, step := range []string{"readlink", "stat"} {
			t.Run(name+"/"+step, func(t *testing.T) {
				t.Parallel()
				root := tempRoot(t)
				writeFile(t, filepath.Join(root, "conf", "mcp.json"), "{}")
				writeFile(t, filepath.Join(root, "conf", "other.json"), "{ }")
				symlink(t, "conf/mcp.json", filepath.Join(root, ".mcp.json"))
				r, err := os.OpenRoot(root)
				if err != nil {
					t.Fatalf("OpenRoot: %v", err)
				}
				t.Cleanup(func() { _ = r.Close() })
				fsys := &swapFS{linkFS: rootFS{r}, step: step, swap: func() { change(t, root) }}
				if c, ok, err := candidate(fsys, Patterns()[0]); ok || !errors.Is(err, errChanged) {
					t.Errorf("candidate = %+v, %v, %v; want errChanged", c, ok, err)
				}
				if fsys.swap != nil {
					t.Errorf("the tree was not changed at %s", step)
				}
			})
		}
	}
}

// TestCandidateRefusesGlobRow: a glob is matched by the walk; looked up as a
// file name it would silently find nothing.
func TestCandidateRefusesGlobRow(t *testing.T) {
	t.Parallel()
	root := tempRoot(t)
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	for _, p := range []string{"*.json", "**/x.json", "a?.json", "[ab].json", "{a,b}.json"} {
		if c, ok, err := candidate(rootFS{r}, Pattern{Path: p}); ok || err == nil {
			t.Errorf("candidate(%q) = %+v, %v, %v; want an error", p, c, ok, err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
}

// FuzzNormaliseRemote: no panic, and an accepted id never carries user
// information, whitespace, a backslash, an absolute path or a .. segment.
func FuzzNormaliseRemote(f *testing.F) {
	for _, s := range []string{
		"https://user@GitHub.com/Acme/App.git", "git@github.com:acme/app.git",
		"ssh://git@[::1]:22/acme/app", "/srv/app.git", "file:///x", "a:b", "://", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		id, ok := normaliseRemote(raw)
		if !ok {
			if id != "" {
				t.Fatalf("rejected remote returned id %q", id)
			}
			return
		}
		if !safe(id) || strings.HasPrefix(id, "/") || !strings.Contains(id, "/") {
			t.Fatalf("unsafe id %q", id)
		}
		for _, seg := range strings.Split(id, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("bad segment in id %q", id)
			}
		}
	})
}

// FuzzOriginURL: the config parser never panics, never returns more than one
// line, and the id derived from its value is safe.
func FuzzOriginURL(f *testing.F) {
	f.Add([]byte(originConfig("git@example.com:acme/app.git")))
	f.Add([]byte("[remote \"origin\"\nurl=\"x"))
	f.Add([]byte("[remote.origin]\nurl = ;"))
	f.Add([]byte("[remote \"o\\rigin\"] url = \"a\\\\b\" \\\n c # d\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		u := originURL(data)
		if strings.Contains(u, "\n") {
			t.Fatalf("url spans lines: %q", u)
		}
		if id, ok := normaliseRemote(u); ok && !safe(id) {
			t.Fatalf("unsafe id %q from config", id)
		}
	})
}

// TestGitFilesHostile feeds the .git file and the commondir file of a linked
// work tree: Resolve returns either an error that is not ErrNoUnit with an
// empty unit, or a unit with an existing git directory and a safe id.
func TestGitFilesHostile(t *testing.T) {
	for _, tc := range []struct{ name, dotGit, commonDir string }{
		{"valid", "gitdir: ../gitdir\n", "../common\n"},
		{"empty commondir", "gitdir: ../gitdir\r\n", ""},
		{"empty gitdir", "gitdir:", "."},
		{"missing gitdir", "gitdir: ../missing", "../common"},
		{"nul bytes", "gitdir: ../gitdir\x00", "\x00"},
		{"not a git file", "not a git file", "../common"},
		{"oversized git file", strings.Repeat("a", maxGitFileBytes+1), "../common"},
		{"oversized commondir", "gitdir: ../gitdir", strings.Repeat("a", maxGitFileBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := tempRoot(t)
			root := filepath.Join(base, "app")
			writeFile(t, filepath.Join(base, "common", "config"), originConfig("git@example.com:acme/app.git"))
			writeFile(t, filepath.Join(base, "gitdir", "commondir"), tc.commonDir)
			writeFile(t, filepath.Join(root, ".git"), tc.dotGit)
			u, err := Resolve(context.Background(), root)
			if err != nil {
				if errors.Is(err, ErrNoUnit) || u != (Unit{}) {
					t.Fatalf("Resolve = %+v, %v; want an empty unit and an error other than ErrNoUnit", u, err)
				}
				return
			}
			if fi, err := os.Lstat(u.GitDir); err != nil || !fi.IsDir() || u.Root != root {
				t.Fatalf("Resolve = %+v; git directory: %v", u, err)
			}
			if !safe(u.ID) || !strings.Contains(u.ID, "/") {
				t.Fatalf("unsafe id %q", u.ID)
			}
		})
	}
}
