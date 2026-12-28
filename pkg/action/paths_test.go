// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

const pathsConformanceDir = "../../testdata/conformance"

const (
	osLinux   = "linux"
	osDarwin  = "darwin"
	osWindows = "windows"
)

// pathVector is one line of paths.jsonl (guard-classification §9.2). The members roots,
// source, expect.in and expect.not_in belong to scope matching, which this package does not
// have yet; they are not read here.
type pathVector struct {
	ID     string            `json:"id"`
	OS     string            `json:"os"`
	Home   string            `json:"home"`
	Cwd    string            `json:"cwd"`
	Env    map[string]string `json:"env"`
	FS     *pathFixture      `json:"fs"`
	Input  string            `json:"input"`
	Expect struct {
		Path       string `json:"path"`
		Unresolved bool   `json:"unresolved"`
	} `json:"expect"`
}

// pathFixture is the member fs: files and symbolic links (link → target) to create. Its
// presence, even empty, says that the vector needs the file system of its own os.
type pathFixture struct {
	Files    []string          `json:"files"`
	Symlinks map[string]string `json:"symlinks"`
}

// fixtureRoot returns a new temporary directory as a real path (no symbolic link in it, long
// names on Windows) with forward slashes, the form an expected path has.
func fixtureRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolving the temporary directory: %v", err)
	}

	return filepath.ToSlash(root)
}

// makeFixture creates the files and links of fx. A name outside root fails the test: a vector
// never writes anywhere else. Creation is idempotent, because vectors share fixtures.
func makeFixture(t *testing.T, root string, fx pathFixture) {
	t.Helper()

	inside := func(name string) string {
		if !strings.HasPrefix(name, root+"/") || strings.Contains(name, "..") {
			t.Fatalf("fixture entry is outside the temporary directory")
		}

		if err := os.MkdirAll(filepath.FromSlash(name[:strings.LastIndex(name, "/")]), 0o750); err != nil {
			t.Fatalf("fixture directory: %v", err)
		}

		return filepath.FromSlash(name)
	}

	for _, name := range fx.Files {
		if err := os.WriteFile(inside(name), nil, 0o600); err != nil {
			t.Fatalf("fixture file: %v", err)
		}
	}

	links := make([]string, 0, len(fx.Symlinks))
	for link := range fx.Symlinks {
		links = append(links, link)
	}

	slices.Sort(links)

	for _, link := range links {
		name, target := inside(link), filepath.FromSlash(fx.Symlinks[link])
		if old, err := os.Readlink(name); err == nil && old == target {
			continue
		}

		if err := os.Symlink(target, name); err != nil {
			t.Fatalf("fixture link: %v", err)
		}
	}
}

// vectorEnv is the environment snapshot of a vector: the variables a client process normally
// inherits (HOME, PWD, and USERPROFILE on Windows), overridden by the member env.
func vectorEnv(v pathVector) map[string]string {
	env := map[string]string{"HOME": v.Home, "PWD": v.Cwd}
	if v.OS == osWindows {
		env["USERPROFILE"] = v.Home
	}

	for name, value := range v.Env {
		env[name] = value
	}

	return env
}

// Every vector of paths.jsonl. A vector without the member fs is lexical and runs on every
// host, because NormalisePath consults the file system only when the vector's os is the
// host's. A vector with fs runs only on its own os; the others are
// listed in the log, and at least one fixture vector must have run.
//
// Import inventory (§9.3): WIN-01 and WIN-03 through WIN-07 retain their source ids.
// The source WIN-02 input, c:~, is PTH-063; paths.jsonl has no WIN-02 (its case-folding
// example, once under that id, is PTH-064). WIN-07 stays on Linux, with PTH-032 and PTH-033 as
// its macOS and Windows folding counterparts. Check this mapping when auditing coverage;
// matching ids alone does not establish that every source input was imported.
func TestPathsConformance(t *testing.T) {
	t.Parallel()

	root := fixtureRoot(t)

	file, err := conformance.Load(os.DirFS(pathsConformanceDir), "paths.jsonl",
		conformance.Placeholders{Home: root + "/Home", Workspace: root + "/Home/Work/repo", FS: root})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var (
		vectors []pathVector
		otherOS []string
		ranFS   int
	)

	for _, raw := range file.Vectors {
		var v pathVector
		if err := raw.Decode(&v); err != nil {
			t.Fatalf("%s: %v", raw.ID, err)
		}

		if v.OS != osLinux && v.OS != osDarwin && v.OS != osWindows {
			t.Fatalf("%s: os is not linux, darwin or windows", v.ID)
		}

		if v.Expect.Unresolved == (v.Expect.Path != "") {
			t.Fatalf("%s: expect needs exactly one of path and unresolved", v.ID)
		}

		switch {
		case v.FS == nil:
		case v.OS != runtime.GOOS:
			otherOS = append(otherOS, v.ID)

			continue
		default:
			makeFixture(t, root, *v.FS)

			ranFS++
		}

		vectors = append(vectors, v)
	}

	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			got, info := NormalisePath(v.Input, PathContext{OS: v.OS, Home: v.Home, Cwd: v.Cwd, Env: vectorEnv(v)})
			if got != v.Expect.Path || info.Unresolved != v.Expect.Unresolved {
				t.Errorf("NormalisePath(%q) = %q, unresolved %t; want %q, unresolved %t",
					v.Input, got, info.Unresolved, v.Expect.Path, v.Expect.Unresolved)
			}
		})
	}

	t.Logf("%d vectors run on %s (%d with a file-system fixture); %d need the file system of another os: %v",
		len(vectors), runtime.GOOS, ranFS, len(otherOS), otherOS)

	if ranFS == 0 {
		t.Errorf("no file-system vector ran on %s", runtime.GOOS)
	}
}

// The WIN vectors, and PTH-063 for WIN-02, carry the path word and the status of the vector of
// the earlier classifier with the same id in shell-class.jsonl. WIN-01 is the word after POSIX
// quote removal.
func TestWindowsVectorsMatchTheirSource(t *testing.T) {
	t.Parallel()

	type vector struct {
		ID     string `json:"id"`
		Origin string `json:"origin"`
		Status string `json:"status"`
		OS     string `json:"os"`
		Input  string `json:"input"`
		Cmd    string `json:"cmd"`
	}

	load := func(name string) map[string]vector {
		file, err := conformance.Load(os.DirFS(pathsConformanceDir), name,
			conformance.Placeholders{Home: "/h", Workspace: "/h/w", FS: "/f"})
		if err != nil {
			t.Fatalf("Load %s: %v", name, err)
		}

		out := map[string]vector{}

		for _, raw := range file.Vectors {
			// Only the members compared here: the runner of each file checks the others.
			var v vector
			if err := json.Unmarshal(raw.Raw, &v); err != nil {
				t.Fatalf("%s: %v", raw.ID, err)
			}

			out[v.ID] = v
		}

		return out
	}

	paths, shell := load("paths.jsonl"), load("shell-class.jsonl")
	sources := 0

	for id, src := range shell {
		if !strings.HasPrefix(id, "WIN-") {
			continue
		}

		sources++

		word := strings.TrimPrefix(src.Cmd, "cat ")
		if id == "WIN-01" {
			word = strings.ReplaceAll(word, `\`, "")
		}

		got, ok := paths[id]
		if id == "WIN-02" {
			got, ok = paths["PTH-063"]
			got.Origin, got.Status = src.Origin, src.Status // a new vector, not an import
		}

		if !ok || got.Input != word || got.OS != src.OS || got.Origin != src.Origin || got.Status != src.Status {
			t.Errorf("%s: path vector %+v does not match its source %+v", id, got, src)
		}
	}

	if sources == 0 {
		t.Error("shell-class.jsonl has no WIN vector")
	}
}

// noFS is a host that belongs to no operating system: step 8 never runs.
func noFS() hostFS { return hostFS{} }

func TestNormalisePathForms(t *testing.T) {
	t.Parallel()

	posix := func(os string) PathContext {
		return PathContext{OS: os, Home: "/home/u", Cwd: "/work/repo", Env: map[string]string{"HOME": "/home/u"}}
	}
	win := PathContext{
		OS: osWindows, Home: `C:\Profiles\me`, Cwd: `C:\Work\Acme`,
		Env: map[string]string{"USERPROFILE": `C:\Profiles\me`, "TMP": `C:\Temp`},
	}

	const unresolved = "<unresolved>"

	cases := []struct {
		name string
		ctx  PathContext
		in   string
		want string
	}{
		// US-3.6 row 3: one identical string.
		{"windows backslashes", win, `C:\Profiles\me\.aws\credentials`, "c:/profiles/me/.aws/credentials"},
		{"windows lower drive, upper user", win, `c:/profiles/ME/.aws/credentials`, "c:/profiles/me/.aws/credentials"},
		{"windows upper directory", win, `C:/Profiles/me/.AWS/credentials`, "c:/profiles/me/.aws/credentials"},
		{"windows Users backslashes", win, `C:\Users\me\.aws\credentials`, "c:/users/me/.aws/credentials"},
		{"windows Users lower drive, upper user", win, `c:/users/ME/.aws/credentials`, "c:/users/me/.aws/credentials"},
		{"windows Users upper directory", win, `C:/Users/me/.AWS/credentials`, "c:/users/me/.aws/credentials"},
		// Other variables, other users and globs stay unresolved on every operating system.
		{"other variable, linux", posix(osLinux), "$FOO/x", unresolved},
		{"other variable, darwin", posix(osDarwin), "$FOO/x", unresolved},
		{"other variable, windows", win, "$FOO/x", unresolved},
		{"other user, linux", posix(osLinux), "~bob/x", unresolved},
		{"other user, darwin", posix(osDarwin), "~bob/x", unresolved},
		{"other user, windows", win, "~bob/x", unresolved},
		{"glob, linux", posix(osLinux), "src/*.go", unresolved},
		{"glob, darwin", posix(osDarwin), "src/*.go", unresolved},
		{"glob, windows", win, `src\*.go`, unresolved},
		// Variables. The brace form of HOME cannot be a vector: the loader reads it as {HOME}.
		{"brace form", posix(osLinux), "${HOME}/.kube/config", "/home/u/.kube/config"},
		{"percent variable, any case", win, `%tmp%\a`, "c:/temp/a"},
		{"percent variable not in the snapshot", win, `%TEMP%\a`, unresolved},
		{"percent is literal on POSIX", posix(osLinux), "/work/100%/%TEMP%/x", "/work/100%/%TEMP%/x"},
		{"PowerShell variable", win, `$env:USERPROFILE\x`, unresolved},
		{"positional parameter", posix(osLinux), "$1/x", unresolved},
		{"dollar at the end", posix(osLinux), "/work/a$", unresolved},
		{"unclosed brace", posix(osLinux), "${HOME/x", unresolved},
		{"empty variable", PathContext{OS: osLinux, Cwd: "/w", Env: map[string]string{"HOME": ""}}, "$HOME/x", unresolved},
		{"variable holding a relative path", PathContext{OS: osLinux, Cwd: "/w", Env: map[string]string{"TMPDIR": "tmp"}}, "$TMPDIR/x", "/w/tmp/x"},
		// Tilde.
		{"tilde without a home", PathContext{OS: osLinux, Cwd: "/w"}, "~/x", unresolved},
		{"tilde inside a path is literal", posix(osLinux), "/work/a~b/~", "/work/a~b/~"},
		// Relative paths.
		{"no tracked directory", PathContext{OS: osLinux, Home: "/home/u"}, "x", unresolved},
		{"relative tracked directory", PathContext{OS: osLinux, Cwd: "repo"}, "x", unresolved},
		{"absolute path needs no tracked directory", PathContext{OS: osLinux}, "/x/y", "/x/y"},
		// Drive letters, UNC and the extended prefix.
		{"drive root with separator", win, `C:\`, "c:/"},
		{"drive-relative on POSIX too", posix(osLinux), "C:foo", unresolved},
		{"dot-dot above a drive root", win, `C:\..\..\a`, "c:/a"},
		{"extended UNC prefix", win, `\\?\UNC\Server\Share\a`, "//server/share/a"},
		{"extended prefix with another form", win, `\\?\Volume{1}\a`, unresolved},
		{"device namespace", win, `\\.\pipe\x`, unresolved},
		{"UNC without a share", win, `\\server`, unresolved},
		{"UNC root", win, `\\Server\Share\`, "//server/share"},
		{"forward-slash UNC on Windows", win, "//server/share/a", "//server/share/a"},
		{"backslash UNC on POSIX", posix(osLinux), `\\server\share\a`, "//server/share/a"},
		{"backslash is a name character on POSIX", posix(osLinux), `/work/a\b`, `/work/a\b`},
		// A backslash root without a drive is on the drive or share of the tracked directory.
		{"rooted", win, `\Users\me\.ssh\id_rsa`, "c:/users/me/.ssh/id_rsa"},
		{"rooted, dot-dot above the root", win, `\..\..\a`, "c:/a"},
		{"root alone", win, `\`, "c:/"},
		{"rooted, tracked directory on another drive", PathContext{OS: osWindows, Cwd: `D:\Work`}, `\a`, "d:/a"},
		{"rooted, tracked directory on a share", PathContext{OS: osWindows, Cwd: `\\srv\share\w`}, `\a`, "//srv/share/a"},
		{"rooted, no tracked directory", PathContext{OS: osWindows}, `\a`, unresolved},
		{"rooted, tracked directory without a drive", PathContext{OS: osWindows, Cwd: "/c/Work"}, `\a`, unresolved},
		{"rooted variable value", PathContext{OS: osWindows, Cwd: `C:\w`, Env: map[string]string{"TMP": `\Temp`}}, `%TMP%\a`, "c:/temp/a"},
		{"relative to a rooted tracked directory", PathContext{OS: osWindows, Cwd: `\Work`}, "a", unresolved},
		{"slash root is kept as given", win, "/c/Work/a", "/c/work/a"},
		// Case folding by operating system.
		{"darwin folds", posix(osDarwin), "/Work/Repo/Ä.txt", "/work/repo/ä.txt"},
		{"linux keeps case", posix(osLinux), "/Work/Repo/Ä.txt", "/Work/Repo/Ä.txt"},
		// Fail closed.
		{"NUL", posix(osLinux), "/work/a\x00b", unresolved},
		{"too long", posix(osLinux), "/" + strings.Repeat("a", MaxPathBytes), unresolved},
		{"invalid UTF-8", posix(osLinux), "/work/\xff", unresolved},
		{"not known to be in NFC", posix(osLinux), "/work/cafe\u0301", unresolved},
		{"unknown operating system", PathContext{OS: "plan9", Cwd: "/w"}, "/x", unresolved},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, info := normalisePath(tc.in, tc.ctx, noFS())

			want, wantInfo := tc.want, PathInfo{}
			if tc.want == unresolved {
				want, wantInfo = "", PathInfo{Unresolved: true}
			}

			if got != want || info != wantInfo {
				t.Errorf("normalisePath(%q) = %q, %+v; want %q, %+v", tc.in, got, info, want, wantInfo)
			}
		})
	}
}

// Step 7 refuses what it cannot prove to be NFC, also when a link target brings it in.
func TestPathNotNFCUnresolved(t *testing.T) {
	t.Parallel()

	for _, osName := range []string{osLinux, osDarwin, osWindows} {
		t.Run(osName, func(t *testing.T) {
			root := "/"
			if osName == osWindows {
				root = "c:/"
			}

			for _, in := range []string{"Cafe\u0301", "\u1100\u1161", "\u212b", "a\u0315\u0300"} {
				host := mapFS(osName, []string{root + in}, map[string]string{root + "link": root + in})
				for _, word := range []string{root + in, root + "link"} {
					got, info := normalisePath(word, PathContext{OS: osName}, host)
					if want := (PathInfo{Unresolved: true}); info != want || got != "" {
						t.Errorf("%+q returned %q, %+v; want \"\", %+v", word, got, info, want)
					}
				}
			}
		})
	}
}

func TestPathExpansionBounds(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, in, home string
		windows, ok    bool
	}{
		{"exact bound", "$HOME", "/" + strings.Repeat("a", MaxPathBytes-1), false, true},
		{"oversize variable", "$HOME", "/" + strings.Repeat("a", MaxPathBytes), false, false},
		{"repeated variable", strings.Repeat("$HOME/", 100), strings.Repeat("a", 1024), false, false},
		{"literal suffix", "$HOME/x", "/" + strings.Repeat("a", MaxPathBytes-1), false, false},
		{"oversize tilde", "~", "/" + strings.Repeat("a", MaxPathBytes), false, false},
		{"percent variable", "%USERPROFILE%/x", "/" + strings.Repeat("a", MaxPathBytes-1), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := PathContext{Home: tc.home, Env: map[string]string{"HOME": tc.home, "USERPROFILE": tc.home}}
			got, ok := expandPath(tc.in, ctx, tc.windows)
			if ok != tc.ok || len(got) > MaxPathBytes || (!ok && got != "") {
				t.Errorf("expanded bytes %d, ok %t; want bounded output, ok %t", len(got), ok, tc.ok)
			}
		})
	}
}

func TestPathBraceExpansionUnresolved(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"{~/.ssh/id_rsa,x}", "/w/{a,b}", "/w/{1..9}"} {
		got, info := normalisePath(in, PathContext{OS: osLinux, Cwd: "/w"}, noFS())
		if got != "" || info != (PathInfo{Unresolved: true}) {
			t.Errorf("brace expansion returned %q, %+v; want unresolved", got, info)
		}
	}
}

func BenchmarkNormalisePathMissingTail(b *testing.B) {
	for _, count := range []int{128, 1024, 8192} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			in := "/missing/" + strings.Repeat("x/", count) + "file"
			host := mapFS(osLinux, nil, nil)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				got, info := normalisePath(in, PathContext{OS: osLinux}, host)
				if got != in || info != (PathInfo{}) {
					b.Fatal("missing tail changed")
				}
			}
		})
	}
}

// The walk over components that exist: each one costs an lstat of the whole name so far.
func BenchmarkNormalisePathExisting(b *testing.B) {
	for _, count := range []int{8, 128, 1024, 8192} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			in := strings.Repeat("/x", count)
			host := hostFS{os: osLinux, lstat: func(string) (bool, error) { return false, nil }}
			b.ReportAllocs()
			for b.Loop() {
				if got, info := normalisePath(in, PathContext{OS: osLinux}, host); got != in || !info.Exists {
					b.Fatal("existing path changed")
				}
			}
		})
	}
}

// fuzzFS is a small invented file system: the last component of a name decides what it is.
// It lets the fuzzer reach link following, the hop limit and the error paths without I/O.
func fuzzFS(osName string) hostFS {
	base := func(name string) string { return strings.ToLower(name[strings.LastIndex(name, "/")+1:]) }

	return hostFS{
		os: osName,
		lstat: func(name string) (bool, error) {
			switch base(name) {
			case "l", "loop", "abs", "up":
				return true, nil
			case "missing":
				return false, fs.ErrNotExist
			case "denied":
				return false, fs.ErrPermission
			default:
				return false, nil
			}
		},
		readlink: func(name string) (string, error) {
			switch base(name) {
			case "l":
				return "t/./u", nil
			case "loop":
				return "loop", nil
			case "up":
				return "../../../../up2", nil
			default:
				if osName == osWindows {
					return `D:\x\..\y`, nil
				}

				return "/x//y/", nil
			}
		},
	}
}

// checkNormalForm reports what is wrong with a resolved output: it must be absolute, with
// forward slashes, cleaned, without a trailing slash, and folded where the system folds.
func checkNormalForm(p, osName string) string {
	rest := ""

	switch {
	case strings.HasPrefix(p, "//"):
		rest = p[2:]
		if strings.Count(rest, "/") < 1 {
			return "UNC path without server and share"
		}
	case strings.HasPrefix(p, "/"):
		rest = p[1:]
	case len(p) >= 3 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' && p[2] == '/':
		rest = p[3:]
	default:
		return "not absolute"
	}

	if rest != "" {
		for _, seg := range strings.Split(rest, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "not clean"
			}
		}
	}

	switch {
	case !utf8.ValidString(p) || strings.ContainsRune(p, 0):
		return "invalid UTF-8 or NUL"
	case osName == osWindows && strings.Contains(p, `\`):
		return "backslash on Windows"
	case osName != osLinux && p != strings.ToLower(p):
		return "not case-folded"
	}

	return ""
}

func FuzzNormalisePath(f *testing.F) {
	seeds := []string{
		"", "~", "~/x", "~bob/x", "$HOME/.ssh/id_rsa", "${TMPDIR}/x", "$FOO/x", "$(pwd)", "src/*.go",
		"../../a/./b//c/", "/a/l/b", "/a/loop/b", "/a/abs/../b", "/a/up/b", "/a/missing/l/b", "/a/denied/b",
		`C:\Profiles\ME\x`, "c:", "C:foo", `\\server\share\a\..\..\b`, `\\?\C:\a`, `\\?\UNC\s\h\x`, `%TEMP%\a`,
		"/work/cafe\u0301", "/work/\xff", "a\x00b", "//x", "/c/Profiles", `l\loop\abs`, "%USERPROFILE%",
	}
	for _, seed := range seeds {
		for i := range uint8(3) {
			f.Add(seed, i)
		}
	}

	f.Fuzz(func(t *testing.T, p string, osIndex uint8) {
		osName := [...]string{osLinux, osDarwin, osWindows}[osIndex%3]

		ctx := PathContext{
			OS: osName, Home: "/home/u", Cwd: "/Work/l/repo",
			Env: map[string]string{"HOME": "/home/u", "TMPDIR": "/tmp/", "XDG_CONFIG_HOME": "cfg"},
		}
		if osName == osWindows {
			ctx.Home, ctx.Cwd = `C:\Profiles\me`, `C:\Work\l\repo`
			ctx.Env = map[string]string{"USERPROFILE": `C:\Profiles\me`, "TEMP": `C:\Temp\`, "TMP": `\\srv\tmp`}
		}

		got, info := normalisePath(p, ctx, fuzzFS(osName))
		if info.Unresolved {
			if got != "" || info.Exists || info.SymlinkResolved {
				t.Errorf("unresolved with path %q and %+v", got, info)
			}

			return
		}

		if problem := checkNormalForm(got, osName); problem != "" {
			t.Errorf("normalisePath(%q) on %s = %q: %s", p, osName, got, problem)
		}
	})
}
