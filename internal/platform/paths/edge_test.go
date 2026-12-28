// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func denied(variable string) Diagnostic {
	return Diagnostic{Code: CodePermissionDenied, Class: "warning", Key: variable, Message: msgPermissionDenied}
}

// TestHomeAtVolumeRoot: a home directory that is the root of a volume, as in
// some containers, stays an absolute path and is the parent of every root, but
// it is not the "~" prefix, so that paths below it keep their absolute form
// (TestRootHome).
func TestHomeAtVolumeRoot(t *testing.T) {
	t.Parallel()
	rows := []struct {
		goos, home, wantHome, claude, in, logical string
	}{
		{"linux", "/", "/", "/.claude", "/.claude/settings.json", "/.claude/settings.json"},
		{"linux", "//", "/", "/.claude", "/", "/"},
		{"windows", `C:\`, `C:\`, `C:\.claude`, `c:\.claude\settings.json`, "c:/.claude/settings.json"},
		{"windows", `C:/`, `C:/`, `C:\.claude`, `C:\`, "C:/"},
		{"windows", `C:\`, `C:\`, `C:\.claude`, `D:\x`, "D:/x"},
		{"windows", `C:\`, `C:\`, `C:\.claude`, `C:x`, "C:x"},
	}
	for _, tc := range rows {
		env := fakeEnv(tc.goos, nil)
		env.Home = tc.home
		r := mustNew(t, env)
		if r.Home() != tc.wantHome {
			t.Errorf("%s %q: Home() = %q, want %q", tc.goos, tc.home, r.Home(), tc.wantHome)
		}
		if got, want := rootsNamed(r, RootClaude), []Root{active(RootClaude, tc.claude, "")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s %q: claude\n got %#v\nwant %#v", tc.goos, tc.home, got, want)
		}
		if got, want := rootsNamed(r, RootZsh), []Root{active(RootZsh, tc.wantHome, "")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s %q: zsh\n got %#v\nwant %#v", tc.goos, tc.home, got, want)
		}
		if got := r.Logical(tc.in); got != tc.logical {
			t.Errorf("%s %q: Logical(%q) = %q, want %q", tc.goos, tc.home, tc.in, got, tc.logical)
		}
	}
}

// TestWindowsPathForms: UNC paths are absolute with either separator; paths
// relative to a drive or to the current drive are not, so they never relocate
// a root and never become the home directory.
func TestWindowsPathForms(t *testing.T) {
	t.Parallel()
	for _, v := range []string{`\\server\share\claude`, `//server/share/claude`} {
		r := mustNew(t, fakeEnv("windows", map[string]string{"CLAUDE_CONFIG_DIR": v}, v))
		if got, want := rootsNamed(r, RootClaude), []Root{active(RootClaude, v, "CLAUDE_CONFIG_DIR")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: roots\n got %#v\nwant %#v", v, got, want)
		}
		if got, want := r.Logical(`\\SERVER\share\claude\settings.json`), "$CLAUDE_CONFIG_DIR/settings.json"; got != want {
			t.Errorf("%q: Logical = %q, want %q", v, got, want)
		}
	}
	for _, v := range []string{`C:claude`, `C:`, `\claude`, `/claude`, `\`, `\\`, `\\\claude`, `claude`} {
		r := mustNew(t, fakeEnv("windows", map[string]string{"CLAUDE_CONFIG_DIR": v}, v))
		if got, want := rootsNamed(r, RootClaude), []Root{active(RootClaude, `C:\Users\alice\.claude`, "")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: roots\n got %#v\nwant %#v", v, got, want)
		}
		if got, want := r.Diagnostics(), []Diagnostic{missing("CLAUDE_CONFIG_DIR")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: diagnostics\n got %#v\nwant %#v", v, got, want)
		}
		env := fakeEnv("windows", nil)
		env.Home = v
		if _, err := New(env); err == nil {
			t.Errorf("New accepted the home directory %q", v)
		}
	}
	env := fakeEnv("windows", nil)
	env.Home = `\\server\users\alice`
	r := mustNew(t, env)
	if got, want := r.Logical(`\\server\users\alice\.claude.json`), "~/.claude.json"; got != want {
		t.Errorf("UNC home: Logical = %q, want %q", got, want)
	}
	if got, want := r.Logical(`\\server\users\bob\x`), "//server/users/bob/x"; got != want {
		t.Errorf("UNC sibling: Logical = %q, want %q", got, want)
	}
}

// TestDeniedDirectoryHasItsOwnDiagnostic: a directory that cannot be checked
// is not reported as missing, and no candidate disappears without a record.
func TestDeniedDirectoryHasItsOwnDiagnostic(t *testing.T) {
	t.Parallel()
	const defCursor = "/home/alice/.cursor"
	rows := []struct {
		name     string
		vars     map[string]string
		existing []string
		denied   []string
		cursor   []Root
		diags    []Diagnostic
	}{
		{
			"relocated root",
			map[string]string{"CODEX_HOME": "/srv/locked/codex"},
			nil,
			[]string{"/srv/locked/codex"},
			[]Root{{Name: RootCursorCLI, Dir: defCursor}},
			[]Diagnostic{denied("CODEX_HOME")},
		},
		{
			"variable of several roots",
			map[string]string{"XDG_CONFIG_HOME": "/srv/locked"},
			nil,
			[]string{"/srv/locked"},
			[]Root{{Name: RootCursorCLI, Dir: defCursor}},
			[]Diagnostic{denied("XDG_CONFIG_HOME")},
		},
		{
			"cursor directory below XDG_CONFIG_HOME",
			map[string]string{"XDG_CONFIG_HOME": "/srv/xdg"},
			[]string{"/srv/xdg"},
			[]string{"/srv/xdg/cursor"},
			[]Root{{Name: RootCursorCLI, Dir: defCursor}},
			[]Diagnostic{denied("XDG_CONFIG_HOME")},
		},
		{
			"default cursor directory is kept",
			map[string]string{"CURSOR_CONFIG_DIR": "/srv/cursor"},
			[]string{"/srv/cursor"},
			[]string{defCursor},
			[]Root{active(RootCursorCLI, "/srv/cursor", "CURSOR_CONFIG_DIR"), {Name: RootCursorCLI, Dir: defCursor}},
			nil,
		},
	}
	for _, tc := range rows {
		env := fakeEnv("linux", tc.vars, tc.existing...)
		env.Denied = func(p string) bool { return slices.Contains(tc.denied, p) }
		r := mustNew(t, env)
		if got := rootsNamed(r, RootCursorCLI); !reflect.DeepEqual(got, tc.cursor) {
			t.Errorf("%s: cursor\n got %#v\nwant %#v", tc.name, got, tc.cursor)
		}
		if got := r.Diagnostics(); !reflect.DeepEqual(got, tc.diags) {
			t.Errorf("%s: diagnostics\n got %#v\nwant %#v", tc.name, got, tc.diags)
		}
	}
}

// TestXDGOnDarwin: VS Code does not read XDG_CONFIG_HOME on macOS, Cursor and
// fish do, so a missing directory is reported there too.
func TestXDGOnDarwin(t *testing.T) {
	t.Parallel()
	r := mustNew(t, fakeEnv("darwin", map[string]string{"XDG_CONFIG_HOME": "/srv/gone"}))
	if got, want := r.Diagnostics(), []Diagnostic{missing("XDG_CONFIG_HOME")}; !reflect.DeepEqual(got, want) {
		t.Errorf("diagnostics\n got %#v\nwant %#v", got, want)
	}
	if got, want := rootsNamed(r, RootVSCodeUser), []Root{active(RootVSCodeUser, "/Volumes/Data/alice/Library/Application Support/Code", "")}; !reflect.DeepEqual(got, want) {
		t.Errorf("vscode\n got %#v\nwant %#v", got, want)
	}
}

// TestLogicalEdgeForms: dot segments and repeated separators, characters that
// are separators on one system only, a variable that names the home directory,
// names that only the file system knows to be the same (a link target, another
// Unicode composition), and Windows case folding of characters outside ASCII.
func TestLogicalEdgeForms(t *testing.T) {
	t.Parallel()
	linux := mustNew(t, fakeEnv("linux",
		map[string]string{"ZDOTDIR": "/home/alice/", "CLAUDE_CONFIG_DIR": "/srv/x/../alt//claude/"},
		"/home/alice/", "/srv/x/../alt//claude/"))
	windows := mustNew(t, fakeEnv("windows", nil))
	at := func(goos, home string) *Resolver {
		env := fakeEnv(goos, nil)
		env.Home = home
		return mustNew(t, env)
	}
	homeAt := func(home string) *Resolver { return at("windows", home) }
	rows := []struct {
		name string
		r    *Resolver
		in   string
		want string
	}{
		{"parent segment leaves home", linux, "/home/alice/../bob/x", "/home/bob/x"},
		{"dot segments inside home", linux, "/home/./alice/a/../b", "~/b"},
		{"repeated separators", linux, "/home//alice//b", "~/b"},
		{"unclean variable value", linux, "/srv/alt/claude/settings.json", "$CLAUDE_CONFIG_DIR/settings.json"},
		{"variable that names home", linux, "/home/alice/.zshrc", "~/.zshrc"},
		{"backslash in a POSIX name", linux, `/home/alice/a\b`, `~/a\b`},
		{"POSIX name after home with a backslash", linux, `/home/alice\x`, `/home/alice\x`},
		{"empty", linux, "", ""},
		{"home below a link, by its own name", at("darwin", "/var/alice"), "/var/alice/.zshrc", "~/.zshrc"},
		{"home below a link, by the link target", at("darwin", "/var/alice"), "/private/var/alice/.zshrc", "/private/var/alice/.zshrc"},
		{"composition of the rest is kept", at("darwin", "/Volumes/Data/alice"), "/Volumes/Data/alice/cafe\u0301/x", "~/cafe\u0301/x"},
		{"home in another composition", at("darwin", "/Volumes/Data/J\u00F6rg"), "/Volumes/Data/Jo\u0308rg/x", "/Volumes/Data/Jo\u0308rg/x"},
		{"windows parent segment leaves home", windows, `C:\Users\alice\..\bob\x`, "C:/Users/bob/x"},
		{"windows parent segments stop at the drive", windows, `C:\..\..\x`, "C:/x"},
		{"windows umlaut in another case", homeAt(`C:\Users\Jörg`), `c:\users\JÖRG\x`, "~/x"},
		{"windows fold of another byte length", homeAt("C:\\Users\\\u023Ab"), "C:\\Users\\\u2C65b\\x", "~/x"},
		{"windows Kelvin sign is not k", homeAt(`C:\Users\kim`), "C:\\Users\\\u212Aim\\x", "C:/Users/\u212Aim/x"},
		{"windows long s is not s", homeAt(`C:\Users\sam`), "C:\\Users\\\u017Fam\\x", "C:/Users/\u017Fam/x"},
	}
	for _, tc := range rows {
		if got := tc.r.Logical(tc.in); got != tc.want {
			t.Errorf("%s: Logical(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// pathTexts is the given texts and every sequence of at most four fragments
// that a path can be made of, on any of the systems.
func pathTexts(texts ...string) []string {
	level := []string{""}
	for range 4 {
		var next []string
		for _, head := range level {
			for _, tail := range []string{"/", `\`, ".", "..", "a", "alice", "C:", "\u212A", "\xff"} {
				next = append(next, head+tail)
			}
		}
		texts = append(texts, next...)
		level = next
	}
	return texts
}

// TestLogicalProperties: whatever lies below the home directory is rendered with "~",
// the result is stable, and Windows results have no backslash.
func TestLogicalProperties(t *testing.T) {
	t.Parallel()
	for _, s := range pathTexts("", ".claude/settings.json", "../bob", "a/../../alice/x", `a\b`, "//", "/..", "\xff", "\u212A", ".") {
		for _, goos := range []string{"darwin", "linux", "windows"} {
			r, err := New(fakeEnv(goos, nil))
			if err != nil {
				t.Fatal(err)
			}
			rel, sep := s, "/"
			if goos == "windows" {
				rel, sep = strings.ReplaceAll(s, `\`, "/"), `\`
			}
			got := r.Logical(r.Home() + sep + s)
			if c := path.Clean("./" + rel); c != ".." && !strings.HasPrefix(c, "../") {
				want := "~" + strings.TrimSuffix(path.Clean("/"+rel), "/")
				if got != want {
					t.Errorf("%s: Logical(home + %q) = %q, want %q", goos, s, got, want)
				}
			}
			for _, p := range []string{got, r.Logical(s)} {
				if again := r.Logical(p); again != p {
					t.Errorf("%s: Logical(%q) = %q, not stable", goos, p, again)
				}
				if goos == "windows" && strings.Contains(p, `\`) {
					t.Errorf("windows: %q has a backslash", p)
				}
			}
		}
	}
}

// TestVariableValueProperties: any value either relocates the root as it is or yields
// the default root and one diagnostic without the value.
func TestVariableValueProperties(t *testing.T) {
	t.Parallel()
	for _, v := range pathTexts("", "/", "/srv/claude", "relative", `C:\alt`, `C:alt`, `\\server\share`, `\\`, "/a/../..", "\x00") {
		for _, exists := range []bool{true, false} {
			for _, goos := range []string{"darwin", "linux", "windows"} {
				env := fakeEnv(goos, map[string]string{"CLAUDE_CONFIG_DIR": v})
				env.Exists = func(p string) bool { return exists && p == v }
				r, err := New(env)
				if err != nil {
					t.Fatal(err)
				}
				got, diags := rootsNamed(r, RootClaude), r.Diagnostics()
				if len(got) != 1 {
					t.Fatalf("%s %q: roots = %#v, want one", goos, v, got)
				}
				if got[0].Var != "" {
					if !exists || !r.isAbs(v) || got[0].Dir != v || len(diags) != 0 {
						t.Errorf("%s %q: relocated root %#v, diagnostics %#v", goos, v, got[0], diags)
					}
					if l := r.Logical(v); l != "$CLAUDE_CONFIG_DIR" && l != "~" {
						t.Errorf("%s: Logical(%q) = %q", goos, v, l)
					}
					continue
				}
				var want []Diagnostic
				if v != "" {
					want = []Diagnostic{missing("CLAUDE_CONFIG_DIR")}
				}
				if def := r.join(r.Home(), ".claude"); got[0].Dir != def || !reflect.DeepEqual(diags, want) {
					t.Errorf("%s %q: root %#v, diagnostics %#v; want %q, %#v", goos, v, got[0], diags, def, want)
				}
			}
		}
	}
}
