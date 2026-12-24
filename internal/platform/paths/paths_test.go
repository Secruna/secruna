// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package paths

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The repository has no go-cmp dependency yet, so the tests compare with
// reflect.DeepEqual and print both values.

const (
	homeDarwin  = "/Volumes/Data/alice"
	homeLinux   = "/home/alice"
	homeWindows = `C:\Users\alice`
)

func homeFor(goos string) string {
	switch goos {
	case "darwin":
		return homeDarwin
	case "windows":
		return homeWindows
	default:
		return homeLinux
	}
}

// fakeEnv builds an Env whose variables and existing directories are given.
func fakeEnv(goos string, vars map[string]string, existing ...string) Env {
	return Env{
		OS:   goos,
		Home: homeFor(goos),
		LookupEnv: func(name string) (string, bool) {
			v, ok := vars[name]
			return v, ok
		},
		Exists: func(p string) bool { return slices.Contains(existing, p) },
	}
}

func mustNew(t *testing.T, env Env) *Resolver {
	t.Helper()
	r, err := New(env)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

func rootsNamed(r *Resolver, name RootName) []Root {
	var out []Root
	for _, root := range r.Roots() {
		if root.Name == name {
			out = append(out, root)
		}
	}
	return out
}

func active(name RootName, dir, variable string) Root {
	return Root{Name: name, Dir: dir, Var: variable, Active: true}
}

func missing(variable string) Diagnostic {
	return Diagnostic{Code: CodeEnvRootMissing, Class: "info", Key: variable, Message: msgEnvRootMissing}
}

// TestRootsPerOSAndVariable covers each of the seven roots of scan-engine
// §2.4 on macOS, Linux and Windows, without and with the relocation variable
// (set and naming an existing directory).
func TestRootsPerOSAndVariable(t *testing.T) {
	t.Parallel()

	type row struct {
		name     string
		goos     string
		root     RootName
		vars     map[string]string
		existing []string
		want     Root
	}
	v := func(k, val string) map[string]string { return map[string]string{k: val} }
	rows := []row{
		// macOS
		{"darwin claude default", "darwin", RootClaude, nil, nil, active(RootClaude, "/Volumes/Data/alice/.claude", "")},
		{"darwin claude relocated", "darwin", RootClaude, v("CLAUDE_CONFIG_DIR", "/srv/alt/claude"), []string{"/srv/alt/claude"}, active(RootClaude, "/srv/alt/claude", "CLAUDE_CONFIG_DIR")},
		{"darwin codex default", "darwin", RootCodex, nil, nil, active(RootCodex, "/Volumes/Data/alice/.codex", "")},
		{"darwin codex relocated", "darwin", RootCodex, v("CODEX_HOME", "/srv/alt/codex"), []string{"/srv/alt/codex"}, active(RootCodex, "/srv/alt/codex", "CODEX_HOME")},
		{"darwin copilot default", "darwin", RootCopilot, nil, nil, active(RootCopilot, "/Volumes/Data/alice/.copilot", "")},
		{"darwin copilot relocated", "darwin", RootCopilot, v("COPILOT_HOME", "/srv/alt/copilot"), []string{"/srv/alt/copilot"}, active(RootCopilot, "/srv/alt/copilot", "COPILOT_HOME")},
		{"darwin cursor default", "darwin", RootCursorCLI, nil, []string{"/Volumes/Data/alice/.cursor"}, active(RootCursorCLI, "/Volumes/Data/alice/.cursor", "")},
		{"darwin cursor relocated", "darwin", RootCursorCLI, v("CURSOR_CONFIG_DIR", "/srv/alt/cursor"), []string{"/srv/alt/cursor"}, active(RootCursorCLI, "/srv/alt/cursor", "CURSOR_CONFIG_DIR")},
		{"darwin vscode default", "darwin", RootVSCodeUser, nil, nil, active(RootVSCodeUser, "/Volumes/Data/alice/Library/Application Support/Code", "")},
		{"darwin vscode ignores xdg", "darwin", RootVSCodeUser, v("XDG_CONFIG_HOME", "/srv/xdg"), []string{"/srv/xdg"}, active(RootVSCodeUser, "/Volumes/Data/alice/Library/Application Support/Code", "")},
		{"darwin fish default", "darwin", RootFish, nil, nil, active(RootFish, "/Volumes/Data/alice/.config/fish", "")},
		{"darwin fish relocated", "darwin", RootFish, v("XDG_CONFIG_HOME", "/srv/xdg"), []string{"/srv/xdg"}, active(RootFish, "/srv/xdg/fish", "XDG_CONFIG_HOME")},
		{"darwin zsh default", "darwin", RootZsh, nil, nil, active(RootZsh, "/Volumes/Data/alice", "")},
		{"darwin zsh relocated", "darwin", RootZsh, v("ZDOTDIR", "/srv/zdot"), []string{"/srv/zdot"}, active(RootZsh, "/srv/zdot", "ZDOTDIR")},
		// Linux
		{"linux claude default", "linux", RootClaude, nil, nil, active(RootClaude, "/home/alice/.claude", "")},
		{"linux claude relocated", "linux", RootClaude, v("CLAUDE_CONFIG_DIR", "/srv/alt/claude"), []string{"/srv/alt/claude"}, active(RootClaude, "/srv/alt/claude", "CLAUDE_CONFIG_DIR")},
		{"linux codex default", "linux", RootCodex, nil, nil, active(RootCodex, "/home/alice/.codex", "")},
		{"linux codex relocated", "linux", RootCodex, v("CODEX_HOME", "/srv/alt/codex"), []string{"/srv/alt/codex"}, active(RootCodex, "/srv/alt/codex", "CODEX_HOME")},
		{"linux copilot default", "linux", RootCopilot, nil, nil, active(RootCopilot, "/home/alice/.copilot", "")},
		{"linux copilot relocated", "linux", RootCopilot, v("COPILOT_HOME", "/srv/alt/copilot"), []string{"/srv/alt/copilot"}, active(RootCopilot, "/srv/alt/copilot", "COPILOT_HOME")},
		{"linux cursor default", "linux", RootCursorCLI, nil, []string{"/home/alice/.cursor"}, active(RootCursorCLI, "/home/alice/.cursor", "")},
		{"linux cursor relocated", "linux", RootCursorCLI, v("CURSOR_CONFIG_DIR", "/srv/alt/cursor"), []string{"/srv/alt/cursor"}, active(RootCursorCLI, "/srv/alt/cursor", "CURSOR_CONFIG_DIR")},
		{"linux vscode default", "linux", RootVSCodeUser, nil, nil, active(RootVSCodeUser, "/home/alice/.config/Code", "")},
		{"linux vscode relocated", "linux", RootVSCodeUser, v("XDG_CONFIG_HOME", "/srv/xdg"), []string{"/srv/xdg"}, active(RootVSCodeUser, "/srv/xdg/Code", "XDG_CONFIG_HOME")},
		{"linux fish default", "linux", RootFish, nil, nil, active(RootFish, "/home/alice/.config/fish", "")},
		{"linux fish relocated", "linux", RootFish, v("XDG_CONFIG_HOME", "/srv/xdg"), []string{"/srv/xdg"}, active(RootFish, "/srv/xdg/fish", "XDG_CONFIG_HOME")},
		{"linux zsh default", "linux", RootZsh, nil, nil, active(RootZsh, "/home/alice", "")},
		{"linux zsh relocated", "linux", RootZsh, v("ZDOTDIR", "/srv/zdot"), []string{"/srv/zdot"}, active(RootZsh, "/srv/zdot", "ZDOTDIR")},
		// Windows
		{"windows claude default", "windows", RootClaude, nil, nil, active(RootClaude, `C:\Users\alice\.claude`, "")},
		{"windows claude relocated", "windows", RootClaude, v("CLAUDE_CONFIG_DIR", `D:\alt\claude`), []string{`D:\alt\claude`}, active(RootClaude, `D:\alt\claude`, "CLAUDE_CONFIG_DIR")},
		{"windows codex default", "windows", RootCodex, nil, nil, active(RootCodex, `C:\Users\alice\.codex`, "")},
		{"windows codex relocated", "windows", RootCodex, v("CODEX_HOME", `D:\alt\codex`), []string{`D:\alt\codex`}, active(RootCodex, `D:\alt\codex`, "CODEX_HOME")},
		{"windows copilot default", "windows", RootCopilot, nil, nil, active(RootCopilot, `C:\Users\alice\.copilot`, "")},
		{"windows copilot relocated", "windows", RootCopilot, v("COPILOT_HOME", `D:\alt\copilot`), []string{`D:\alt\copilot`}, active(RootCopilot, `D:\alt\copilot`, "COPILOT_HOME")},
		{"windows cursor default", "windows", RootCursorCLI, nil, []string{`C:\Users\alice\.cursor`}, active(RootCursorCLI, `C:\Users\alice\.cursor`, "")},
		{"windows cursor relocated", "windows", RootCursorCLI, v("CURSOR_CONFIG_DIR", `D:\alt\cursor`), []string{`D:\alt\cursor`}, active(RootCursorCLI, `D:\alt\cursor`, "CURSOR_CONFIG_DIR")},
		{"windows vscode default", "windows", RootVSCodeUser, nil, nil, active(RootVSCodeUser, `C:\Users\alice\AppData\Roaming\Code`, "")},
		{"windows vscode appdata", "windows", RootVSCodeUser, v("APPDATA", `E:\roaming`), []string{`E:\roaming`}, active(RootVSCodeUser, `E:\roaming\Code`, "APPDATA")},
		{"windows fish default", "windows", RootFish, nil, nil, active(RootFish, `C:\Users\alice\.config\fish`, "")},
		{"windows fish relocated", "windows", RootFish, v("XDG_CONFIG_HOME", `D:\xdg`), []string{`D:\xdg`}, active(RootFish, `D:\xdg\fish`, "XDG_CONFIG_HOME")},
		{"windows zsh default", "windows", RootZsh, nil, nil, active(RootZsh, `C:\Users\alice`, "")},
		{"windows zsh relocated", "windows", RootZsh, v("ZDOTDIR", `D:\zdot`), []string{`D:\zdot`}, active(RootZsh, `D:\zdot`, "ZDOTDIR")},
	}
	// The table itself must cover every operating system and root, once
	// without and once with a variable set, so that full coverage is
	// a property of the test and not a count kept elsewhere.
	type cell struct {
		goos    string
		root    RootName
		withVar bool
	}
	seen := map[cell]int{}
	for _, tc := range rows {
		seen[cell{tc.goos, tc.root, len(tc.vars) > 0}]++
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, root := range []RootName{RootClaude, RootCodex, RootCopilot, RootCursorCLI, RootVSCodeUser, RootFish, RootZsh} {
			for _, withVar := range []bool{false, true} {
				if n := seen[cell{goos, root, withVar}]; n != 1 {
					t.Errorf("table rows for %s %s withVar=%v = %d, want 1", goos, root, withVar, n)
				}
			}
		}
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := mustNew(t, fakeEnv(tc.goos, tc.vars, tc.existing...))
			got := rootsNamed(r, tc.root)
			if want := []Root{tc.want}; !reflect.DeepEqual(got, want) {
				t.Errorf("roots %s:\n got %#v\nwant %#v", tc.root, got, want)
			}
			if d := r.Diagnostics(); len(d) != 0 {
				t.Errorf("diagnostics = %#v, want none", d)
			}
		})
	}
}

// TestEveryRootIsResolvedInTableOrder checks that Roots lists the seven roots
// once each, in the order of the table of scan-engine §2.4.
func TestEveryRootIsResolvedInTableOrder(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		r := mustNew(t, fakeEnv(goos, nil))
		var got []RootName
		for _, root := range r.Roots() {
			got = append(got, root.Name)
		}
		want := []RootName{RootClaude, RootCodex, RootCopilot, RootCursorCLI, RootVSCodeUser, RootFish, RootZsh}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: root order = %v, want %v", goos, got, want)
		}
	}
}

// TestMissingRelocationDirectoryFallsBackWithOneDiagnostic: a variable that
// names a missing directory yields the default root and one info diagnostic
// env_root_missing that does not echo the variable's value.
func TestMissingRelocationDirectoryFallsBackWithOneDiagnostic(t *testing.T) {
	t.Parallel()
	rows := []struct {
		goos, value, want string
	}{
		{"darwin", "/srv/gone/claude", "/Volumes/Data/alice/.claude"},
		{"linux", "/srv/gone/claude", "/home/alice/.claude"},
		{"windows", `D:\gone\claude`, `C:\Users\alice\.claude`},
		{"linux", "relative/claude", "/home/alice/.claude"},
	}
	for _, tc := range rows {
		env := fakeEnv(tc.goos, map[string]string{"CLAUDE_CONFIG_DIR": tc.value}, "relative/claude")
		r := mustNew(t, env)
		if got, want := rootsNamed(r, RootClaude), []Root{active(RootClaude, tc.want, "")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s %q: roots\n got %#v\nwant %#v", tc.goos, tc.value, got, want)
		}
		if got, want := r.Diagnostics(), []Diagnostic{missing("CLAUDE_CONFIG_DIR")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s %q: diagnostics\n got %#v\nwant %#v", tc.goos, tc.value, got, want)
		}
		for _, d := range r.Diagnostics() {
			if strings.Contains(d.Message, tc.value) {
				t.Errorf("diagnostic message echoes the variable's value: %q", d.Message)
			}
		}
	}
}

// TestXDGMissingIsReportedOnce: one variable used by several roots raises one
// diagnostic, not one per root.
func TestXDGMissingIsReportedOnce(t *testing.T) {
	t.Parallel()
	r := mustNew(t, fakeEnv("linux", map[string]string{"XDG_CONFIG_HOME": "/srv/gone"}))
	if got, want := r.Diagnostics(), []Diagnostic{missing("XDG_CONFIG_HOME")}; !reflect.DeepEqual(got, want) {
		t.Errorf("diagnostics\n got %#v\nwant %#v", got, want)
	}
	if got, want := rootsNamed(r, RootFish), []Root{active(RootFish, "/home/alice/.config/fish", "")}; !reflect.DeepEqual(got, want) {
		t.Errorf("fish\n got %#v\nwant %#v", got, want)
	}
}

// TestEmptyVariableCountsAsUnset: a variable set to "" is not a relocation.
func TestEmptyVariableCountsAsUnset(t *testing.T) {
	t.Parallel()
	r := mustNew(t, fakeEnv("linux", map[string]string{"CODEX_HOME": ""}))
	if got, want := rootsNamed(r, RootCodex), []Root{active(RootCodex, "/home/alice/.codex", "")}; !reflect.DeepEqual(got, want) {
		t.Errorf("codex\n got %#v\nwant %#v", got, want)
	}
	if d := r.Diagnostics(); len(d) != 0 {
		t.Errorf("diagnostics = %#v, want none", d)
	}
}

// TestCursorCandidatesInOrder: CURSOR_CONFIG_DIR, then $XDG_CONFIG_HOME/cursor
// (macOS and Linux only), then ~/.cursor; every existing candidate is
// returned and the first is active.
func TestCursorCandidatesInOrder(t *testing.T) {
	t.Parallel()
	posixVars := map[string]string{"CURSOR_CONFIG_DIR": "/srv/alt/cursor", "XDG_CONFIG_HOME": "/srv/xdg"}
	cand := func(dir, variable string, isActive bool) Root {
		return Root{Name: RootCursorCLI, Dir: dir, Var: variable, Active: isActive}
	}
	rows := []struct {
		name     string
		goos     string
		vars     map[string]string
		existing []string
		want     []Root
		diags    []Diagnostic
	}{
		{
			"linux all three exist", "linux", posixVars,
			[]string{"/srv/alt/cursor", "/srv/xdg", "/srv/xdg/cursor", "/home/alice/.cursor"},
			[]Root{
				cand("/srv/alt/cursor", "CURSOR_CONFIG_DIR", true),
				cand("/srv/xdg/cursor", "XDG_CONFIG_HOME", false),
				cand("/home/alice/.cursor", "", false),
			},
			nil,
		},
		{
			"darwin all three exist", "darwin", posixVars,
			[]string{"/srv/alt/cursor", "/srv/xdg", "/srv/xdg/cursor", "/Volumes/Data/alice/.cursor"},
			[]Root{
				cand("/srv/alt/cursor", "CURSOR_CONFIG_DIR", true),
				cand("/srv/xdg/cursor", "XDG_CONFIG_HOME", false),
				cand("/Volumes/Data/alice/.cursor", "", false),
			},
			nil,
		},
		{
			"linux xdg and home exist", "linux",
			map[string]string{"XDG_CONFIG_HOME": "/srv/xdg"},
			[]string{"/srv/xdg", "/srv/xdg/cursor", "/home/alice/.cursor"},
			[]Root{cand("/srv/xdg/cursor", "XDG_CONFIG_HOME", true), cand("/home/alice/.cursor", "", false)},
			nil,
		},
		{
			"linux config dir missing", "linux", posixVars,
			[]string{"/srv/xdg", "/srv/xdg/cursor", "/home/alice/.cursor"},
			[]Root{cand("/srv/xdg/cursor", "XDG_CONFIG_HOME", true), cand("/home/alice/.cursor", "", false)},
			[]Diagnostic{missing("CURSOR_CONFIG_DIR")},
		},
		{
			"linux xdg set without cursor directory", "linux",
			map[string]string{"XDG_CONFIG_HOME": "/srv/xdg"},
			[]string{"/srv/xdg", "/home/alice/.cursor"},
			[]Root{cand("/home/alice/.cursor", "", true)},
			nil,
		},
		{
			"windows ignores xdg", "windows",
			map[string]string{"CURSOR_CONFIG_DIR": `D:\alt\cursor`, "XDG_CONFIG_HOME": `D:\xdg`},
			[]string{`D:\alt\cursor`, `D:\xdg`, `D:\xdg\cursor`, `C:\Users\alice\.cursor`},
			[]Root{cand(`D:\alt\cursor`, "CURSOR_CONFIG_DIR", true), cand(`C:\Users\alice\.cursor`, "", false)},
			nil,
		},
		{
			// No candidate exists: ~/.cursor stays the place discovery looks,
			// but no root is marked active.
			"none exists", "linux", nil, nil,
			[]Root{cand("/home/alice/.cursor", "", false)},
			nil,
		},
		{
			"none exists, variables missing", "linux", posixVars, nil,
			[]Root{cand("/home/alice/.cursor", "", false)},
			[]Diagnostic{missing("CURSOR_CONFIG_DIR"), missing("XDG_CONFIG_HOME")},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := mustNew(t, fakeEnv(tc.goos, tc.vars, tc.existing...))
			if got := rootsNamed(r, RootCursorCLI); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("cursor roots\n got %#v\nwant %#v", got, tc.want)
			}
			if got := r.Diagnostics(); !reflect.DeepEqual(got, tc.diags) {
				t.Errorf("diagnostics\n got %#v\nwant %#v", got, tc.diags)
			}
		})
	}
}

// TestLogicalPaths checks the rendering of scan-engine §5.3.
func TestLogicalPaths(t *testing.T) {
	t.Parallel()
	linux := mustNew(t, fakeEnv("linux",
		map[string]string{"CLAUDE_CONFIG_DIR": "/srv/alt/claude", "XDG_CONFIG_HOME": "/srv/xdg", "CODEX_HOME": "/srv/gone"},
		"/srv/alt/claude", "/srv/xdg"))
	darwin := mustNew(t, fakeEnv("darwin",
		map[string]string{"CLAUDE_CONFIG_DIR": "/Volumes/Data/alice/work/claude"}, "/Volumes/Data/alice/work/claude"))
	windows := mustNew(t, fakeEnv("windows",
		map[string]string{"CODEX_HOME": `D:\alt\codex`}, `D:\alt\codex`))
	rows := []struct {
		name string
		r    *Resolver
		in   string
		want string
	}{
		{"home file", linux, "/home/alice/.claude.json", "~/.claude.json"},
		{"home itself", linux, "/home/alice", "~"},
		{"home with trailing slash", linux, "/home/alice/", "~"},
		{"relocated claude", linux, "/srv/alt/claude/settings.json", "$CLAUDE_CONFIG_DIR/settings.json"},
		{"relocated root itself", linux, "/srv/alt/claude", "$CLAUDE_CONFIG_DIR"},
		{"xdg", linux, "/srv/xdg/fish/config.fish", "$XDG_CONFIG_HOME/fish/config.fish"},
		{"unused variable is not a prefix", linux, "/srv/gone/config.toml", "/srv/gone/config.toml"},
		{"sibling of home is not under home", linux, "/home/alicex/file", "/home/alicex/file"},
		{"system file", linux, "/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-settings.json"},
		{"relocation inside home wins", darwin, "/Volumes/Data/alice/work/claude/settings.json", "$CLAUDE_CONFIG_DIR/settings.json"},
		{"darwin home", darwin, "/Volumes/Data/alice/Library/Application Support/Code/User/settings.json", "~/Library/Application Support/Code/User/settings.json"},
		{"windows home", windows, `C:\Users\alice\.claude\settings.json`, "~/.claude/settings.json"},
		{"windows case-insensitive", windows, `c:\users\ALICE\.cursor\mcp.json`, "~/.cursor/mcp.json"},
		{"windows forward slashes", windows, `C:\Users/alice/.cursor/mcp.json`, "~/.cursor/mcp.json"},
		{"windows relocated", windows, `D:\alt\codex\config.toml`, "$CODEX_HOME/config.toml"},
		{"windows system", windows, `C:\ProgramData\Secruna\policy.yaml`, "C:/ProgramData/Secruna/policy.yaml"},
	}
	for _, tc := range rows {
		if got := tc.r.Logical(tc.in); got != tc.want {
			t.Errorf("%s: Logical(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// TestHome returns the injected home directory.
func TestHome(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if got := mustNew(t, fakeEnv(goos, nil)).Home(); got != homeFor(goos) {
			t.Errorf("%s: Home() = %q, want %q", goos, got, homeFor(goos))
		}
	}
}

// TestNewRefusesAnIncompleteEnv: an environment that cannot be trusted to
// answer path questions is refused instead of guessed.
func TestNewRefusesAnIncompleteEnv(t *testing.T) {
	t.Parallel()
	ok := fakeEnv("linux", nil)
	rows := map[string]func(e *Env){
		"unknown os":      func(e *Env) { e.OS = "plan9" },
		"empty home":      func(e *Env) { e.Home = "" },
		"relative home":   func(e *Env) { e.Home = "alice" },
		"windows posix":   func(e *Env) { e.OS = "windows" },
		"nil lookup":      func(e *Env) { e.LookupEnv = nil },
		"nil file exists": func(e *Env) { e.Exists = nil },
	}
	names := make([]string, 0, len(rows))
	for name := range rows {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		env := ok
		rows[name](&env)
		if r, err := New(env); err == nil || r != nil {
			t.Errorf("%s: New = %v, %v; want nil and an error", name, r, err)
		}
	}
}

// TestFromProcess checks the production constructor on temporary directories:
// it reads the home directory and the variables of the process, and tests
// directories on the real file system.
func TestFromProcess(t *testing.T) {
	home, codex := t.TempDir(), t.TempDir()
	file := filepath.Join(home, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "APPDATA", "ZDOTDIR"} {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", codex)
	t.Setenv("CLAUDE_CONFIG_DIR", file)
	r, err := FromProcess()
	if err != nil {
		t.Fatalf("FromProcess: %v", err)
	}
	if r.Home() != home {
		t.Errorf("Home() = %q, want %q", r.Home(), home)
	}
	if got, want := rootsNamed(r, RootCodex), []Root{active(RootCodex, codex, "CODEX_HOME")}; !reflect.DeepEqual(got, want) {
		t.Errorf("codex\n got %#v\nwant %#v", got, want)
	}
	// A regular file is not a directory.
	if got, want := r.Diagnostics(), []Diagnostic{missing("CLAUDE_CONFIG_DIR")}; !reflect.DeepEqual(got, want) {
		t.Errorf("diagnostics\n got %#v\nwant %#v", got, want)
	}
}

// TestRootHome: a home directory that is a filesystem root ("/" in many
// containers) stays a root and is not used as the "~" prefix, so that system
// files keep their fixed absolute path of scan-engine.md §5.3.
func TestRootHome(t *testing.T) {
	t.Parallel()
	rows := []struct {
		goos, home, wantHome, wantClaude string
		logical                          [][2]string
	}{
		{"linux", "/", "/", "/.claude", [][2]string{
			{"/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-settings.json"},
			{"/.claude/settings.json", "/.claude/settings.json"},
		}},
		{"linux", "//", "/", "/.claude", nil},
		{"windows", `C:\`, `C:\`, `C:\.claude`, [][2]string{
			{`C:\ProgramData\x.json`, "C:/ProgramData/x.json"},
			{`D:\x`, "D:/x"},
		}},
	}
	for _, tc := range rows {
		env := fakeEnv(tc.goos, nil)
		env.Home = tc.home
		r := mustNew(t, env)
		if got := r.Home(); got != tc.wantHome {
			t.Errorf("%s %q: Home() = %q, want %q", tc.goos, tc.home, got, tc.wantHome)
		}
		if got, want := rootsNamed(r, RootClaude), []Root{active(RootClaude, tc.wantClaude, "")}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s %q: claude\n got %#v\nwant %#v", tc.goos, tc.home, got, want)
		}
		for _, l := range tc.logical {
			if got := r.Logical(l[0]); got != l[1] {
				t.Errorf("%s %q: Logical(%q) = %q, want %q", tc.goos, tc.home, l[0], got, l[1])
			}
		}
	}
}

// TestEnvironmentIsReadOnce: New asks for each variable at most once and
// tests each directory at most once, so that one run sees one snapshot of the
// environment even when several roots share a variable.
func TestEnvironmentIsReadOnce(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux", "windows"} {
		lookups, tests := map[string]int{}, map[string]int{}
		vars := map[string]string{
			"CLAUDE_CONFIG_DIR": "/srv/gone", "CURSOR_CONFIG_DIR": "/srv/alt/cursor",
			"XDG_CONFIG_HOME": "/srv/xdg", "APPDATA": "/srv/gone", "ZDOTDIR": "/srv/gone",
		}
		env := fakeEnv(goos, vars, "/srv/alt/cursor", "/srv/xdg", "/srv/xdg/cursor")
		lookup, exists := env.LookupEnv, env.Exists
		env.LookupEnv = func(name string) (string, bool) { lookups[name]++; return lookup(name) }
		env.Exists = func(p string) bool { tests[p]++; return exists(p) }
		mustNew(t, env)
		if lookups["XDG_CONFIG_HOME"] != 1 {
			t.Errorf("%s: XDG_CONFIG_HOME read %d times, want 1", goos, lookups["XDG_CONFIG_HOME"])
		}
		for _, m := range []map[string]int{lookups, tests} {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				if m[k] != 1 {
					t.Errorf("%s: %q read %d times, want 1", goos, k, m[k])
				}
			}
		}
	}
}

// TestWindowsVSCodeAppDataMissing: APPDATA set to a missing directory falls
// back to ~\AppData\Roaming\Code with one env_root_missing.
func TestWindowsVSCodeAppDataMissing(t *testing.T) {
	t.Parallel()
	r := mustNew(t, fakeEnv("windows", map[string]string{"APPDATA": `E:\gone`}))
	if got, want := rootsNamed(r, RootVSCodeUser), []Root{active(RootVSCodeUser, `C:\Users\alice\AppData\Roaming\Code`, "")}; !reflect.DeepEqual(got, want) {
		t.Errorf("vscode\n got %#v\nwant %#v", got, want)
	}
	if got, want := r.Diagnostics(), []Diagnostic{missing("APPDATA")}; !reflect.DeepEqual(got, want) {
		t.Errorf("diagnostics\n got %#v\nwant %#v", got, want)
	}
}

// readsEnv reports whether the file reads the process environment through os
// or syscall (Getenv, LookupEnv, Environ, ExpandEnv), under any import name. A
// dot import of either package counts as reading, because the call sites can
// no longer be told apart.
func readsEnv(f *ast.File) bool {
	local := map[string]bool{}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if path != "os" && path != "syscall" {
			continue
		}
		name := path
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch name {
		case ".":
			return true
		case "_":
		default:
			local[name] = true
		}
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && local[id.Name] {
				switch sel.Sel.Name {
				case "Getenv", "LookupEnv", "Environ", "ExpandEnv":
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// TestReadsEnvCatchesEveryForm: the check of criterion 4 catches aliased and
// dot imports, syscall and os.ExpandEnv, and passes a file without them.
func TestReadsEnvCatchesEveryForm(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name, src string
		want      bool
	}{
		{"os.Getenv", `import "os"; var _ = os.Getenv("X")`, true},
		{"os.LookupEnv as value", `import "os"; var _ = os.LookupEnv`, true},
		{"os.ExpandEnv", `import "os"; var _ = os.ExpandEnv("$X")`, true},
		{"aliased os", `import xos "os"; var _ = xos.Environ()`, true},
		{"dot import os", `import . "os"; var _ = Getpid()`, true},
		{"syscall.Getenv", `import "syscall"; var _, _ = syscall.Getenv("X")`, true},
		{"aliased syscall", `import sc "syscall"; var _ = sc.Environ()`, true},
		{"os without environment", `import "os"; var _ = os.Stat`, false},
		{"other package named os", `import os "example.com/fake/os"; var _ = os.Getenv("X")`, false},
	}
	for _, tc := range rows {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package p; "+tc.src, 0)
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		if got := readsEnv(f); got != tc.want {
			t.Errorf("%s: readsEnv = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestEnvironmentIsReadInExactlyOneFile: only process.go of this package
// reads the process environment (criterion 4; readsEnv lists the forms).
// The forbidigo exclusion of .golangci.yaml covers all of internal/platform,
// so this test is what enforces the rule inside the package.
func TestEnvironmentIsReadInExactlyOneFile(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var readers []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if readsEnv(f) {
			readers = append(readers, name)
		}
	}
	if want := []string{"process.go"}; !reflect.DeepEqual(readers, want) {
		t.Errorf("files that read the environment = %v, want %v", readers, want)
	}
}
