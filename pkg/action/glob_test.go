// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"strings"
	"testing"
)

// globCtx is the context of the dialect tests: a home directory and nothing else.
func globCtx(osName string) PathContext {
	if osName == osWindows {
		return PathContext{OS: osWindows, Home: `C:\Profiles\Me`}
	}

	return PathContext{OS: osName, Home: "/home/u"}
}

// The dialect of guard-classification §4.5. The first three groups are its named cases.
// A path is given in the form NormalisePath returns.
func TestGlobDialect(t *testing.T) {
	t.Parallel()

	type probe struct {
		path string
		want bool
	}

	cases := []struct {
		name    string
		os      string
		pattern string
		probes  []probe
	}{
		{"star does not cross a slash", osLinux, "/a/*.txt", []probe{
			{"/a/c.txt", true}, {"/a/b/c.txt", false}, {"/a/b/c/d.txt", false},
		}},
		{"star alone does not cross a slash", osLinux, "/a/*", []probe{
			{"/a/b", true}, {"/a/b/c", false}, {"/a", false},
		}},
		{"double star matches zero or more segments", osLinux, "/a/**/z", []probe{
			{"/a/z", true}, {"/a/b/z", true}, {"/a/b/c/z", true}, {"/a/b/c/y", false}, {"/z", false},
		}},
		{"double star at the end matches zero or more segments", osLinux, "/a/**", []probe{
			{"/a", true}, {"/a/b", true}, {"/a/b/c", true}, {"/ab", false}, {"/", false},
		}},
		{"double star at the start matches zero or more segments", osLinux, "**/z", []probe{
			{"/z", true}, {"/a/z", true}, {"/a/b/z", true}, {"/a/zz", false},
		}},
		{"hidden files match star", osLinux, "/a/*", []probe{
			{"/a/.hidden", true}, {"/a/.npmrc", true},
		}},
		{"hidden files match a star suffix", osLinux, "/a/*rc", []probe{
			{"/a/.npmrc", true}, {"/a/rc", true},
		}},
		{"hidden directories match double star", osLinux, "/a/**", []probe{
			{"/a/.git/config", true},
		}},
		{"double star inside a segment is a star", osLinux, "/a/x**", []probe{
			{"/a/xyz", true}, {"/a/x", true}, {"/a/xy/z", false},
		}},
		{"question mark is one character and no slash", osLinux, "/a/?.go", []probe{
			{"/a/x.go", true}, {"/a/xy.go", false}, {"/a/.go", false},
		}},
		{"question mark does not match a slash", osLinux, "/a?b", []probe{
			{"/a/b", false}, {"/axb", true},
		}},
		{"class", osLinux, "/a/[abc0-9].txt", []probe{
			{"/a/a.txt", true}, {"/a/7.txt", true}, {"/a/d.txt", false}, {"/a/ab.txt", false},
		}},
		{"negated class", osLinux, "/a/[^abc].txt", []probe{
			{"/a/d.txt", true}, {"/a/a.txt", false},
		}},
		{"escaped opening bracket before bang", osLinux, `/a/\[!x]`, []probe{
			{"/a/[!x]", true}, {"/a/x", false},
		}},
		{"escaped bang in class", osLinux, `/a/[\!x]`, []probe{
			{"/a/!", true}, {"/a/x", true}, {"/a/y", false},
		}},
		{"bang after first class member", osLinux, "/a/[x!]", []probe{
			{"/a/!", true}, {"/a/x", true}, {"/a/y", false},
		}},
		{"opening bracket inside class", osLinux, "/a/[[!]", []probe{
			{"/a/[", true}, {"/a/!", true}, {"/a/y", false},
		}},
		{"percent is literal on linux", osLinux, "/a/%NAME%", []probe{
			{"/a/%NAME%", true}, {"/a/x", false},
		}},
		{"percent is literal on macOS", osDarwin, "/a/%NAME%", []probe{
			{"/a/%name%", true}, {"/a/x", false},
		}},
		{"alternatives", osLinux, "/a/{x,yy}.txt", []probe{
			{"/a/x.txt", true}, {"/a/yy.txt", true}, {"/a/y.txt", false}, {"/a/{x,yy}.txt", false},
		}},
		{"nested alternatives", osLinux, "/a/{x,{y,z}w}", []probe{
			{"/a/x", true}, {"/a/yw", true}, {"/a/zw", true}, {"/a/y", false},
		}},
		{"alternatives across a slash", osLinux, "/{a/b,c}/z", []probe{
			{"/a/b/z", true}, {"/c/z", true}, {"/a/z", false},
		}},
		{"empty alternative", osLinux, "/a/x{,.bak}", []probe{
			{"/a/x", true}, {"/a/x.bak", true}, {"/a/x.b", false},
		}},
		{"alternatives with their own root", osLinux, "{~/a,/b,**/c}/x", []probe{
			{"/home/u/a/x", true}, {"/b/x", true}, {"/z/c/x", true}, {"/home/u/b/x", false}, {"/a/x", false},
		}},
		{"tilde before alternatives", osLinux, "~{,/a}", []probe{
			{"/home/u", true}, {"/home/u/a", true}, {"/home/u/b", false},
		}},
		{"a tilde inside a path is a character", osLinux, "/a/{~,x}", []probe{
			{"/a/~", true}, {"/a/x", true}, {"/a/home/u", false},
		}},
		{"alternatives with their own root on windows", osWindows, `{~\A,D:\B,\\Server\Share\C,\\?\E:\D}\x`, []probe{
			{"c:/profiles/me/a/x", true},
			{"d:/b/x", true},
			{"//server/share/c/x", true},
			{"e:/d/x", true},
			{"c:/b/x", false},
			{"//server/other/c/x", false},
		}},
		{"extended prefix before alternatives", osWindows, `\\?\{C:,D:}\x`, []probe{
			{"c:/x", true}, {"d:/x", true}, {"e:/x", false},
		}},
		{"backslash escapes a star", osLinux, `/a/\*.txt`, []probe{
			{"/a/*.txt", true}, {"/a/b.txt", false},
		}},
		{"backslash escapes a brace", osLinux, `/a/\{x,y\}`, []probe{
			{"/a/{x,y}", true}, {"/a/x", false},
		}},
		{"a brace inside a class is a character", osLinux, "/a/[{]x", []probe{
			{"/a/{x", true}, {"/a/x", false},
		}},
		{"linux is case-sensitive", osLinux, "/Lib/**", []probe{
			{"/Lib/x", true}, {"/lib/x", false},
		}},
		{"darwin folds the glob", osDarwin, "/Library/Keychains/**", []probe{
			{"/library/keychains/x", true}, {"/library/keychain/x", false},
		}},
		{"windows folds the glob and its drive", osWindows, `C:\Windows\Temp\**`, []probe{
			{"c:/windows/temp/x", true}, {"c:/windows/temp", true}, {"d:/windows/temp/x", false},
		}},
		{"tilde is the home directory", osLinux, "~/.ssh/**", []probe{
			{"/home/u/.ssh/config", true}, {"/home/u/.ssh", true}, {"/home/v/.ssh/config", false},
		}},
		{"tilde alone", osLinux, "~", []probe{
			{"/home/u", true}, {"/home/u/x", false},
		}},
		{"tilde on windows", osWindows, `~\.ssh\*`, []probe{
			{"c:/profiles/me/.ssh/config", true}, {"c:/profiles/me/.ssh/a/b", false},
		}},
		{"the glob is cleaned", osLinux, "/a//b/./c/../d", []probe{
			{"/a/b/d", true}, {"/a/b/c/d", false},
		}},
		{"a trailing slash is dropped", osLinux, "/a/b/", []probe{
			{"/a/b", true},
		}},
		{"root", osLinux, "/**", []probe{
			{"/", true}, {"/a/b", true},
		}},
		{"network root on windows", osWindows, `\\Server\Share\**`, []probe{
			{"//server/share/a", true}, {"//server/other/a", false},
		}},
		{"a path that is not normal matches nothing", osLinux, "**", []probe{
			{"", false}, {"/a/../b", false}, {"/a/./b", false}, {"/a/b", true},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g, err := compileGlob(tc.pattern, globCtx(tc.os), noFS())
			if err != nil {
				t.Fatalf("compileGlob(%q): %v", tc.pattern, err)
			}

			for _, p := range tc.probes {
				if got := g.Match(p.path); got != p.want {
					t.Errorf("glob %q on %s, path %q: match = %t, want %t", tc.pattern, tc.os, p.path, got, p.want)
				}
			}
		})
	}
}

// A home directory is inserted as text: a glob character in it is not a pattern.
func TestGlobHomeIsLiteral(t *testing.T) {
	t.Parallel()

	g, err := compileGlob("~/x/*", PathContext{OS: osLinux, Home: "/home/[u]*"}, noFS())
	if err != nil {
		t.Fatalf("compileGlob: %v", err)
	}

	for path, want := range map[string]bool{"/home/[u]*/x/a": true, "/home/u/x/a": false, "/home/uu/x/a": false} {
		if got := g.Match(path); got != want {
			t.Errorf("path %q: match = %t, want %t", path, got, want)
		}
	}
}

// Steps 2, 5 and 6 must name the same paths for globs and lexical path normalisation.
func TestGlobRootNormalization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, os, home, pattern, input, want, outside string
	}{
		{
			"tilde parent", osLinux, "/home/u", "~/../shared/**", "~/../shared/x",
			"/home/shared/x", "/home/u/shared/x",
		},
		{
			"tilde ancestors", osLinux, "/home/u", "~/../../etc/passwd", "~/../../etc/passwd",
			"/etc/passwd", "/home/u/etc/passwd",
		},
		{
			"tilde clamps at POSIX root", osLinux, "/home/u", "~/../../../etc/**", "~/../../../etc/x",
			"/etc/x", "/home/u/etc/x",
		},
		{
			"tilde parent on macOS", osDarwin, "/home/u", "~/../Shared/**", "~/../Shared/x",
			"/home/shared/x", "/home/u/shared/x",
		},
		{
			"tilde clamps at drive root", osWindows, `C:\Profiles\Me`, `~\..\..\..\Shared\**`, `~\..\..\..\Shared\x`,
			"c:/shared/x", "c:/profiles/me/shared/x",
		},
		{
			"tilde parent on UNC", osWindows, `\\Server\Share\Profiles\Me`, `~\..\Shared\**`, `~\..\Shared\x`,
			"//server/share/profiles/shared/x", "//server/share/profiles/me/shared/x",
		},
		{
			"tilde clamps at UNC share", osWindows, `\\Server\Share\Me`, `~\..\..\..\Shared\**`, `~\..\..\..\Shared\x`,
			"//server/share/shared/x", "//server/share/me/shared/x",
		},
		{
			"remaining home segments stay literal", osLinux, "/home/[u]*/child", "~/../shared/**", "~/../shared/x",
			"/home/[u]*/shared/x", "/home/u/shared/x",
		},
		{
			"extended drive prefix", osWindows, "", `\\?\C:\Secret\**`, `\\?\C:\Secret\x`,
			"c:/secret/x", "d:/secret/x",
		},
		{
			"extended slashed prefix", osWindows, "", "//?/C:/Secret/**", "//?/C:/Secret/x",
			"c:/secret/x", "c:/other/x",
		},
		{
			"extended drive root", osWindows, "", `\\?\C:\..\Secret\**`, `\\?\C:\..\Secret\x`,
			"c:/secret/x", "d:/secret/x",
		},
		{
			"extended UNC prefix", osWindows, "", `\\?\UNC\Server\Share\Secret\**`, `\\?\UNC\Server\Share\Secret\x`,
			"//server/share/secret/x", "//server/other/secret/x",
		},
		{
			"extended UNC slashed prefix", osWindows, "", "//?/unc/Server/Share/Secret/**", "//?/unc/Server/Share/Secret/x",
			"//server/share/secret/x", "//server/other/secret/x",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := PathContext{OS: tc.os, Home: tc.home}
			p, info := normalisePath(tc.input, ctx, noFS())
			if info.Unresolved || p != tc.want {
				t.Fatalf("normalisePath = %q, %+v; want %q", p, info, tc.want)
			}
			g, err := compileGlob(tc.pattern, ctx, noFS())
			if err != nil {
				t.Fatalf("compileGlob: %v", err)
			}
			if !g.Match(p) {
				t.Errorf("glob did not match intended path %q", p)
			}
			if g.Match(tc.outside) {
				t.Errorf("glob matched unintended path %q", tc.outside)
			}
		})
	}
}

// A glob that cannot be validated is refused at load, never compiled into something that
// matches nothing or everything.
func TestGlobInvalidPatternsRejected(t *testing.T) {
	t.Parallel()

	linux := globCtx(osLinux)

	cases := []struct {
		name    string
		ctx     PathContext
		pattern string
	}{
		{"empty", linux, ""},
		{"unclosed class", linux, "/a/[abc"},
		{"empty class", linux, "/a/[]"},
		{"class with an open range", linux, "/a/[a-]"},
		{"class holding a slash", linux, "/a/[b/c]"},
		{"unclosed alternatives", linux, "/a/{x,y"},
		{"unclosed nested alternatives", linux, "/a/{x,{y,z}"},
		{"trailing escape", linux, `/a/b\`},
		{"relative", linux, "src/*.go"},
		{"other user", linux, "~bob/x"},
		{"tilde without a home", PathContext{OS: osLinux}, "~/x"},
		{"other user in an alternative", linux, "{/a,~bob}/x"},
		{"alternative tilde without a home", PathContext{OS: osLinux}, "{/a,~}/x"},
		{"relative alternative", linux, "{~/a,b}/x"},
		{"empty alternative without a root", linux, "{,/a}"},
		{"extended relative path in an alternative", globCtx(osWindows), `{C:\a,\\?\Secret}\x`},
		{"variable", linux, "$HOME/x"},
		{"workspace expansion is not built in", linux, "${workspace}/x"},
		{"drive-relative", globCtx(osWindows), `C:foo\*`},
		{"extended prefix alone", globCtx(osWindows), `\\?\`},
		{"extended relative path", globCtx(osWindows), `\\?\Secret\**`},
		{"extended drive-relative path", globCtx(osWindows), `\\?\C:Secret\**`},
		{"NUL", linux, "/a/\x00"},
		{"invalid UTF-8", linux, "/a/\xff*"},
		{"not known to be in NFC", linux, "/cafe\u0301/*"},
		{"too long", linux, "/" + strings.Repeat("a", MaxGlobBytes)},
		{"too many alternatives", linux, "/" + strings.Repeat("{a,b}", 8)},
		{"unknown operating system", PathContext{OS: "plan9", Home: "/home/u"}, "/a/*"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g, err := compileGlob(tc.pattern, tc.ctx, noFS())
			if !errors.Is(err, ErrBadGlob) || g != nil {
				t.Errorf("compileGlob(%q) = %v, %v; want nil and ErrBadGlob", tc.pattern, g, err)
			}
		})
	}
}

func TestGlobUnsupportedSyntaxRejected(t *testing.T) {
	t.Parallel()

	for _, osName := range []string{osLinux, osDarwin, osWindows} {
		patterns := []string{"**/[!x]", "**/[!.]*.key", "**/{safe,[!x]}", "**/{x,[}!a]", "/a/[!x]/../b"}
		if osName == osWindows {
			patterns = append(patterns, "**/%APPDATA%/x", "c:/%USERPROFILE%/x", `~\%TEMP%\x`,
				`%USERPROFILE%\x`, `C:\%NAME%\x`, "//server/%TMP%/x", "c:/100%/x")
		}

		for _, pattern := range patterns {
			t.Run(osName+"/"+pattern, func(t *testing.T) {
				g, err := compileGlob(pattern, globCtx(osName), noFS())
				if g != nil || !errors.Is(err, ErrBadGlob) {
					t.Fatalf("want nil and ErrBadGlob, got %v, %v", g, err)
				}
				if strings.Contains(err.Error(), pattern) {
					t.Error("error echoes refused pattern")
				}
			})
		}
	}
}

// The error of a refused glob does not repeat the glob: an error message never echoes its input.
func TestGlobErrorDoesNotEchoInput(t *testing.T) {
	t.Parallel()

	_, err := CompileGlob("/marker-4711/[", globCtx(osLinux))
	if err == nil || strings.Contains(err.Error(), "marker-4711") {
		t.Errorf("error = %v; want an error without the pattern", err)
	}
}

// A nil glob matches nothing.
func TestGlobNilMatchesNothing(t *testing.T) {
	t.Parallel()

	var g *Glob
	if g.Match("/a") {
		t.Error("a nil glob matched")
	}
}

func FuzzGlob(f *testing.F) {
	for _, seed := range [][2]string{
		{"/a/**/z", "/a/b/z"},
		{"**/.env.*", "/w/.env.x"},
		{"~/{a,b}/[^c]?*", "/home/u/a/dx"},
		{"{~/a,/b}/x", "/home/u/a/x"},
		{`/a/\*`, "/a/*"},
		{"/a/[", "/a/["},
		{"{{{{,},},},}", "/"},
		{`C:\x\**`, "c:/x/y"},
		{"/**/**/**/a", "/a/a/a/b"},
	} {
		for i := range uint8(3) {
			f.Add(seed[0], seed[1], i)
		}
	}

	f.Fuzz(func(t *testing.T, pattern, path string, osIndex uint8) {
		osName := [...]string{osLinux, osDarwin, osWindows}[osIndex%3]

		g, err := compileGlob(pattern, globCtx(osName), noFS())
		if (g == nil) == (err == nil) {
			t.Fatalf("compileGlob(%q) = %v, %v; want exactly one", pattern, g, err)
		}

		// Matching never panics, also on a nil glob, and never accepts a path that is empty,
		// relative or not clean.
		if !g.Match(path) {
			return
		}

		if !strings.HasPrefix(path, "/") && !hasDrive(path) {
			t.Errorf("glob %q matched the relative path %q", pattern, path)
		}

		for _, seg := range strings.Split(path, "/") {
			if seg == "." || seg == ".." {
				t.Errorf("glob %q matched %q, which is not clean", pattern, path)
			}
		}
	})
}
