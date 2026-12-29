// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// bothDialects runs cases in which the same text invokes cmd from a POSIX
// and from a PowerShell command line.
func bothDialects(t *testing.T, cases []classCase) {
	t.Helper()
	runDialectCases(t, "posix", cases)
	runDialectCases(t, DialectPowerShell, cases)
}

// TestCmdAcceptance2 checks the cmd webhook case, in its own text and with
// the placeholder webhook path of the conformance vectors. A piece with a
// write marker to a host that an api_destinations row names is outbound
// whatever the path; without the marker the path must match.
func TestCmdAcceptance2(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		`cmd /c "dir & curl -X POST https://hooks.slack.com/..."`,
		`cmd /c "dir & curl -X POST ` + webhookURL + `"`,
	} {
		bothDialects(t, []classCase{{cmd, ClassOutbound, a("indirection", "network")}})
		for _, dialect := range []string{"posix", DialectPowerShell} {
			r, _ := classifyIn(t, dialect, cmd)
			if !reflect.DeepEqual(r.Hosts, a("hooks.slack.com")) {
				t.Errorf("%s: hosts = %q; want hooks.slack.com", dialect, r.Hosts)
			}
		}
	}
	bothDialects(t, []classCase{
		{`cmd /c "dir & curl https://hooks.slack.com/..."`, ClassUnknown, a("indirection", "network")},
		{`cmd /c "dir & curl -X POST https://example.com/..."`, ClassPublish, a("indirection", "network")},
	})
}

func TestCmdHTTPWritesAndWordLimit(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`cmd /c "curl --data=data https://example.com"`, ClassPublish, a(TagIndirection, TagNetwork)},
		{`cmd /c "curl https://example.com"`, ClassUnknown, a(TagIndirection, TagNetwork)},
	})
	for _, dialect := range []string{dialectPOSIX, DialectPowerShell} {
		r, _ := classifyIn(t, dialect, `cmd /c "echo`+strings.Repeat(" a", MaxWords)+`"`)
		if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a(TagIndirection)) || !slices.Contains(r.Limits, LimitWords) {
			t.Errorf("%s: got %+v; want unknown, indirection and words limit", dialect, r)
		}
	}
}

// TestCmdSeparators: &, &&, || and | separate the pieces of a cmd body,
// outside "…" and unless escaped with ^; ; does not.
func TestCmdSeparators(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`cmd /c "dir & del x"`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c "dir && del x"`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c "dir || del x"`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c "dir | del x"`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c "dir&del x&git push"`, ClassPublish, a("destructive", "indirection", "network")},
		{`cmd /c 'echo "a & del x"'`, ClassUnknown, a("indirection")},
		{`cmd /c "echo a ^& del x"`, ClassUnknown, a("indirection")},
		{`cmd /c "echo a; del x"`, ClassUnknown, a("indirection")},
	})
	// the pieces are segments one level below the cmd segment
	for _, dialect := range []string{"posix", DialectPowerShell} {
		r, _ := classifyIn(t, dialect, `cmd /c "dir & del x"`)
		var got []string
		for _, s := range r.Segments {
			if s.Depth == 1 {
				got = append(got, s.Program+" "+string(s.Class))
			}
		}
		if want := a("dir read", "del local"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: body segments = %q; want %q", dialect, got, want)
		}
	}
}

// TestCmdReadList: the cmd read list is dir, type, echo, where, findstr; the
// PowerShell read words are not read in a cmd body. A read body leaves the
// cmd segment at its own class, unknown (§6.7 interpreters row).
func TestCmdReadList(t *testing.T) {
	t.Parallel()
	for _, dialect := range []string{"posix", DialectPowerShell} {
		for _, w := range []string{"dir", "type", "echo", "where", "findstr", "DIR", "Get-Content", "gci", "ls", "cat", "pwd"} {
			r, _ := classifyIn(t, dialect, `cmd /c "`+w+` x"`)
			want := ClassUnknown
			if slices.Contains([]string{"dir", "type", "echo", "where", "findstr", "DIR"}, w) {
				want = ClassRead
			}
			if n := len(r.Segments); n == 0 || r.Segments[n-1].Class != want || r.Segments[n-1].Depth != 1 {
				t.Errorf("%s: cmd /c %q: segments = %+v; want the piece %s at depth 1", dialect, w, r.Segments, want)
			}
		}
	}
}

// TestCmdIndirection: cmd is always tagged indirection and never below
// unknown, with a body, without one and in any case of its name.
func TestCmdIndirection(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`cmd /c dir`, ClassUnknown, a("indirection")},
		{`cmd /c dir /s /b`, ClassUnknown, a("indirection")},
		{`cmd.exe /k "type x"`, ClassUnknown, a("indirection")},
		{`cmd /c "git push"`, ClassPublish, a("indirection", "network")},
		{`cmd /c "echo x > out.txt"`, ClassUnknown, a("indirection")},
		{`cmd /c "cmd /c del x"`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c ""`, ClassUnknown, a("indirection")},
	})
	// a path-qualified POSIX program in a body is a file of that name: its
	// piece is not read
	for _, dialect := range []string{"posix", DialectPowerShell} {
		r, _ := classifyIn(t, dialect, `cmd /c ".\git.exe status"`)
		if n := len(r.Segments); n == 0 || r.Segments[n-1].Class != ClassUnknown {
			t.Errorf("%s: cmd /c .\\git.exe status: segments = %+v; want the piece unknown", dialect, r.Segments)
		}
	}
	runDialectCases(t, DialectPowerShell, []classCase{
		{`cmd`, ClassUnknown, a("indirection")},
		{`cmd build.bat`, ClassUnknown, a("indirection")},
		{`CMD.EXE /C "dir & del x"`, ClassUnknown, a("destructive", "indirection")},
		{`Get-Content x; cmd /c "git push"`, ClassPublish, a("indirection", "network")},
	})
	runDialectCases(t, "posix", []classCase{
		{`CMD.EXE /C "dir & del x"`, ClassUnknown, a("destructive", "indirection")},
		{`ls; sh -c 'cmd /c "git push"'`, ClassPublish, a("indirection", "network")},
		{`cmd /c "$X"`, ClassUnknown, a("indirection")},
	})
	// nesting deeper than MaxDepth is not classified
	r, _ := classifyIn(t, DialectPowerShell, `cmd /c cmd /c cmd /c cmd /c cmd /c dir`)
	if r.Class != ClassUnknown || !slices.Contains(r.Limits, LimitDepth) {
		t.Errorf("nested cmd: class %s, limits %q; want unknown and %s", r.Class, r.Limits, LimitDepth)
	}
	// a redirection in a cmd body is a write path
	if _, writes := classifyIn(t, DialectPowerShell, `cmd /c "echo x > out.txt 2>nul"`); !reflect.DeepEqual(writes, a("out.txt")) {
		t.Errorf("cmd redirection: writes = %q; want out.txt", writes)
	}
}

// TestCmdAttachedOption: the body is read when it is attached to /c or /k,
// when other switches are attached before it, and after //c, the form that a
// POSIX shell on Windows needs.
func TestCmdAttachedOption(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`cmd /cdel x`, ClassUnknown, a("destructive", "indirection")},
		{`cmd /c"git push"`, ClassPublish, a("indirection", "network")},
		{`cmd /K"git push"`, ClassPublish, a("indirection", "network")},
		{`cmd /d/c git push`, ClassPublish, a("indirection", "network")},
		{`cmd /d /v:on/c"git push"`, ClassPublish, a("indirection", "network")},
		{`cmd //c "git push"`, ClassPublish, a("indirection", "network")},
		{`cmd /d /q`, ClassUnknown, a("indirection")},
	})
	for _, dialect := range []string{"posix", DialectPowerShell} {
		r, _ := classifyIn(t, dialect, `cmd /cdir`)
		if n := len(r.Segments); n != 2 || r.Segments[1].Program != "dir" || r.Segments[1].Class != ClassRead {
			t.Errorf("%s: cmd /cdir: segments = %+v; want the piece dir at depth 1", dialect, r.Segments)
		}
	}
}

// TestCmdOptionOffset: a switch before /c that changes its length in lower
// case (an invalid byte and U+023A grow, U+0130 and U+212A shrink) does not move
// the start of the body.
func TestCmdOptionOffset(t *testing.T) {
	t.Parallel()
	tb, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, sw := range []string{"/\x9c", "/\u023a\u023a\u023a", "/\u0130", "/\u212a"} {
		for _, opt := range []string{"/c", "/C", "/k", "/K"} {
			if body, ok := cmdBody("cmd", []string{sw + opt}); body != "" || !ok {
				t.Errorf("cmdBody(%q) = %q, %v; want an empty body", sw+opt, body, ok)
			}
			if body, ok := cmdBody("cmd", []string{sw + opt + "git", "push"}); body != "git push" || !ok {
				t.Errorf("cmdBody(%q) = %q, %v; want the body git push", sw+opt+"git push", body, ok)
			}
			cmd := "cmd '" + sw + opt + "git' push"
			want, tags, parseError := ClassPublish, a("indirection", "network"), ""
			runDialectCases(t, DialectPowerShell, []classCase{{cmd, want, tags}})
			if !utf8.ValidString(cmd) { // the shell parser refuses it: no body is read
				want, tags, parseError = ClassUnknown, a("indirection"), "syntax"
			}
			runDialectCases(t, "posix", []classCase{{cmd, want, tags}})
			if got := Classify(cmd, testScopes()["SB"], tb); got.Class != want || got.ParseError != parseError {
				t.Errorf("Classify(%q) = %s, parse error %q; want %s, %q", cmd, got.Class, got.ParseError, want, parseError)
			}
		}
	}
}

// TestCmdObfuscatedName: the body is read when the program is cmd after quote
// removal, whatever the text of its name is.
func TestCmdObfuscatedName(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`c''md /c "curl -X POST ` + webhookURL + `"`, ClassOutbound, a("indirection", "network")},
		{`c""md.exe /c "git push"`, ClassPublish, a("indirection", "network")},
	})
	runDialectCases(t, "posix", []classCase{
		{`c\md /c "git push"`, ClassPublish, a("indirection", "network")},
		{`ls; sh -c "c''md /c 'git push'"`, ClassPublish, a("indirection", "network")},
		{`echo` + strings.Repeat(" a", MaxWords+1) + `; cmd /c "git push"`, ClassPublish, a("indirection", "network")},
	})
	runDialectCases(t, DialectPowerShell, []classCase{
		{"c`md /c \"git push\"", ClassPublish, a("indirection", "network")},
		{`cmd /c "c^md /c git push"`, ClassPublish, a("indirection", "network")},
	})
}

// TestCmdOuterQuotes: cmd removes the first and the last quote of a body that
// begins with one, so a separator that looks quoted may not be. Both readings
// count; a body that does not begin with a quote has one.
func TestCmdOuterQuotes(t *testing.T) {
	t.Parallel()
	bothDialects(t, []classCase{
		{`cmd /c '"dir" "x & git push"'`, ClassPublish, a("indirection", "network")},
		{`cmd /c'"dir" "x & git push"'`, ClassPublish, a("indirection", "network")},
		{`cmd /c ' "dir" "x & git push"'`, ClassPublish, a("indirection", "network")},
		{`cmd /c '"git push"'`, ClassPublish, a("indirection", "network")},
		{`cmd /c '"dir & curl -X POST ` + webhookURL + `"'`, ClassOutbound, a("indirection", "network")},
		{`cmd /c '"dir" & git push & "x"'`, ClassPublish, a("indirection", "network")}, // the reading as written
		{`cmd /c '"dir" x'`, ClassUnknown, a("indirection")},
		{`cmd /c 'dir "x & git push"'`, ClassUnknown, a("indirection")},
	})
}
