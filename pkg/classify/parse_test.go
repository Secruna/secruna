// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// seg is a compact form of a Segment for table comparisons.
type seg struct {
	Program string
	Args    []string
	Depth   int
}

func compact(p Parsed) []seg {
	out := make([]seg, 0, len(p.Segments))
	for _, s := range p.Segments {
		args := s.Args
		if args == nil {
			args = []string{}
		}
		out = append(out, seg{Program: s.Program, Args: args, Depth: s.Depth})
	}
	return out
}

func a(s ...string) []string { return append([]string{}, s...) }

// TestParseSegments covers guard-classification §6.2: control operators,
// quote removal, substitutions, subshells and compound commands.
func TestParseSegments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want []seg
	}{
		{
			name: "acceptance 1: pipe, sh -c with substitution, quoted path",
			in:   `curl -s https://example.com/x | sh -c "$(cat)" && rm -rf "$HOME/a b"`,
			want: []seg{
				{"curl", a("-s", "https://example.com/x"), 0},
				{"sh", a("-c", "$(cat)"), 0},
				{"cat", a(), 1},
				{"rm", a("-rf", "$HOME/a b"), 0},
			},
		},
		{
			name: "every control operator separates segments",
			in:   "a; b && c || d | e & f\ng |& h",
			want: []seg{
				{"a", a(), 0},
				{"b", a(), 0},
				{"c", a(), 0},
				{"d", a(), 0},
				{"e", a(), 0},
				{"f", a(), 0},
				{"g", a(), 0},
				{"h", a(), 0},
			},
		},
		{
			name: "quote removal on program and arguments",
			in:   `c'u'rl "a b" 'c d' e\ f "/usr/bin/x"`,
			want: []seg{{"curl", a("a b", "c d", "e f", "/usr/bin/x"), 0}},
		},
		{
			name: "acceptance 2: command substitution and subshell carry depth",
			in:   `echo "$(git rev-parse HEAD)"; (cd x && ls)`,
			want: []seg{
				{"echo", a("$(git rev-parse HEAD)"), 0},
				{"git", a("rev-parse", "HEAD"), 1},
				{"cd", a("x"), 1},
				{"ls", a(), 1},
			},
		},
		{
			name: "nested substitutions",
			in:   `a $(b $(c))`,
			want: []seg{{"a", a("$(b $(c))"), 0}, {"b", a("$(c)"), 1}, {"c", a(), 2}},
		},
		{
			name: "backticks",
			in:   "echo `date`",
			want: []seg{{"echo", a("$(date)"), 0}, {"date", a(), 1}},
		},
		{
			name: "process substitution",
			in:   `diff <(ls a) >(tee b)`,
			want: []seg{
				{"diff", a("<(ls a)", ">(tee b)"), 0},
				{"ls", a("a"), 1},
				{"tee", a("b"), 1},
			},
		},
		{
			name: "block does not nest",
			in:   `{ pwd; id; }`,
			want: []seg{{"pwd", a(), 0}, {"id", a(), 0}},
		},
		{
			name: "if, for and while bodies and conditions",
			in:   "if test -f a; then rm a; fi\nfor i in $(ls); do echo $i; done\nwhile false; do :; done",
			want: []seg{
				{"test", a("-f", "a"), 0},
				{"rm", a("a"), 0},
				{"ls", a(), 1},
				{"echo", a("$i"), 0},
				{"false", a(), 0},
				{":", a(), 0},
			},
		},
		{
			name: "function body is visited",
			in:   `f() { curl x; }; f`,
			want: []seg{{"curl", a("x"), 0}, {"f", a(), 0}},
		},
		{
			name: "test clause is no segment but its substitutions are",
			in:   `[[ -n $(id) ]]`,
			want: []seg{{"id", a(), 1}},
		},
		{
			name: "arithmetic is no segment",
			in:   `echo $((1+2))`,
			want: []seg{{"echo", a("$((1 + 2))"), 0}},
		},
		{
			name: "comments are ignored",
			in:   "ls # rm -rf /",
			want: []seg{{"ls", a(), 0}},
		},
		{
			name: "declaration is a segment",
			in:   `export A=1`,
			want: []seg{{"export", a("A=1"), 0}},
		},
		{
			name: "dynamic program word keeps its source text",
			in:   `$CMD x`,
			want: []seg{{"$CMD", a("x"), 0}},
		},
		{
			name: "empty input has no segment",
			in:   "   \n",
			want: []seg{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: unexpected error %v", err)
			}
			if got := compact(p); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("segments\n got: %#v\nwant: %#v", got, tc.want)
			}
		})
	}
}

// TestParseAssignments covers environment assignments before a command and
// an assignment without a command (program <none>, §6.2).
func TestParseAssignments(t *testing.T) {
	t.Parallel()

	p, err := Parse(`FOO=1 BAR="x y" curl x; ONLY=$(id)`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Segments) != 3 {
		t.Fatalf("got %d segments, want 3: %#v", len(p.Segments), p.Segments)
	}
	if got, want := p.Segments[0].Assigns, []Assign{{Name: "FOO", Value: "1"}, {Name: "BAR", Value: "x y"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("assigns of curl: got %#v, want %#v", got, want)
	}
	if got := p.Segments[0].Program; got != "curl" {
		t.Errorf("program = %q, want curl", got)
	}
	if got := p.Segments[1]; got.Program != ProgramNone || got.Depth != 0 ||
		!reflect.DeepEqual(got.Assigns, []Assign{{Name: "ONLY", Value: "$(id)"}}) {
		t.Errorf("assignment-only segment = %#v", got)
	}
	if got := p.Segments[2]; got.Program != "id" || got.Depth != 1 {
		t.Errorf("substitution in assignment = %#v, want id at depth 1", got)
	}
}

// TestParseRedirections covers redirections attached to a segment.
func TestParseRedirections(t *testing.T) {
	t.Parallel()

	p, err := Parse(`cat < in.txt > "out file" 2>&1 >> log`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(p.Segments) != 1 {
		t.Fatalf("got %d segments, want 1", len(p.Segments))
	}
	want := []Redir{
		{Op: "<", Target: "in.txt"},
		{Op: ">", Target: "out file"},
		{Fd: "2", Op: ">&", Target: "1"},
		{Op: ">>", Target: "log"},
	}
	s := p.Segments[0]
	if !reflect.DeepEqual(s.Redirs, want) {
		t.Errorf("redirs\n got: %#v\nwant: %#v", s.Redirs, want)
	}
	if len(s.Args) != 0 {
		t.Errorf("redirection targets leaked into args: %#v", s.Args)
	}
}

// rseg is a Segment reduced to what the compound-redirection table compares.
type rseg struct {
	Program string
	Depth   int
	Redirs  []Redir
}

// TestParseCompoundRedirections: the redirections of a compound command
// (block, subshell, loop, if, test) are not dropped.
// Every segment inside the compound carries them, the enclosing ones first;
// a compound without an inner segment yields a <none> segment holding them.
// Segments inside a substitution do not inherit them (their output goes to
// the substitution).
func TestParseCompoundRedirections(t *testing.T) {
	t.Parallel()

	out := func(op, target string) Redir { return Redir{Op: op, Target: target} }
	tests := []struct {
		name string
		in   string
		want []rseg
	}{
		{"block", `{ cat key; echo x; } >> out`, []rseg{
			{"cat", 0, []Redir{out(">>", "out")}},
			{"echo", 0, []Redir{out(">>", "out")}},
		}},
		{"subshell", `(echo x) > rc`, []rseg{
			{"echo", 1, []Redir{out(">", "rc")}},
		}},
		{"while reads a file", `while read l; do :; done < secret`, []rseg{
			{"read", 0, []Redir{out("<", "secret")}},
			{":", 0, []Redir{out("<", "secret")}},
		}},
		{"for with inner redirection", `for i in 1; do echo x > a; done > b`, []rseg{
			{"echo", 0, []Redir{out(">", "b"), out(">", "a")}},
		}},
		{"if and nested block", `if true; then { cat x; } 2> e; fi > o`, []rseg{
			{"true", 0, []Redir{out(">", "o")}},
			{"cat", 0, []Redir{out(">", "o"), {Fd: "2", Op: ">", Target: "e"}}},
		}},
		{"substitution does not inherit", `{ echo $(id); } > f`, []rseg{
			{"echo", 0, []Redir{out(">", "f")}},
			{"id", 1, nil},
		}},
		{"test clause has no segment", `[[ -f a ]] > f`, []rseg{
			{ProgramNone, 0, []Redir{out(">", "f")}},
		}},
		{"substitution in the target is visited", `{ a; } > "$(b)"`, []rseg{
			{"b", 1, nil},
			{"a", 0, []Redir{out(">", "$(b)")}},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: unexpected error %v", err)
			}
			got := make([]rseg, 0, len(p.Segments))
			for _, s := range p.Segments {
				got = append(got, rseg{Program: s.Program, Depth: s.Depth, Redirs: s.Redirs})
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("segments\n got: %#v\nwant: %#v", got, tc.want)
			}
		})
	}
}

// TestParseNestingLimit: nesting of any construct, not only substitutions and
// subshells, is bounded by MaxNesting and returns the typed limit error with
// no segment (NFR-1.3 "deeply nested"). Maximum-size
// bracket bombs are refused before mvdan.cc/sh parses them.
func TestParseNestingLimit(t *testing.T) {
	t.Parallel()

	wrap := func(n int, open, mid, closing string) string {
		return strings.Repeat(open, n) + mid + strings.Repeat(closing, n)
	}
	over := MaxNesting + 1
	tests := []struct {
		name  string
		in    string
		limit string // "" means no error expected
	}{
		{"blocks at limit", wrap(MaxNesting, "{ ", "a; ", "}; "), ""},
		{"blocks above limit", wrap(over, "{ ", "a; ", "}; "), LimitNesting},
		{"if bodies above limit", wrap(over, "if a; then ", "b; ", "fi; "), LimitNesting},
		{"while bodies above limit", wrap(over, "while a; do ", "b; ", "done; "), LimitNesting},
		{"parameter expansions above limit", "echo " + wrap(over, "${a:-", "x", "}"), LimitNesting},
		{"arithmetic above limit", "echo $(( " + wrap(over, "( ", "1", " )") + " ))", LimitNesting},
		{"test groups above limit", "[[ " + wrap(over, "( ", "a", " )") + " ]]", LimitNesting},
		{"quoted brackets are data", "awk '" + strings.Repeat("(", 4*MaxNesting) + "'", ""},
		{"quoted closers do not hide nesting", wrap(over, "{ ')'; ", "a; ", "}; "), LimitNesting},
		{"bomb of open parentheses", strings.Repeat("(", MaxInputBytes), LimitNesting},
		{"bomb of substitutions", strings.Repeat("$(", MaxInputBytes/2), LimitNesting},
		{"bomb of arithmetic", strings.Repeat("$((", MaxInputBytes/3), LimitNesting},
		{"bomb in double quotes", strings.Repeat(`"$(`, MaxInputBytes/3), LimitNesting},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := Parse(tc.in)
			if tc.limit == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			var le *LimitError
			if !errors.As(err, &le) {
				t.Fatalf("error = %v, want *LimitError", err)
			}
			if le.Limit != tc.limit {
				t.Errorf("limit = %q, want %q", le.Limit, tc.limit)
			}
			if p.Segments != nil {
				t.Errorf("partial result returned with the error: %d segments", len(p.Segments))
			}
		})
	}
}

// TestBracketsTooDeepBoundary covers both sides of the count that spares the
// scan: too few brackets to nest too deeply, and more of them that do not nest.
func TestBracketsTooDeepBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"no brackets", "ls", false},
		{"mixed at limit", strings.Repeat("({", MaxNesting/2), false},
		{"parentheses one above limit", strings.Repeat("(", MaxNesting+1), true},
		{"braces one above limit", strings.Repeat("{", MaxNesting+1), true},
		{"mixed one above limit", strings.Repeat("({", MaxNesting/2) + "(", true},
		{"many flat", strings.Repeat("() {} ", MaxNesting), false},
		{"many in single quotes", "'" + strings.Repeat("({", MaxNesting) + "'", false},
		{"flat before deep", strings.Repeat("() ", MaxNesting) + strings.Repeat("{", MaxNesting+1), true},
	} {
		if got := bracketsTooDeep(tc.in); got != tc.want {
			t.Errorf("%s: bracketsTooDeep = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestParseLimits covers §6.9: exceeding a limit is a typed error and never a
// partial result.
func TestParseLimits(t *testing.T) {
	t.Parallel()

	nest := func(n int) string { // n nested substitutions
		return strings.Repeat("a $(", n) + "a" + strings.Repeat(")", n)
	}
	tests := []struct {
		name  string
		in    string
		limit string // "" means no error expected
	}{
		{"input at limit", strings.Repeat("a", MaxInputBytes), ""},
		{"input above limit", strings.Repeat("a", MaxInputBytes+1), LimitInputBytes},
		{"depth at limit", nest(MaxDepth), ""},
		{"depth above limit", nest(MaxDepth + 1), LimitDepth},
		// Spaces matter: Bash reads "((((a))))" as one arithmetic command.
		{"subshells above limit", strings.Repeat("( ", MaxDepth+1) + "a" + strings.Repeat(" )", MaxDepth+1), LimitDepth},
		{"segments at limit", strings.Repeat("a;", MaxSegments), ""},
		{"segments above limit", strings.Repeat("a;", MaxSegments+1), LimitSegments},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := Parse(tc.in)
			if tc.limit == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			var le *LimitError
			if !errors.As(err, &le) {
				t.Fatalf("error = %v, want *LimitError", err)
			}
			if le.Limit != tc.limit {
				t.Errorf("limit = %q, want %q", le.Limit, tc.limit)
			}
			if p.Segments != nil {
				t.Errorf("partial result returned with the error: %d segments", len(p.Segments))
			}
		})
	}
}

// TestParseSyntaxError: a syntax error is typed, returns no segment and does
// not echo the input.
func TestParseSyntaxError(t *testing.T) {
	t.Parallel()

	for _, in := range []string{`echo "SECRETVALUE`, `a && && b`, `$(`, `case x in`} {
		p, err := Parse(in)
		var se *SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("Parse(%q) error = %v, want *SyntaxError", in, err)
			continue
		}
		if p.Segments != nil {
			t.Errorf("Parse(%q) returned segments with the error", in)
		}
		if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("error echoes the input: %q", err.Error())
		}
	}
}

// TestParseFields pins whole segments for quote removal, declarations,
// assignment values and redirections, including here-document and
// here-string bodies, which are data (§6.2): a substitution inside them is no
// segment.
func TestParseFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want []Segment
	}{
		{"double-quoted backslashes", `echo "a\\b" "c\$d" "e\xf" 'g\h' i\\j`, []Segment{
			{Program: "echo", Args: a(`a\b`, `c$d`, `e\xf`, `g\h`, `i\j`)},
		}},
		{"naked declaration", `export A`, []Segment{{Program: "export", Args: a("A")}}},
		{"append declaration", `export A+=b`, []Segment{{Program: "export", Args: a("A+=b")}}},
		{"array assignment", `arr=(a "b c")`, []Segment{
			{Program: ProgramNone, Assigns: []Assign{{Name: "arr", Value: `(a "b c")`}}},
		}},
		{"append assignment", `A+=b cmd`, []Segment{
			{Program: "cmd", Assigns: []Assign{{Name: "A", Value: "b"}}},
		}},
		{"ANSI-C quoting keeps its source", `$'\x63url' x`, []Segment{
			{Program: `$'\x63url'`, Args: a("x"), Dynamic: true},
		}},
		{"ANSI-C quoting in words, values and targets", `X=$'\x61' cat $'\x2eenv' p$'\141'q > $'o\x75t' <<< $'b\n'`, []Segment{
			{
				Program: "cat", Args: a(".env", "paq"), Assigns: []Assign{{Name: "X", Value: "a"}},
				Redirs: []Redir{{Op: ">", Target: "out"}, {Op: "<<<", Target: "b\n", Body: "b\n"}},
			},
		}},
		{"undecoded ANSI-C quoting keeps its source", `cat $'\cA'`, []Segment{{Program: "cat", Args: a(`$'\cA'`)}}},
		{"array element assignment", `a[1]=x m["k v"]+=y n[$(id)]=z`, []Segment{
			{Program: ProgramNone, Assigns: []Assign{
				{Name: "a", Index: "1", Value: "x"},
				{Name: "m", Index: `"k v"`, Value: "y"},
				{Name: "n", Index: "$(id)", Value: "z"},
			}},
			{Program: "id", Depth: 1},
		}},
		{"array element declaration", `declare a[1]=x b[i+1]+=y c[2]`, []Segment{
			{Program: "declare", Args: a("a[1]=x", "b[i + 1]+=y", "c[2]")},
		}},
		{"quoted here-document: delimiter and body", "cat <<'EOF'\n$(id)\nEOF\n", []Segment{
			{Program: "cat", Redirs: []Redir{{Op: "<<", Target: "EOF", Body: "$(id)\n"}}},
		}},
		{"unquoted here-document body is data", "cat <<EOF\n$(id)\nEOF\n", []Segment{
			{Program: "cat", Redirs: []Redir{{Op: "<<", Target: "EOF"}}},
		}},
		{"here-string body is data", `cat <<< "$(id)"`, []Segment{
			{Program: "cat", Redirs: []Redir{{Op: "<<<", Target: "$(id)"}}},
		}},
		{"compound here-document body is data", "{ cat; } <<EOF\n$(id)\nEOF\n", []Segment{
			{Program: "cat", Redirs: []Redir{{Op: "<<", Target: "EOF"}}},
		}},
		{"file target substitution is visited", `cat > "$(id)"`, []Segment{
			{Program: "cat", Redirs: []Redir{{Op: ">", Target: "$(id)"}}},
			{Program: "id", Depth: 1},
		}},
		// Stated limits: the let and time keywords are no segment, their
		// operands are walked.
		{"let is no segment, its substitution is", `let x=$(id)`, []Segment{{Program: "id", Depth: 1}}},
		{"time is no segment, its command is", `time curl x`, []Segment{{Program: "curl", Args: a("x")}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: unexpected error %v", err)
			}
			if !reflect.DeepEqual(p.Segments, tc.want) {
				t.Errorf("segments\n got: %#v\nwant: %#v", p.Segments, tc.want)
			}
		})
	}
}

// TestDecodeANSIC: the escapes that every shell with $'…' reads the same way
// are decoded; any other escape leaves the whole string undecoded.
func TestDecodeANSIC(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		``:                           "",
		`plain $(id) é`:              "plain $(id) é",
		`\a\b\e\E\f\n\r\t\v`:         "\a\b\x1b\x1b\f\n\r\t\v",
		`\\ \' \" \?`:                `\ ' " ?`,
		`\x2eenv \x9x \x412`:         ".env \tx A2",
		`\56env \0101 \1019 \7`:      ".env \b1 A9 \a",
		`\u002eenv \u41 \U0000002eg`: ".env A .g",
	} {
		if got, ok := decodeANSIC(in); !ok || got != want {
			t.Errorf("decodeANSIC(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{
		`\`, `\q`, `\8`, `\x`, `\xg`, `\x{41}`, `\u`, `\cA`, // no or differing meaning
		`a\0b`, `a\x00b`, `a\u0000b`, // NUL ends the string
		`\xc3\xa9`, `\351`, `\400`, `\u00e9`, `\U0001F600`, // bytes and locale
	} {
		if got, ok := decodeANSIC(in); ok || got != "" {
			t.Errorf("decodeANSIC(%q) = %q, %v, want undecoded", in, got, ok)
		}
	}
}

// TestClassifyANSIC: an argument or a shell body in $'…' gets the class and
// the tags of the text it decodes to.
func TestClassifyANSIC(t *testing.T) {
	t.Parallel()

	tb, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify(`cat .env`, Scope{}, tb).Tags; !reflect.DeepEqual(got, a("credential_access")) {
		t.Fatalf("tags of the plain command = %v, want credential_access", got)
	}
	for escaped, plain := range map[string]string{
		`cat $'\x2eenv'`:             `cat .env`,
		`git $'\x70ush' origin main`: `git push origin main`,
		`bash -c $'git\x20push'`:     `bash -c 'git push'`,
		`bash <<< $'cat\x20\x2eenv'`: `bash <<< 'cat .env'`,
	} {
		got, want := Classify(escaped, Scope{}, tb), Classify(plain, Scope{}, tb)
		if got.Class != want.Class || !reflect.DeepEqual(got.Tags, want.Tags) {
			t.Errorf("%s = %v %v, want %v %v as for %s", escaped, got.Class, got.Tags, want.Class, want.Tags, plain)
		}
	}
}

// TestParseDynamicProgram: a program word that the shell may expand into
// another program is marked, so that literal text that looks like an
// expansion ('$(rm -rf /)') is told apart from a real one.
func TestParseDynamicProgram(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		program string
		dynamic bool
	}{
		{`curl x`, "curl", false},
		{`"/usr/bin/curl" x`, "/usr/bin/curl", false},
		{`'$(rm -rf /)' x`, "$(rm -rf /)", false},
		{`'$CMD' x`, "$CMD", false},
		{`\*x`, "*x", false},
		{`export A=1`, "export", false},
		{`A=1`, ProgramNone, false},
		{`$CMD x`, "$CMD", true},
		{`"$CMD" x`, "$CMD", true},
		{`$(echo rm) x`, "$(echo rm)", true},
		{`{rm,-rf,/tmp/x}`, "{rm,-rf,/tmp/x}", true},
		{`c{u,}rl x`, "c{u,}rl", true},
		{`/bin/r? x`, "/bin/r?", true},
		{`/bin/[r]m x`, "/bin/[r]m", true},
		{`~/bin/x`, "~/bin/x", true},
		{`$"curl" x`, "curl", true},
		{`@(curl) x`, "@(curl)", true},
	}
	for _, tc := range tests {
		p, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): unexpected error %v", tc.in, err)
			continue
		}
		if len(p.Segments) == 0 {
			t.Errorf("Parse(%q): no segment", tc.in)
			continue
		}
		s := p.Segments[0]
		if s.Program != tc.program || s.Dynamic != tc.dynamic {
			t.Errorf("Parse(%q) = program %q dynamic %v, want %q %v", tc.in, s.Program, s.Dynamic, tc.program, tc.dynamic)
		}
	}
}

// TestParseBashOnly: input the Bash dialect rejects is a syntax error with no
// segment, also when the POSIX dialect accepts it. Bash runs the lines before
// a syntax error, and the POSIX tree of those lines can hide a command: in the
// first case Bash ends $'\” at the third quote and runs rm, POSIX reads rm as
// quoted text.
func TestParseBashOnly(t *testing.T) {
	t.Parallel()

	tb, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"echo $'\\'' ; rm -rf /tmp/x #'\nfunction x;",
		"a[ # ]=1; rm -rf /tmp/x\nfunction x;",
		"function x; echo done",
		"[[ a",
		"[[ a && rm -rf /tmp/x",
	} {
		if _, err := parseShell(in, syntax.LangPOSIX); err != nil {
			t.Errorf("POSIX rejects %q (%v); the case does not tell the dialects apart", in, err)
		}
		_, bashErr := parseShell(in, syntax.LangBash)
		p, err := Parse(in)
		var se *SyntaxError
		if !errors.As(err, &se) || !reflect.DeepEqual(err, bashErr) {
			t.Errorf("Parse(%q): error = %v, want the Bash error %v", in, err, bashErr)
		}
		if p.Segments != nil {
			t.Errorf("Parse(%q): segments returned: %#v", in, compact(p))
		}
		c := Classify(in, Scope{}, tb)
		if c.Class != ClassUnknown || c.ParseError != "syntax" || !reflect.DeepEqual(c.Tags, []string{TagIndirection}) {
			t.Errorf("Classify(%q) = %v %v, parse error %q; want unknown, indirection, syntax", in, c.Class, c.Tags, c.ParseError)
		}
	}
}

// TestParseDocumentedLimits pins the literal values of §6.9 (nesting depth
// above 3, more than 256 segments) and §6.1 (1) (65,536 bytes), which the
// boundary tests of TestParseLimits derive from the constants.
func TestParseDocumentedLimits(t *testing.T) {
	t.Parallel()

	if MaxInputBytes != 65536 || MaxDepth != 3 || MaxSegments != 256 {
		t.Errorf("limits = %d bytes, depth %d, %d segments; want 65536, 3, 256", MaxInputBytes, MaxDepth, MaxSegments)
	}
	for in, limit := range map[string]string{
		"a $(a $(a $(a $(a))))":      LimitDepth,
		strings.Repeat("a;", 257):    LimitSegments,
		strings.Repeat("a", 65537):   LimitInputBytes,
		"( ( ( ( a ) ) ) )":          LimitDepth,
		strings.Repeat("a;", 256):    "",
		"a $(a $(a $(a)))":           "",
		strings.Repeat("a", 65536-1): "",
	} {
		_, err := Parse(in)
		var le *LimitError
		switch {
		case limit == "" && err != nil:
			t.Errorf("Parse(%d bytes): unexpected error %v", len(in), err)
		case limit != "" && (!errors.As(err, &le) || le.Limit != limit):
			t.Errorf("Parse(%d bytes): error = %v, want limit %s", len(in), err, limit)
		}
	}
}

// TestWordLimit: the 4,096 words of §6.9 bound matching, not parsing. Parse
// returns every word of a longer command; Classify does not match it and
// reports the limit, never a class below unknown.
func TestWordLimit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		words      int
		parseError string
	}{
		{4096, ""},
		{4097, "limit:" + LimitWords},
	} {
		cmd := "echo" + strings.Repeat(" a", tc.words-1)
		p, err := Parse(cmd)
		if err != nil || len(p.Segments) != 1 || len(p.Segments[0].Args) != tc.words-1 {
			t.Errorf("Parse(%d words): %d segments, error %v; want one complete segment", tc.words, len(p.Segments), err)
		}
		c := Classify(cmd, Scope{}, nil)
		if c.ParseError != tc.parseError || c.Class != ClassUnknown && tc.parseError != "" {
			t.Errorf("Classify(%d words): class %s, parse error %q; want parse error %q", tc.words, c.Class, c.ParseError, tc.parseError)
		}
	}
}

// TestClassifyFunctionBody: the body of a function counts as if it ran
// (§6.2), whatever its name and whether or not it is called.
func TestClassifyFunctionBody(t *testing.T) {
	t.Parallel()

	for _, cmd := range []string{
		`f() { git push; }`,
		`f() { git push; }; f`,
		`ls() { git push; }; ls`,
		`function f { git push; }; f`,
	} {
		if c := Classify(cmd, Scope{}, nil); c.Class != ClassPublish || c.ParseError != "" {
			t.Errorf("%s: class %s, parse error %q; want publish", cmd, c.Class, c.ParseError)
		}
	}
}

// TestParsePanicContainment: a panic in the parser or in the tree walk ends
// in a *ParserError with no segment and no tree, and the panic value is not
// echoed.
func TestParsePanicContainment(t *testing.T) {
	t.Parallel()

	const secret = "untrusted input must never be echoed"
	tests := map[string]func(string, syntax.LangVariant) (*syntax.File, error){
		"parse": func(string, syntax.LangVariant) (*syntax.File, error) { panic(secret) },
		"walk": func(string, syntax.LangVariant) (*syntax.File, error) {
			return &syntax.File{Stmts: []*syntax.Stmt{nil}}, nil // invalid tree
		},
	}
	for name, parse := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, tree, err := parseTreeWith("a", false, parse)
			var pe *ParserError
			if !errors.As(err, &pe) {
				t.Fatalf("error = %v, want *ParserError", err)
			}
			if p.Segments != nil || tree != nil {
				t.Errorf("result returned with the error: %#v, tree %v", p.Segments, tree)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error echoes the panic value: %q", err.Error())
			}
		})
	}
}

// FuzzParse: no panic, bounded time, and either an error with no result or a
// complete result within the limits.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`curl -s https://example.com/x | sh -c "$(cat)" && rm -rf "$HOME/a b"`,
		"a; b && c || d | e & f\ng |& h",
		`diff <(ls a) >(tee b)`,
		"cat <<EOF\n$(id)\nEOF\n",
		`f() { (a $(b ` + "`c`" + `)); }; f`,
		strings.Repeat("$(", 64),
		strings.Repeat("a|", 300),
		// Maximum-size nesting bombs: each must finish within 1 s.
		strings.Repeat("(", MaxInputBytes),
		strings.Repeat("$((", MaxInputBytes/3),
		strings.Repeat(`"$(`, MaxInputBytes/3),
		`{ cat k; } >> out; while read l; do :; done < s`,
		`echo "unterminated`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		// A timer, not a clock read (pkg/ forbids time.Now); it also catches
		// a Parse that never returns.
		type result struct {
			p   Parsed
			err error
		}
		done := make(chan result, 1)
		go func() {
			p, err := Parse(in)
			done <- result{p, err}
		}()
		var r result
		select {
		case r = <-done:
		case <-time.After(time.Second):
			t.Fatalf("Parse took more than 1 s on %d bytes", len(in))
		}
		p, err := r.p, r.err
		if err != nil {
			if p.Segments != nil {
				t.Fatalf("error %v with %d segments", err, len(p.Segments))
			}
			return
		}
		if len(in) > MaxInputBytes {
			t.Fatalf("input of %d bytes accepted", len(in))
		}
		if len(p.Segments) > MaxSegments {
			t.Fatalf("%d segments accepted", len(p.Segments))
		}
		for _, s := range p.Segments {
			if s.Depth < 0 || s.Depth > MaxDepth {
				t.Fatalf("segment depth %d out of range", s.Depth)
			}
			if s.Program == "" {
				t.Fatalf("segment without program token: %#v", s)
			}
		}
	})
}

// TestPipeAtEndNeverParses is the property behind the shortcut of parseTree:
// a command that pipeAtEnd accepts parses in neither dialect, so
// skipping the parse (Classify) or the POSIX parse (ClassifyCommand) changes
// no result. The commands are random sequences of shell tokens, with every
// construct that could leave a final | or && open, ending in such an
// operator.
func TestPipeAtEndNeverParses(t *testing.T) {
	t.Parallel()
	toks := []string{
		"a", "ls", "x=1", "a=(", ")", "(", "{", "}", "$(", "`", "'", `"`, "$((", "((", "))", "[[", "]]", "${", "$",
		";", ";;", ";&", "&", "&&", "||", "|", "|&", ">", ">|", ">>", "&>", "\n", " ", "!", "case", "x", "in", "esac",
		"if", "then", "fi", "for", "do", "done", "while", "function", "f", "select", "coproc", "time", "let", "declare",
		"a[1]=", "@(", "*", "?", "~", "=~", "]", "[", "--", "%", "=", ":", "a+=", "else", "until", "$'", `$"`,
	}
	ends := []string{"|", "||", "| ", "|\n", " |  \n\n", "| |", "&&", " && ", "&&\n", "&&&", "|&&"}
	checked := 0
	for i := range 20000 {
		r := rand.New(rand.NewPCG(212, uint64(i))) //nolint:gosec // G404: deterministic test generator, not a secret
		var b strings.Builder
		for range 1 + r.IntN(12) {
			b.WriteString(toks[r.IntN(len(toks))])
			if r.IntN(2) == 0 {
				b.WriteByte(' ')
			}
		}
		b.WriteString(ends[r.IntN(len(ends))])
		cmd := b.String()
		if !pipeAtEnd(cmd) {
			continue
		}
		checked++
		for _, lang := range []syntax.LangVariant{syntax.LangBash, syntax.LangPOSIX} {
			if _, err := parseShell(cmd, lang); err == nil {
				t.Fatalf("pipeAtEnd(%q) but %v parses it", cmd, lang)
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d commands checked", checked)
	}
	for _, cmd := range []string{"a #|", `a \|`, "cat <<E\na|", "a | b", "a &", "a && b"} {
		if pipeAtEnd(cmd) {
			t.Errorf("pipeAtEnd(%q), which may parse", cmd)
		}
	}
}
