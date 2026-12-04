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
// skipping the POSIX parse (Parse) or both parses (Classify) changes no
// result. The commands are random sequences of shell tokens, with every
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
