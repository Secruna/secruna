// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

func parseLinesOK(t *testing.T, path, src string) (*LineDoc, []Diagnostic) {
	t.Helper()
	doc, diags := Lines(context.Background(), Input{Path: path, Data: []byte(src)})
	if doc == nil {
		t.Fatalf("Lines(%q) = nil, %+v", src, diags)
	}
	return doc, diags
}

// TestLinesEndings: LF, CRLF, CR and mixed files give the same line numbers
// and texts; empty lines are not returned but still counted.
func TestLinesEndings(t *testing.T) {
	t.Parallel()
	want := []Line{
		{Number: 1, End: 1, Text: "A=1"},
		{Number: 3, End: 3, Text: "B=2"},
		{Number: 4, End: 4, Text: " C = 3"},
	}
	for name, src := range map[string]string{
		"lf":       "A=1\n\nB=2\n C = 3\n",
		"crlf":     "A=1\r\n\r\nB=2\r\n C = 3\r\n",
		"cr":       "A=1\r\rB=2\r C = 3\r",
		"mixed":    "A=1\r\n\rB=2\n C = 3",
		"no-final": "A=1\n\nB=2\n C = 3",
		"bom":      "\xEF\xBB\xBFA=1\n\nB=2\n C = 3\n",
	} {
		doc, diags := parseLinesOK(t, ".env", src)
		if len(diags) != 0 {
			t.Errorf("%s: diagnostics = %+v, want none", name, diags)
		}
		if !reflect.DeepEqual(doc.Lines, want) {
			t.Errorf("%s: lines = %+v, want %+v", name, doc.Lines, want)
		}
	}
}

// TestLinesKey: a line is addressed as line:<n>.
func TestLinesKey(t *testing.T) {
	t.Parallel()
	if got := (Line{Number: 42}).Key(); got != "line:42" {
		t.Errorf("Key() = %q, want line:42", got)
	}
}

// TestLinesTooLong: a 1 MiB single line yields line_too_long at its line, is
// kept cut to MaxLineBytes and marked truncated, and the following lines are
// still returned.
func TestLinesTooLong(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 1<<20)
	for name, src := range map[string]string{
		"lf":   "first\n" + long + "\nafter=1\nlast=2\n",
		"crlf": "first\r\n" + long + "\r\nafter=1\r\nlast=2\r\n",
		"cr":   "first\r" + long + "\rafter=1\rlast=2\r",
	} {
		doc, diags := parseLinesOK(t, "CODEOWNERS", src)
		if len(diags) != 1 || diags[0].Code != CodeLineTooLong || diags[0].Line != 2 || diags[0].Class != ClassWarning {
			t.Fatalf("%s: diagnostics = %+v, want one line_too_long at line 2", name, diags)
		}
		if strings.Contains(diags[0].Message, "xxx") {
			t.Errorf("%s: message echoes the input: %q", name, diags[0].Message)
		}
		if len(doc.Lines) != 4 {
			t.Fatalf("%s: %d lines, want 4", name, len(doc.Lines))
		}
		if l := doc.Lines[1]; l.Number != 2 || !l.Truncated || len(l.Text) != MaxLineBytes {
			t.Errorf("%s: long line = number %d truncated %v len %d, want 2 true %d", name, l.Number, l.Truncated, len(l.Text), MaxLineBytes)
		}
		if got := doc.Lines[2:]; !reflect.DeepEqual(got, []Line{{Number: 3, End: 3, Text: "after=1"}, {Number: 4, End: 4, Text: "last=2"}}) {
			t.Errorf("%s: following lines = %+v", name, got)
		}
	}
}

// TestLinesTooLongRuneBoundary: a cut line stays valid UTF-8.
func TestLinesTooLongRuneBoundary(t *testing.T) {
	t.Parallel()
	doc, _ := parseLinesOK(t, ".env", "a"+strings.Repeat("é", MaxLineBytes))
	if l := doc.Lines[0]; !l.Truncated || !utf8.ValidString(l.Text) || len(l.Text) > MaxLineBytes {
		t.Errorf("cut line truncated %v valid %v len %d", l.Truncated, utf8.ValidString(l.Text), len(l.Text))
	}
}

// TestLinesContinuationPS1: in a .ps1 file a line ending in an unescaped
// backtick is joined with the next one; the joined line keeps the number of
// its first line and End names its last. A backtick on the last line of the
// file stays as written. Other files are not joined.
func TestLinesContinuationPS1(t *testing.T) {
	t.Parallel()
	src := "Invoke-Thing `\n  -Name a `\r\n  -Force\nWrite-Output ``\nnext\nlast `"
	doc, diags := parseLinesOK(t, `scripts\Setup.PS1`, src)
	if len(diags) != 0 {
		t.Errorf("diagnostics = %+v, want none", diags)
	}
	want := []Line{
		{Number: 1, End: 3, Text: "Invoke-Thing    -Name a    -Force"},
		{Number: 4, End: 4, Text: "Write-Output ``"},
		{Number: 5, End: 5, Text: "next"},
		{Number: 6, End: 6, Text: "last `"},
	}
	if !reflect.DeepEqual(doc.Lines, want) {
		t.Errorf("lines = %+v\nwant %+v", doc.Lines, want)
	}
	plain, _ := parseLinesOK(t, "config.fish", "a `\nb\n")
	if got := len(plain.Lines); got != 2 {
		t.Errorf("config.fish joined lines: %+v", plain.Lines)
	}
}

// TestLinesContinuationPS1Context: only a backtick in code continues a line.
// At the end of a comment or inside a string it does not, so a command after
// a comment is never joined into the comment. A "#" that starts no comment
// does not stop a continuation.
func TestLinesContinuationPS1Context(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		want      []string // number-end:text of every line
	}{
		{"comment", "# note `\niex $x\n", []string{"1-1:# note `", "2-2:iex $x"}},
		{"indented comment", "\t# note `\niex $x\n", []string{"1-1:\t# note `", "2-2:iex $x"}},
		{"trailing comment", "a # note `\nb\n", []string{"1-1:a # note `", "2-2:b"}},
		{"comment after separator", "a;# note `\nb\n", []string{"1-1:a;# note `", "2-2:b"}},
		{"comment ends a chain", "a `\n# note `\nb\n", []string{"1-2:a  # note `", "3-3:b"}},
		{"quote in comment", "# don't `\na `\nb\n", []string{"1-1:# don't `", "2-3:a  b"}},
		{"hash in token", "a#b `\nc\n", []string{"1-2:a#b  c"}},
		{"escaped hash", "a `# `\nc\n", []string{"1-2:a `#  c"}},
		{"hash after escaped space", "a` # `\nc\n", []string{"1-2:a` #  c"}},
		{"hash in double quotes", "a \" # \" `\nc\n", []string{"1-2:a \" # \"  c"}},
		{"hash in single quotes", "a ' # ' `\nc\n", []string{"1-2:a ' # '  c"}},
		{"hash in curly quotes", "a “ # ” ‘ # ’ `\nc\n", []string{"1-2:a “ # ” ‘ # ’  c"}},
		{"escaped quote", "a \"`\" # \" `\nc\n", []string{"1-2:a \"`\" # \"  c"}},
		{"doubled quote", "a 'it''s # ' `\nc\n", []string{"1-2:a 'it''s # '  c"}},
		{"block comment", "<# a `\nb ' `\n#> c `\nd\n", []string{"1-1:<# a `", "2-2:b ' `", "3-4:#> c  d"}},
		{"inline block comment", "a <# ' #> `\nb\n", []string{"1-2:a <# ' #>  b"}},
		{"comment after block comment", "<# ' #># x `\nb\n", []string{"1-1:<# ' #># x `", "2-2:b"}},
		{"open double quotes", "a \"x `\n# y `\nz\" `\nb\n", []string{"1-1:a \"x `", "2-2:# y `", "3-4:z\"  b"}},
		{"open single quotes", "a 'x `\nz' `\nb\n", []string{"1-1:a 'x `", "2-3:z'  b"}},
		{
			"double here-string", "$a=@\"\nit's \" `\n \"@ `\n\"@ `\nb\n",
			[]string{"1-1:$a=@\"", "2-2:it's \" `", "3-3: \"@ `", "4-5:\"@  b"},
		},
		{
			"single here-string", "$a=@' \ndon't `\n\"@ `\n'@ `\nb\n",
			[]string{"1-1:$a=@' ", "2-2:don't `", "3-3:\"@ `", "4-5:'@  b"},
		},
	} {
		doc, diags := parseLinesOK(t, "a.ps1", tc.src)
		if len(diags) != 0 {
			t.Errorf("%s: diagnostics = %+v, want none", tc.name, diags)
		}
		var got []string
		for _, l := range doc.Lines {
			got = append(got, fmt.Sprintf("%d-%d:%s", l.Number, l.End, l.Text))
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: lines = %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// TestLinesContinuationTooLong: continuation lines cannot build a line above
// the limit.
func TestLinesContinuationTooLong(t *testing.T) {
	t.Parallel()
	part := strings.Repeat("y", 1000) + "`\n"
	doc, diags := parseLinesOK(t, "a.ps1", strings.Repeat(part, 100)+"end\nafter\n")
	if len(diags) != 1 || diags[0].Code != CodeLineTooLong || diags[0].Line != 1 {
		t.Fatalf("diagnostics = %+v, want one line_too_long at line 1", diags)
	}
	if len(doc.Lines) != 2 || !doc.Lines[0].Truncated || len(doc.Lines[0].Text) > MaxLineBytes || doc.Lines[0].End != 101 {
		t.Fatalf("lines: n=%d first truncated %v len %d end %d", len(doc.Lines), doc.Lines[0].Truncated, len(doc.Lines[0].Text), doc.Lines[0].End)
	}
	if l := doc.Lines[1]; l.Number != 102 || l.Text != "after" {
		t.Errorf("following line = %+v", l)
	}
}

// TestLinesRefused: an oversized file or an expired budget gives no lines and
// exactly one diagnostic, never an empty result that reads as clean.
func TestLinesRefused(t *testing.T) {
	t.Parallel()
	doc, diags := Lines(context.Background(), Input{Path: ".env", Data: []byte("A=1\nB=2\n"), MaxFileBytes: 4})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeFileTooLarge {
		t.Errorf("too large: doc %v diags %+v", doc, diags)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	doc, diags = Lines(ctx, Input{Path: ".env", Data: []byte("A=1\n")})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("expired: doc %v diags %+v", doc, diags)
	}
}

// expiredBudget is a context constructor for the parse budget that records
// the timeout it is given and returns an ended context, so that a test sees
// the budget end without reading the clock or waiting.
func expiredBudget(got *[]time.Duration) func(context.Context, time.Duration) (context.Context, context.CancelFunc) {
	return func(p context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		*got = append(*got, d)
		ctx, cancel := context.WithCancel(p)
		cancel()
		return ctx, cancel
	}
}

// TestLinesOwnBudget: Lines applies the ParseWallTime budget
// itself, so a caller that passes a context without a deadline still gets
// parse_timeout and no lines when the budget ends.
func TestLinesOwnBudget(t *testing.T) {
	t.Parallel()
	var got []time.Duration
	doc, diags := linesWithin(context.Background(), Input{Path: ".env", Data: []byte("A=1\nB=2\n")}, expiredBudget(&got))
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("ended budget: doc %v diags %+v, want no lines and parse_timeout", doc, diags)
	}
	if !reflect.DeepEqual(got, []time.Duration{ParseWallTime}) {
		t.Errorf("budgets = %v, want [%v]", got, ParseWallTime)
	}
}

// countdownContext ends after its error was read a number of times, so that a
// test places the end of the budget without reading the clock.
type countdownContext struct {
	context.Context
	left int
}

func (c *countdownContext) Err() error {
	if c.left == 0 {
		return context.DeadlineExceeded
	}
	c.left--
	return nil
}

// TestLinesBudgetInContinuation: a budget that ends inside one long chain of
// continuation lines gives parse_timeout and no lines.
func TestLinesBudgetInContinuation(t *testing.T) {
	t.Parallel()
	in := Input{Path: "a.ps1", Data: []byte(strings.Repeat("x`\n", 4*budgetCheckBytes) + "end\n")}
	// The first two reads are before the file and before its first line.
	doc, diags := linesWithin(context.Background(), in, func(p context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		return &countdownContext{Context: p, left: 2}, func() {}
	})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("doc %v diags %+v, want no lines and parse_timeout", doc != nil, diags)
	}
}

// TestLinesFile: the files the lines parser serves (scan-engine §3.1).
func TestLinesFile(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		".env": true, ".env.local": true, "app/.env.production": true, "CODEOWNERS": true,
		".github/CODEOWNERS": true, ".cursorignore": true, "~/.config/fish/config.fish": true,
		"install.ps1": true, `C:\x\Profile.PS1`: true,
		"settings.json": false, "env": false, "codeowners.md": false, "run.sh": false, "SKILL.md": false,
	} {
		if got := LinesFile(name); got != want {
			t.Errorf("LinesFile(%q) = %v, want %v", name, got, want)
		}
	}
}

// FuzzLines: any input yields lines with strictly increasing numbers within
// the limit and without line terminators, never a panic; replacing LF by CRLF
// or CR does not change the result. Guard around the same parser keeps the
// lines when no line was cut, and otherwise drops them and keeps the
// diagnostics.
func FuzzLines(f *testing.F) {
	for _, s := range []string{
		"A=1\nB=2\n", "a\r\nb\rc\n\n", "x `\ny `\r\nz", "``\n`", "\xEF\xBB\xBF---\n", "\r\r\n\n\r",
		"# a `\nb", "<# `\n#> c `\nd", "$a=@\"\n' `\n\"@ `\nb", "a \"` # “ `\n” `\nb",
		strings.Repeat("z", MaxLineBytes+3) + "\nq",
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, ps1 bool) {
		path := ".env"
		if ps1 {
			path = "a.ps1"
		}
		var (
			doc   *LineDoc
			diags []Diagnostic
		)
		fuzzbound.Check(t, func() { doc, diags = Lines(context.Background(), Input{Path: path, Data: data}) })
		checkOutcome(t, doc != nil, diags)
		if doc == nil {
			if len(data) > MaxFileBytes {
				return
			}
			t.Fatalf("no lines: %+v", diags)
		}
		checkLines(t, doc.Lines, 1)
		for _, d := range diags {
			if d.Code != CodeLineTooLong || utf8.RuneCountInString(d.Message) > MaxMessageRunes {
				t.Fatalf("unexpected diagnostic %+v", d)
			}
		}
		want := doc
		if len(diags) > 0 {
			want = nil
		}
		kept, guarded := Guard(context.Background(), Input{Path: path, Data: data}, Lines)
		if !reflect.DeepEqual(kept, want) || !reflect.DeepEqual(guarded, diags) {
			t.Fatalf("Guard kept lines: %t, diagnostics %+v; want %t, %+v", kept != nil, guarded, want != nil, diags)
		}
		if bytes.IndexByte(data, '\r') >= 0 || 2*len(data) > MaxFileBytes {
			return
		}
		for _, eol := range []string{"\r\n", "\r"} {
			other, _ := Lines(context.Background(), Input{Path: path, Data: bytes.ReplaceAll(data, []byte("\n"), []byte(eol))})
			if !reflect.DeepEqual(other.Lines, doc.Lines) {
				t.Fatalf("%q line endings changed the lines", eol)
			}
		}
	})
}

// checkLines asserts the invariants of a line list that starts at line first.
func checkLines(t *testing.T, lines []Line, first int) {
	t.Helper()
	prev := first - 1
	for _, l := range lines {
		if l.Number <= prev || l.End < l.Number {
			t.Fatalf("line numbers %d..%d after %d", l.Number, l.End, prev)
		}
		prev = l.End
		if len(l.Text) > MaxLineBytes || strings.ContainsAny(l.Text, "\r\n") || l.Text == "" {
			t.Fatalf("line %d: bad text of %d bytes", l.Number, len(l.Text))
		}
	}
}
