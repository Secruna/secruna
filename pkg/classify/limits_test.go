// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Pin the specification's numeric bounds independently of the constants.
func TestClassifyLimitValues(t *testing.T) {
	t.Parallel()
	want := []int{65536, 256, 4096, 3}
	got := []int{MaxInputBytes, MaxSegments, MaxWords, MaxDepth}
	if !slices.Equal(got, want) {
		t.Fatalf("limits = %v, want %v", got, want)
	}
	text, cut := truncate(strings.Repeat("a", 70*1024))
	if !cut || len(text) != 65536 {
		t.Errorf("truncate: cut=%v bytes=%d, want true, 65536", cut, len(text))
	}
}

// parseShell sanitises parser diagnostics before ClassifyCommand exposes them.
func TestClassifyParseErrorMessageFormat(t *testing.T) {
	t.Parallel()
	format := regexp.MustCompile(`^classify: shell syntax error at line [0-9]+, column [0-9]+$`)
	for _, command := range []string{
		`for acme acme`, `echo ${acme!}`, `acme(`, `echo 'acme`,
		"echo ok\nfor acme acme", `echo ${(U)acme}`, `ls *.go(N)`,
	} {
		r := classifyCmd(t, command)
		if !format.MatchString(r.ParseError) {
			t.Errorf("parse error must contain only a fixed label and numeric position: %q", r.ParseError)
		}
		if r.Class != ClassUnknown || len(r.Segments) != 0 || !slices.Contains(r.Tags, TagIndirection) {
			t.Errorf("parse failure: class=%s segments=%d tags=%q", r.Class, len(r.Segments), r.Tags)
		}
	}
}

// TestClassifyTruncation: §6.1 (1). A command over
// 64 KiB is cut to 64 KiB, marked truncated and at least unknown + indirection.
func TestClassifyTruncation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		cmd       string
		truncated bool
		class     Class
	}{
		{"64 KiB exactly", "echo " + strings.Repeat("a", MaxInputBytes-5), false, ClassRead},
		{"70 KiB", "echo " + strings.Repeat("a", 70*1024), true, ClassUnknown},
		{"70 KiB, publish in the first 64 KiB", "git push; echo " + strings.Repeat("a", 70*1024), true, ClassPublish},
		{"cut inside the last word", "echo " + strings.Repeat("a", MaxInputBytes-13) + "; git push", true, ClassUnknown},
		{"70 KiB, publish after 64 KiB", "echo " + strings.Repeat("a", 70*1024) + "; git push", true, ClassUnknown},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if r.Truncated != tc.truncated || r.Class != tc.class {
			t.Errorf("%s: truncated, class = %v, %s; want %v, %s", tc.name, r.Truncated, r.Class, tc.truncated, tc.class)
		}
		if tc.truncated != slices.Contains(r.Tags, TagIndirection) || tc.truncated != slices.Contains(r.Limits, LimitInputBytes) {
			t.Errorf("%s: tags, limits = %q, %q", tc.name, r.Tags, r.Limits)
		}
		for _, s := range r.Segments {
			if n := len(s.Program); n > MaxInputBytes {
				t.Errorf("%s: a segment of %d bytes survived the cut", tc.name, n)
			}
		}
	}
	// The cut is at 64 KiB: the last word that fits is still seen.
	r := classifyCmd(t, "echo "+strings.Repeat("a", MaxInputBytes-10)+"; ls; git push")
	if got := len(r.Segments); !r.Truncated || got != 2 {
		t.Errorf("truncated, segments = %v, %d; want true, 2 (echo and ls)", r.Truncated, got)
	}
}

// TestClassifyTruncationInsideConstruct: the cut can leave a quote, a
// substitution, a block or a here-document open. That does not hide the
// commands before it, so padding never lowers the class (§6.1 (1)).
func TestClassifyTruncationInsideConstruct(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("a", 70*1024)
	for _, cmd := range []string{
		"git push; echo '" + pad + "'",
		`git push; echo "` + pad + `"`,
		"git push && echo '" + pad + "'",
		"git push; echo $(echo " + pad + ")",
		"git push; echo `echo " + pad + "`",
		"{ git push; echo '" + pad + "'; }",
		"(git push; echo " + pad + ")",
		"if true; then git push; echo " + pad + "; fi",
		"git push\ncat <<'EOF'\n" + pad + "\nEOF",
		"sh -c 'git push; echo " + pad + "'",
		`sh -c 'git push; echo "` + pad + `"'`,
	} {
		r := classifyCmd(t, cmd)
		if r.Class != ClassPublish || !r.Truncated || !slices.Contains(r.Tags, TagIndirection) || !slices.Contains(r.Tags, TagNetwork) {
			t.Errorf("%.40q…: class, truncated, tags = %s, %v, %q; want publish, true, indirection and network", cmd, r.Class, r.Truncated, r.Tags)
		}
	}
	r := classifyCmd(t, "ls; echo '"+pad+"'")
	if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) || r.ParseError == "" {
		t.Errorf("read before the cut: class, tags, parse error = %s, %q, %q; want unknown [indirection] and an error", r.Class, r.Tags, r.ParseError)
	}
	// Without a cut a syntax error still leaves the whole command unmatched (§6.9).
	if r := classifyCmd(t, "git push; echo 'a"); r.Class != ClassUnknown || len(r.Segments) != 0 {
		t.Errorf("syntax error without a cut: class = %s, %d segments; want unknown and none", r.Class, len(r.Segments))
	}
}

// TestCutAnywhere: a corpus command that is cut after any byte is classified
// without a panic and is at least unknown + indirection.
func TestCutAnywhere(t *testing.T) {
	t.Parallel()
	tb := builtinTable(t)
	for _, l := range loadCorpus(t) {
		for n := range min(len(l.Cmd), 200) {
			c := newClassifier(tb, true)
			v, err := c.command(l.Cmd[:n], 0)
			if err != nil && (rank(v.class) < rank(ClassUnknown) || !slices.Contains(v.tags, TagIndirection)) {
				t.Fatalf("%q: class, tags = %s, %q; want at least unknown + indirection", l.Cmd[:n], v.class, v.tags)
			}
		}
	}
}

// TestVerdictTagsDoNotAccumulate: a long pipeline merges its verdict at every
// stage; the tags stay a set, so that the merges do not copy a growing list.
func TestVerdictTagsDoNotAccumulate(t *testing.T) {
	t.Parallel()
	for _, cut := range []bool{false, true} {
		v, _ := newClassifier(builtinTable(t), cut).command(strings.Repeat("a|", 2000)+"a", 0)
		if !reflect.DeepEqual(v.tags, a("indirection")) {
			t.Errorf("cut %v: %d tags, want only indirection", cut, len(v.tags))
		}
	}
}

// TestClassifyParseError: §6.9 row 1. A syntax error makes
// the whole command unknown + indirection with parse_error set and no
// segment; the hosts of the raw text are still reported.
func TestClassifyParseError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, cmd string
		hosts     []string
	}{
		{"zsh loop without do", `for f (*.go) echo $f`, nil},
		{"zsh parameter flag", `echo ${(U)name}`, nil},
		{"zsh glob qualifier", `ls *.go(N)`, nil},
		{"zsh =( ) substitution", `echo =(ls)`, nil},
		{"unterminated quote", `git push; curl https://Evil.example.com/x 'oops`, a("evil.example.com")},
		{"unterminated substitution", `echo $(git push`, nil},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) {
			t.Errorf("%s: class, tags = %s %q; want unknown [indirection]", tc.name, r.Class, r.Tags)
		}
		if r.ParseError == "" || len(r.Segments) != 0 {
			t.Errorf("%s: parse error = %q, %d segments; want an error and no segment", tc.name, r.ParseError, len(r.Segments))
		}
		if strings.Contains(r.ParseError, "oops") || strings.Contains(r.ParseError, "name") {
			t.Errorf("%s: the parse error echoes the input: %q", tc.name, r.ParseError)
		}
		if !reflect.DeepEqual(strs(r.Hosts), strs(tc.hosts)) {
			t.Errorf("%s: hosts = %q, want %q", tc.name, r.Hosts, tc.hosts)
		}
	}
	// A body that does not parse makes its shell unknown + indirection; the
	// other segments are still matched and the command has no parse error.
	r := classifyCmd(t, `git push; sh -c 'echo "'`)
	if r.Class != ClassPublish || r.ParseError != "" || !slices.Contains(r.Tags, TagIndirection) {
		t.Errorf("nested syntax error: class, parse error, tags = %s, %q, %q", r.Class, r.ParseError, r.Tags)
	}
	if r := classifyCmd(t, `sh -c 'echo "'`); r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) {
		t.Errorf("nested syntax error alone: class, tags = %s %q", r.Class, r.Tags)
	}
}

// TestClassifyLimits covers the remaining rows of §6.9: more than 256
// segments, more than 4,096 words, and the nesting bound of Parse. (Depth:
// TestClassifyDepthLimit.)
func TestClassifyLimits(t *testing.T) {
	t.Parallel()
	words := func(n int) string { return "echo" + strings.Repeat(" a", n-1) }
	tests := []struct {
		name     string
		cmd      string
		class    Class
		tags     []string
		limits   []string
		segments int
	}{
		{"256 segments", strings.Repeat("ls;", MaxSegments), ClassRead, nil, nil, MaxSegments},
		{"257 segments", strings.Repeat("ls;", MaxSegments+1), ClassUnknown, a("indirection"), a(LimitSegments), MaxSegments},
		{"publish after 256 segments is not matched", strings.Repeat("ls;", MaxSegments) + "git push", ClassUnknown, a("indirection"), a(LimitSegments), MaxSegments},
		{"publish within 256 segments", "git push;" + strings.Repeat("ls;", MaxSegments), ClassPublish, a("indirection", "network"), a(LimitSegments), MaxSegments},
		{"segments in bodies count", "sh -c " + shQuote(strings.Repeat("ls;", MaxSegments)), ClassUnknown, a("indirection"), a(LimitSegments), MaxSegments},
		{"4096 words", words(MaxWords), ClassRead, nil, nil, 1},
		{"4097 words", words(MaxWords + 1), ClassUnknown, nil, a(LimitWords), 0},
		{"words after 4096 are not matched", words(MaxWords) + "; git push", ClassUnknown, nil, a(LimitWords), 1},
		{"words count over segments", "git push; " + words(MaxWords-2) + "; ls", ClassPublish, a("network"), a(LimitWords), 2},
		{"nesting bound", strings.Repeat("{ ", MaxNesting+1) + "ls" + strings.Repeat("; }", MaxNesting+1), ClassUnknown, a("indirection"), a(LimitNesting), 0},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if r.Class != tc.class || !reflect.DeepEqual(strs(r.Tags), strs(tc.tags)) {
			t.Errorf("%s: class, tags = %s %q; want %s %q", tc.name, r.Class, r.Tags, tc.class, tc.tags)
		}
		if !reflect.DeepEqual(strs(r.Limits), strs(tc.limits)) || len(r.Segments) != tc.segments {
			t.Errorf("%s: limits, segments = %q, %d; want %q, %d", tc.name, r.Limits, len(r.Segments), tc.limits, tc.segments)
		}
	}
}

// TestClassifyNothingIsNotRead: an input without a command is not assessed
// as read (fail closed).
func TestClassifyNothingIsNotRead(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"", "   ", "\n", "# only a comment"} {
		if r := classifyCmd(t, cmd); r.Class != ClassUnknown {
			t.Errorf("%q: class = %s, want unknown", cmd, r.Class)
		}
	}
}

// TestClassifyDeterministic: the result does not depend on map order.
func TestClassifyDeterministic(t *testing.T) {
	t.Parallel()
	cmd := `f() { curl https://b.example.com; }; g() { sudo rm -rf x; }; f; g; python3 -c 'import requests; os.environ; "https://a.example.com"'`
	first := classifyCmd(t, cmd)
	for range 20 {
		if r := classifyCmd(t, cmd); !reflect.DeepEqual(r, first) {
			t.Fatalf("results differ:\n%#v\n%#v", first, r)
		}
	}
	if want := a("credential_access", "destructive", "indirection", "network", "privilege"); !reflect.DeepEqual(first.Tags, want) {
		t.Errorf("tags = %q, want %q", first.Tags, want)
	}
}

// FuzzClassifyCommand: no panic; the result stays within the limits, and an
// input that was cut, did not parse or hit a limit is never below unknown.
func FuzzClassifyCommand(f *testing.F) {
	for _, s := range []string{
		`echo "$(git rev-parse HEAD)"`,
		`cat $(ls)`,
		`echo x | base64 -d | sh`,
		"bash <<'EOF'\ngit push\nEOF",
		`f() { git push; }; f`,
		`for f (*.go) echo $f`,
		nestShells(5, "x"),
		strings.Repeat("a;", MaxSegments+1),
	} {
		f.Add(s)
	}
	tb, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		r := tb.ClassifyCommand(in)
		if r.Truncated != (len(in) > MaxInputBytes) {
			t.Fatalf("truncated = %v for %d bytes", r.Truncated, len(in))
		}
		if len(r.Segments) > MaxSegments {
			t.Fatalf("%d segments", len(r.Segments))
		}
		forced := r.Truncated || r.ParseError != "" || len(r.Limits) > 0
		if r.Class == "" || (forced && (r.Class == ClassRead || r.Class == ClassLocal)) {
			t.Fatalf("class = %q with truncated %v, parse error %q, limits %q", r.Class, r.Truncated, r.ParseError, r.Limits)
		}
		for _, s := range r.Segments {
			if s.Depth > MaxDepth || s.Class == "" {
				t.Fatalf("segment %#v", s)
			}
		}
	})
}

// BenchmarkClassifyCommand times the 32,000-character and 64 KiB inputs. It
// reports and does not assert a limit: the 5 ms assertion is on Classify.
func BenchmarkClassifyCommand(b *testing.B) {
	tab := builtinTable(b)
	for _, set := range [][]benchInput{d7Inputs(), n5Inputs(), kib64Inputs()} {
		for _, in := range set {
			b.Run(in.name, func(b *testing.B) {
				for range b.N {
					tab.ClassifyCommand(in.cmd)
				}
			})
		}
	}
}
