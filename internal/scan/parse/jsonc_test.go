// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/mcpid"
)

// TestMain caps fuzz minimization at 3 s unless -fuzzminimizetime is given.
// With the default 60 s, every worker sits in the quadratic minimization of a
// multi-kilobyte input whose new coverage needs its size (encoding/json
// buffer growth, the pre-scan's budget interval), and a 30 s run stalls at 0
// execs/sec. Minimization only shrinks the saved input; it checks nothing, so
// the cap loses no checking.
func TestMain(m *testing.M) {
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.fuzzminimizetime" })
	if !given {
		if err := flag.Set("test.fuzzminimizetime", "3s"); err != nil {
			fmt.Fprintln(os.Stderr, "set fuzz minimize time:", err)
			os.Exit(2)
		}
	}
	os.Exit(m.Run())
}

func parseString(t *testing.T, src string) (*Tree, []Diagnostic) {
	t.Helper()
	return JSONC(context.Background(), Input{Path: "f.json", Data: []byte(src)})
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "jsonc", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func codes(ds []Diagnostic) []Code {
	out := make([]Code, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Code)
	}
	return out
}

func mustLookup(t *testing.T, tree *Tree, ptr string) *Node {
	t.Helper()
	if tree == nil {
		t.Fatalf("no tree, want a node at %q", ptr)
	}
	n := tree.Lookup(ptr)
	if n == nil {
		t.Fatalf("no node at %q", ptr)
	}
	return n
}

// TestDuplicateKey is acceptance criterion 1: the last occurrence wins and one
// duplicate_key diagnostic carries both positions.
func TestDuplicateKey(t *testing.T) {
	t.Parallel()

	tree, diags := parseString(t, `{"a":1,"a":2}`)
	n := mustLookup(t, tree, "/a")
	if n.Kind != KindNumber || n.Number != "2" {
		t.Errorf("/a = %v %q, want number 2", n.Kind, n.Number)
	}
	if m := tree.Root.Members; len(m) != 2 || m[0].NameStart != (Position{1, 2}) || m[1].NameStart != (Position{1, 8}) {
		t.Fatalf("root members = %+v, want both occurrences kept at 1:2 and 1:8", m)
	}
	if len(diags) != 1 || diags[0].Code != CodeDuplicateKey {
		t.Fatalf("diagnostics = %v, want one duplicate_key", codes(diags))
	}
	d := diags[0]
	if d.Class != ClassWarning || d.Key != "/a" || d.Line != 1 || d.Column != 8 {
		t.Errorf("diagnostic = %+v, want warning at /a 1:8", d)
	}
	if !strings.Contains(d.Message, "line 1 column 2") || !strings.Contains(d.Message, "line 1 column 8") {
		t.Errorf("message %q does not carry both positions", d.Message)
	}
}

// TestDepthLimit is acceptance criterion 2.
func TestDepthLimit(t *testing.T) {
	t.Parallel()

	tree, diags := parseString(t, strings.Repeat("[", 129)+strings.Repeat("]", 129))
	if tree != nil {
		t.Errorf("tree returned for a 129-level array")
	}
	if len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded || diags[0].Limit != LimitDepth {
		t.Errorf("diagnostics = %+v, want one parse_limit_exceeded (depth)", diags)
	}
	tree, diags = parseString(t, strings.Repeat("[", 128)+strings.Repeat("]", 128))
	if tree == nil || len(diags) != 0 {
		t.Errorf("128 levels: tree %v, diagnostics %v; want a tree and none", tree != nil, codes(diags))
	}
}

type span struct{ sl, sc, el, ec int }

func spanOf(s, e Position) span { return span{s.Line, s.Column, e.Line, e.Column} }

// TestPositionsMatchTheFixtureTable is acceptance criterion 3: a BOM is
// removed before counting, columns count code points, ends are exclusive.
func TestPositionsMatchTheFixtureTable(t *testing.T) {
	t.Parallel()

	data := readFixture(t, "positions.json")
	if !bytes.HasPrefix(data, []byte(bom)) {
		t.Fatalf("fixture positions.json lost its BOM")
	}
	tree, diags := JSONC(context.Background(), Input{Path: "positions.json", Data: data})
	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", codes(diags))
	}
	checkTree(t, tree, data)
	src := string(data[len(bom):])
	values := []struct {
		ptr   string
		want  span
		start int // byte offset after the BOM
		text  string
	}{
		{"", span{1, 1, 5, 2}, 0, src[:len(src)-1]},
		{"/név", span{2, 10, 2, 13}, 12, `"ü"`},
		{"/b", span{3, 8, 3, 17}, 25, `["日本", 2]`},
		{"/b/0", span{3, 9, 3, 13}, 26, `"日本"`},
		{"/b/1", span{3, 15, 3, 16}, 36, `2`},
		{"/c", span{4, 8, 4, 19}, 47, `{"d": null}`},
		{"/c/d", span{4, 14, 4, 18}, 53, `null`},
	}
	for _, v := range values {
		n := mustLookup(t, tree, v.ptr)
		if got := spanOf(n.Start, n.End); got != v.want {
			t.Errorf("%q value at %v, want %v", v.ptr, got, v.want)
		}
		if n.Pointer != v.ptr {
			t.Errorf("pointer = %q, want %q", n.Pointer, v.ptr)
		}
		if n.StartOffset != v.start || n.EndOffset != v.start+len(v.text) || src[n.StartOffset:n.EndOffset] != v.text {
			t.Errorf("%q offsets %d..%d, want %d..%d (%s)", v.ptr, n.StartOffset, n.EndOffset, v.start, v.start+len(v.text), v.text)
		}
	}
	names := map[string]span{"név": {2, 3, 2, 8}, "b": {3, 3, 3, 6}, "c": {4, 3, 4, 6}}
	for _, m := range tree.Root.Members {
		if got := spanOf(m.NameStart, m.NameEnd); got != names[m.Name] {
			t.Errorf("name %q at %v, want %v", m.Name, got, names[m.Name])
		}
	}
	if got := mustLookup(t, tree, "/b/0").String; got != "日本" {
		t.Errorf("/b/0 = %q", got)
	}
}

func TestPointersAreEscaped(t *testing.T) {
	t.Parallel()

	tree, _ := parseString(t, `{"a/b":{"m~n":[true]}}`)
	n := mustLookup(t, tree, "/a~1b/m~0n/0")
	if n.Pointer != "/a~1b/m~0n/0" || n.Kind != KindBool || !n.Bool {
		t.Errorf("node = %+v", n)
	}
	for _, missing := range []string{"/a", "/a~1b/m~0n/1", "/a~1b/m~0n/x", "a", "/a~1b/m~0n/0/z"} {
		if tree.Lookup(missing) != nil {
			t.Errorf("Lookup(%q) found a node", missing)
		}
	}
}

// TestCommentYieldsNonstandardJSON is acceptance criterion 5.
func TestCommentYieldsNonstandardJSON(t *testing.T) {
	t.Parallel()

	data := readFixture(t, "comment.jsonc")
	tree, diags := JSONC(context.Background(), Input{Path: "comment.jsonc", Data: data})
	if len(diags) != 1 || diags[0].Code != CodeNonstandardJSON || diags[0].Class != ClassInfo {
		t.Fatalf("diagnostics = %+v, want one nonstandard_json (info)", diags)
	}
	checkTree(t, tree, data)
	if diags[0].Line != 2 || diags[0].Column != 3 {
		t.Errorf("nonstandard_json at %d:%d, want 2:3", diags[0].Line, diags[0].Column)
	}
	for ptr, want := range map[string]string{"/a/0": "1", "/a/1": "2"} {
		if n := mustLookup(t, tree, ptr); n.Number != want {
			t.Errorf("%s = %q, want %q", ptr, n.Number, want)
		}
	}
	if n := mustLookup(t, tree, "/a"); len(n.Elements) != 2 {
		t.Errorf("/a has %d elements, want 2", len(n.Elements))
	}
	b := mustLookup(t, tree, "/b")
	if !b.Bool || spanOf(b.Start, b.End) != (span{4, 20, 4, 24}) {
		t.Errorf("/b = %+v", b)
	}
}

// TestNonstandardJSONPointsAtTheFirstChange: a trailing comma is found only at
// the closing bracket, after later comments, and still counts first.
func TestNonstandardJSONPointsAtTheFirstChange(t *testing.T) {
	t.Parallel()

	inputs := []struct {
		src          string
		line, column int
	}{
		{`[1, /*c*/ ]`, 1, 3},
		{"{\"a\":1, // c\n}", 1, 7},
		{"[\n 1, // x\n /* y */\n]", 2, 3},
		{"// c\n[1,]", 1, 1},
		{`[1 /*c*/, 2]`, 1, 4},
	}
	for _, in := range inputs {
		tree, diags := parseString(t, in.src)
		if tree == nil || len(diags) != 1 || diags[0].Code != CodeNonstandardJSON {
			t.Errorf("%q: tree %v, diagnostics %v; want a tree and one nonstandard_json", in.src, tree != nil, codes(diags))
			continue
		}
		if d := diags[0]; d.Line != in.line || d.Column != in.column {
			t.Errorf("%q: nonstandard_json at %d:%d, want %d:%d", in.src, d.Line, d.Column, in.line, in.column)
		}
	}
}

func TestStrictJSONHasNoNonstandardDiagnostic(t *testing.T) {
	t.Parallel()

	tree, diags := parseString(t, `{"u": "http://example.com/*x*/", "v": [1, 2]}`)
	if tree == nil || len(diags) != 0 {
		t.Errorf("diagnostics = %v, want a tree and none", codes(diags))
	}
	if n := mustLookup(t, tree, "/u"); n.String != "http://example.com/*x*/" {
		t.Errorf("/u = %q, comment markers inside a string were changed", n.String)
	}
}

// TestMalformedInputYieldsOneErrorAndNoTree also checks FR-1.4: the diagnostic
// carries the path and the position of the offending character (the end of
// the input when the input stops early).
func TestMalformedInputYieldsOneErrorAndNoTree(t *testing.T) {
	t.Parallel()

	inputs := []struct {
		src          string
		code         Code
		line, column int
	}{
		{``, CodeParseError, 1, 1},
		{`{"a":`, CodeParseError, 1, 6},
		{`{"a" 1}`, CodeParseError, 1, 6},
		{`[1 2]`, CodeParseError, 1, 4},
		{`{"a":1} {"b":2}`, CodeParseError, 1, 9},
		{`[1] x`, CodeParseError, 1, 5},
		{`{"a":1 /* open`, CodeParseError, 1, 8},
		{`[,]`, CodeParseError, 1, 2},
		{`{1:2}`, CodeParseError, 1, 2},
		{"{\n\"a\":\n}", CodeParseError, 3, 1},
		{"[1,\n 2,,]", CodeParseError, 2, 4},
		{"[1,\n é]", CodeParseError, 2, 2},
		{"[\"\xff\"]", CodeInvalidUTF8, 1, 3},
		{"[\"é\",\n \"ü\xc3\"]", CodeInvalidUTF8, 2, 4},
	}
	for _, in := range inputs {
		tree, diags := parseString(t, in.src)
		if tree != nil || len(diags) != 1 || diags[0].Code != in.code {
			t.Errorf("%q: tree %v, diagnostics %v; want no tree and one %s", in.src, tree != nil, codes(diags), in.code)
			continue
		}
		d := diags[0]
		if d.Path != "f.json" || d.Line != in.line || d.Column != in.column {
			t.Errorf("%q: %s at %q %d:%d, want f.json %d:%d", in.src, d.Code, d.Path, d.Line, d.Column, in.line, in.column)
		}
		if strings.Contains(d.Message, `"a"`) {
			t.Errorf("%q: message echoes the input: %q", in.src, d.Message)
		}
	}
}

// TestEmptyVSCodeUserMCPFile: VS Code creates its user mcp.json with 0 bytes, so
// that file has no servers and is assessed. Every other empty file, a file with
// only white space and data that was never read stay a parse_error.
func TestEmptyVSCodeUserMCPFile(t *testing.T) {
	t.Parallel()

	const user = "~/.config/Code/User/mcp.json"
	inputs := []struct {
		path  string
		data  []byte
		empty bool
	}{
		{user, []byte{}, true},
		{"~/Library/Application Support/Code/User/mcp.json", []byte{}, true},
		{"$APPDATA/Code - Insiders/User/mcp.json", []byte{}, true},
		{"~/.config/Code/User/profiles/work/mcp.json", []byte{}, true},
		{user, nil, false},
		{user, []byte("\n"), false},
		{user, []byte("// note"), false},
		{user, []byte("{"), false},
		{"~/.config/Code/User/settings.json", []byte{}, false},
		{"~/.config/Code/User/profiles/a/b/mcp.json", []byte{}, false},
		{"~/.config/Code/User/old/mcp.json", []byte{}, false},
		{".vscode/mcp.json", []byte{}, false},
		{".cursor/mcp.json", []byte{}, false},
		{".mcp.json", []byte{}, false},
		{"", []byte{}, false},
	}
	for _, in := range inputs {
		tree, diags := JSONC(context.Background(), Input{Path: in.path, Data: in.data})
		out := ModelMCPFile(context.Background(), UnitInput{ID: "user"},
			FileInput{Path: in.path, Client: "vscode", Format: "jsonc", Data: in.data}, mcpid.Context{})
		if !in.empty {
			if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseError || len(out.Unparsed) != 1 {
				t.Errorf("%q %q: tree %v, diagnostics %v, unparsed %v; want no tree, one parse_error and one unparsed file",
					in.path, in.data, tree != nil, codes(diags), out.Unparsed)
			}
			continue
		}
		if tree == nil || len(diags) != 0 {
			t.Errorf("%q: tree %v, diagnostics %v; want an empty object and none", in.path, tree != nil, codes(diags))
			continue
		}
		if r := tree.Root; r.Kind != KindObject || len(r.Members) != 0 || spanOf(r.Start, r.End) != (span{1, 1, 1, 1}) || r.EndOffset != 0 {
			t.Errorf("%q: root = %+v, want an empty object at 1:1", in.path, r)
		}
		if len(out.Nodes) != 0 || len(out.Diagnostics) != 0 || len(out.Unparsed) != 0 {
			t.Errorf("%q: %+v, want no servers, diagnostics or unparsed file", in.path, out)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if tree, diags := JSONC(ctx, Input{Path: user, Data: []byte{}}); tree != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("spent budget: tree %v, diagnostics %v; want no tree and parse_timeout", tree != nil, codes(diags))
	}
}

func TestMemberAndElementLimits(t *testing.T) {
	t.Parallel()

	members := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = `"k` + strings.Repeat("x", i%7) + `":0`
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	elements := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("0,", n), ",") + "]" }
	cases := []struct {
		src   string
		limit Limit
	}{
		{members(MaxObjectMembers + 1), LimitMembers},
		{elements(MaxArrayElements + 1), LimitElements},
	}
	for _, c := range cases {
		tree, diags := parseString(t, c.src)
		if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded || diags[0].Limit != c.limit {
			t.Errorf("limit %s: tree %v, diagnostics %+v", c.limit, tree != nil, diags)
		}
	}
	if tree, _ := parseString(t, elements(MaxArrayElements)); tree == nil {
		t.Errorf("an array at the element limit was refused")
	}
}

func TestLongStringIsKeptTruncated(t *testing.T) {
	t.Parallel()

	// MaxStringBytes+1 bytes. "é" takes bytes 1-2, 3-4, …, so byte MaxStringBytes
	// (even) is the second byte of an "é" and the cut must step back one byte.
	long := "a" + strings.Repeat("é", MaxStringBytes/2)
	if len(long) != MaxStringBytes+1 || utf8.RuneStart(long[MaxStringBytes]) {
		t.Fatalf("test input does not put the cut inside a rune")
	}
	tree, diags := parseString(t, `{"k": "`+long+`", "s": "short"}`)
	n := mustLookup(t, tree, "/k")
	if !n.Truncated || len(n.String) != MaxStringBytes-1 || !utf8.ValidString(n.String) || n.String != long[:MaxStringBytes-1] {
		t.Errorf("truncated=%v len=%d valid=%v, want %d bytes cut at the rune boundary",
			n.Truncated, len(n.String), utf8.ValidString(n.String), MaxStringBytes-1)
	}
	if s := mustLookup(t, tree, "/s"); s.Truncated || s.String != "short" {
		t.Errorf("/s = %+v", s)
	}
	if len(diags) != 1 || diags[0].Code != CodeValueTruncated || diags[0].Key != "/k" {
		t.Errorf("diagnostics = %+v, want one value_truncated at /k", diags)
	}
}

func TestCancelledContextYieldsTimeout(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tree, diags := JSONC(ctx, Input{Path: "f.json", Data: []byte(`{"a":1}`)})
	if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("tree %v, diagnostics %v; want no tree and parse_timeout", tree != nil, codes(diags))
	}
}

// countdownCtx is a context whose budget is spent after a number of Err calls,
// so that a test ends the parse budget at a chosen check without a clock.
type countdownCtx struct {
	context.Context
	left int
}

func (c *countdownCtx) Err() error {
	if c.left--; c.left < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// TestBudgetEndingDuringTheParseYieldsTimeout: the pre-scan passes, then the
// budget ends before one token; the parse stops there with parse_timeout at
// that token and returns no tree.
func TestBudgetEndingDuringTheParseYieldsTimeout(t *testing.T) {
	t.Parallel()

	src := "{\"a\":1,\n \"b\":[2]}"
	pre := &countdownCtx{Context: context.Background(), left: 1 << 30}
	if _, ok := Prescan(pre, Input{Path: "f.json", Data: []byte(src), Syntax: SyntaxJSON}); !ok {
		t.Fatalf("pre-scan refused the input")
	}
	used := 1<<30 - pre.left
	tokens := []Position{{1, 1}, {1, 2}, {1, 6}, {2, 2}, {2, 6}, {2, 7}, {2, 8}, {2, 9}}
	for k, want := range tokens {
		ctx := &countdownCtx{Context: context.Background(), left: used + k}
		tree, diags := JSONC(ctx, Input{Path: "f.json", Data: []byte(src)})
		if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
			t.Errorf("budget ends before token %d: tree %v, diagnostics %v; want no tree and parse_timeout", k, tree != nil, codes(diags))
			continue
		}
		if d := diags[0]; d.Path != "f.json" || d.Line != want.Line || d.Column != want.Column {
			t.Errorf("budget ends before token %d: parse_timeout at %d:%d, want %d:%d", k, d.Line, d.Column, want.Line, want.Column)
		}
	}
	ctx := &countdownCtx{Context: context.Background(), left: used + len(tokens)}
	if tree, diags := JSONC(ctx, Input{Path: "f.json", Data: []byte(src)}); tree == nil || len(diags) != 0 {
		t.Errorf("budget lasting the whole parse: tree %v, diagnostics %v", tree != nil, codes(diags))
	}
}

// TestUnpairedSurrogateEscapeIsReported: such an escape has no code point and is
// read as U+FFFD, so two different names can become one. The tree is kept and
// one nonstandard_json points at the first such escape.
func TestUnpairedSurrogateEscapeIsReported(t *testing.T) {
	t.Parallel()

	inputs := []struct {
		src    string
		column int // of the escape, 0 when none is unpaired
	}{
		{`["\ud800"]`, 3},
		{`["é\udfffx", "\ud800"]`, 4},
		{`["\ud800\u0041"]`, 3},
		{`["\ud83d\ude00\udE00"]`, 15},
		{`["\ud800\ud83d\ude00"]`, 3},
		{`{"\uDBFF": 1}`, 3},
		{`["\ud83d\ude00", "\\ud800", "\u00e9", "\ufffd"]`, 0},
	}
	for _, in := range inputs {
		tree, diags := parseString(t, in.src)
		if tree == nil {
			t.Errorf("%s: no tree, diagnostics %v", in.src, codes(diags))
			continue
		}
		if in.column == 0 {
			if len(diags) != 0 {
				t.Errorf("%s: diagnostics = %+v, want none", in.src, diags)
			}
			continue
		}
		if len(diags) != 1 || diags[0].Code != CodeNonstandardJSON || diags[0].Line != 1 || diags[0].Column != in.column {
			t.Errorf("%s: diagnostics = %+v, want one nonstandard_json at 1:%d", in.src, diags, in.column)
		}
	}

	// Two names that differ only in the lost code point are not merged silently.
	_, diags := parseString(t, `{"\ud800":1,"\udfff":2}`)
	if len(diags) != 2 || diags[0].Code != CodeNonstandardJSON || diags[1].Code != CodeDuplicateKey {
		t.Errorf("diagnostics = %v, want nonstandard_json and duplicate_key", codes(diags))
	}
}

// TestLoneCarriageReturn: it is not a line break for positions. Clients disagree
// whether it ends a line comment, so a comment with text after one is refused: that
// text could be a setting that the client reads.
func TestLoneCarriageReturn(t *testing.T) {
	t.Parallel()

	tree, diags := parseString(t, "[1,\r2]")
	if n := mustLookup(t, tree, "/1"); len(diags) != 0 || n.Start != (Position{1, 5}) {
		t.Errorf("/1 at %+v with %v, want 1:5 and no diagnostic", n.Start, codes(diags))
	}
	// A CR at the end of a line comment or inside a block comment hides nothing.
	tree, diags = parseString(t, "{ // note\r\n\"a\": /* x\ry */ 1\r\n} // end\r")
	if n := mustLookup(t, tree, "/a"); n.Number != "1" || len(diags) != 1 || diags[0].Code != CodeNonstandardJSON {
		t.Errorf("CR that hides nothing: /a = %q, diagnostics %v", n.Number, codes(diags))
	}
	for src, column := range map[string]int{
		"{ // note\r\"command\":\"x\"\n}": 10,
		"[1] // é\r, 2":                   9,
	} {
		tree, diags := parseString(t, src)
		if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseError {
			t.Errorf("%q: tree %v, diagnostics %v; want no tree and parse_error", src, tree != nil, codes(diags))
			continue
		}
		if diags[0].Line != 1 || diags[0].Column != column {
			t.Errorf("%q: parse_error at %d:%d, want 1:%d", src, diags[0].Line, diags[0].Column, column)
		}
	}
}

// TestPointerBytesLimit: every value below a member repeats its name in its
// pointer, so a small file with a long name could take gigabytes.
func TestPointerBytesLimit(t *testing.T) {
	t.Parallel()

	bomb := func(name, elements int) string {
		return `{"` + strings.Repeat("k", name) + `":[0` + strings.Repeat(",0", elements-1) + `]}`
	}
	tree, diags := parseString(t, bomb(1<<20, 100))
	if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded || diags[0].Limit != LimitPointerBytes {
		t.Fatalf("tree %v, diagnostics %v; want no tree and parse_limit_exceeded (pointer_bytes)", tree != nil, codes(diags))
	}
	if d := diags[0]; d.Line != 1 || d.Column == 0 || len(d.Key) != 0 {
		t.Errorf("diagnostic at %d:%d with a key of %d bytes, want a position and no key", d.Line, d.Column, len(d.Key))
	}
	// A long name alone is kept whole: a cut could make two names one.
	tree, diags = parseString(t, bomb(MaxStringBytes+1, 2))
	if tree == nil || len(diags) != 0 || len(tree.Root.Members[0].Name) != MaxStringBytes+1 {
		t.Errorf("long name: tree %v, diagnostics %v; want the whole name", tree != nil, codes(diags))
	}
}

// TestNumbersKeepTheirLiteral: no range check and no rounding, the reader of the
// value decides.
func TestNumbersKeepTheirLiteral(t *testing.T) {
	t.Parallel()

	for _, lit := range []string{"1e400", "-0", "1.0", "123456789012345678901234567890"} {
		tree, diags := parseString(t, "["+lit+"]")
		if n := mustLookup(t, tree, "/0"); n.Kind != KindNumber || n.Number != lit || len(diags) != 0 {
			t.Errorf("%s = %v %q with %v", lit, n.Kind, n.Number, codes(diags))
		}
	}
}

// manyDuplicates is a file of about 5 MiB whose one object repeats a name up to
// the member limit.
func manyDuplicates() []byte {
	member := `"a":0,` + strings.Repeat(" ", MaxFileBytes/MaxObjectMembers-10)
	return []byte("{" + strings.Repeat(member, MaxObjectMembers-1) + `"a":0}`)
}

// TestDuplicatesDoNotWalkPositionsBack pins the linear cost of positions without
// a clock: a diagnostic that walked back to the start would make a large file
// with many duplicates quadratic.
func TestDuplicatesDoNotWalkPositionsBack(t *testing.T) {
	t.Parallel()

	data := manyDuplicates()
	p := newJSONCParser(context.Background(), Location{Path: "f.json"}, data)
	if _, err := p.parse(); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(p.diags) != MaxObjectMembers-1 {
		t.Errorf("%d duplicate_key diagnostics, want %d", len(p.diags), MaxObjectMembers-1)
	}
	if p.pos.rewinds != 0 {
		t.Errorf("positions walked back %d times, want 0", p.pos.rewinds)
	}
}

func BenchmarkJSONCManyDuplicates(b *testing.B) {
	data := manyDuplicates()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if tree, _ := JSONC(context.Background(), Input{Path: "f.json", Data: data}); tree == nil {
			b.Fatal("no tree")
		}
	}
}

// checkTree asserts that a returned tree is complete and agrees with the input:
// every node lies inside its parent after the previous sibling, its positions
// equal the ones counted here independently from its offsets, members are only
// on objects and elements only on arrays, every pointer is the parent's pointer
// plus the escaped name or index, and Lookup of the pointer of every node that
// no later member of the same name shadows returns that very node.
func checkTree(t *testing.T, tree *Tree, data []byte) {
	t.Helper()
	data = bytes.TrimPrefix(data, []byte(bom))
	pos := make([]Position, len(data)+1)
	line, col := 1, 1
	for i := range pos {
		pos[i] = Position{line, col}
		if i < len(data) {
			if data[i] == '\n' {
				line, col = line+1, 1
			} else if utf8.RuneStart(data[i]) {
				col++
			}
		}
	}
	var walk func(n *Node, ptr string, lo, hi int, live bool)
	walk = func(n *Node, ptr string, lo, hi int, live bool) {
		switch {
		case n == nil:
			t.Fatalf("no node at %q", ptr)
		case n.Pointer != ptr:
			t.Fatalf("node at %q has pointer %q", ptr, n.Pointer)
		case n.StartOffset < lo || n.EndOffset > hi || n.StartOffset >= n.EndOffset:
			t.Fatalf("node %q spans %d..%d outside %d..%d", ptr, n.StartOffset, n.EndOffset, lo, hi)
		case n.Start != pos[n.StartOffset] || n.End != pos[n.EndOffset]:
			t.Fatalf("node %q at %+v..%+v, offsets say %+v..%+v", ptr, n.Start, n.End, pos[n.StartOffset], pos[n.EndOffset])
		case len(n.Members) > 0 && n.Kind != KindObject, len(n.Elements) > 0 && n.Kind != KindArray:
			t.Fatalf("node %q of kind %v has children of another kind", ptr, n.Kind)
		}
		if live && tree.Lookup(ptr) != n {
			t.Fatalf("Lookup(%q) does not return the node with that pointer", ptr)
		}
		lo, hi = n.StartOffset+1, n.EndOffset-1 // inside the brackets
		for _, m := range n.Members {
			if m.NameStartOffset < lo || m.NameStartOffset >= m.NameEndOffset || m.NameEndOffset > hi ||
				m.NameStart != pos[m.NameStartOffset] || m.NameEnd != pos[m.NameEndOffset] {
				t.Fatalf("member %q of %q has a bad name span", m.Name, ptr)
			}
			walk(m.Value, ptr+"/"+pointerToken(m.Name), m.NameEndOffset, hi, live && n.Get(m.Name) == m.Value)
			lo = m.Value.EndOffset
		}
		for i, e := range n.Elements {
			walk(e, ptr+"/"+strconv.Itoa(i), lo, hi, live)
			lo = e.EndOffset
		}
	}
	walk(tree.Root, "", 0, len(data), true)
}

// FuzzJSONC checks the fuzz properties: no
// panic, under one second per input, and either a complete tree or a refusal
// diagnostic, never both and never neither. The time is checked only while
// fuzzing: the seeds also run as a unit test, which reads no clock.
func FuzzJSONC(f *testing.F) {
	fuzzing := flag.Lookup("test.fuzz").Value.String() != ""
	for _, seed := range []string{
		`{"a":1,"a":2}`, `[1, 2,]`, "// c\n{\"a\": /* x */ [\"日本\"]}", "\xef\xbb\xbf{\"x\":null}",
		`{"a":"é\"//"}`, `[[[[]]]]`, `{"a":`, `/*`, `1e400`, `"\ud800"`,
		"{ // c\r\"a\":1\n}", "\x00", "\xff",
	} {
		f.Add([]byte(seed))
	}
	data, err := os.ReadFile("../../../testdata/fixtures/parse-bombs/duplicate-json-keys/input.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		var start time.Time
		if fuzzing {
			start = time.Now()
		}
		tree, diags := JSONC(context.Background(), Input{Path: "f.json", Data: data})
		if fuzzing {
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("parse took %v", elapsed)
			}
		}
		checkJSONCFuzzResult(t, tree, diags, data)
	})
}

func checkJSONCFuzzResult(t *testing.T, tree *Tree, diags []Diagnostic, data []byte) {
	t.Helper()
	errs := 0
	for _, d := range diags {
		if leavesUnparsed(d) {
			errs++
		}
		if d.Message == "" {
			t.Fatalf("diagnostic %+v has no message", d)
		}
	}
	switch {
	case tree == nil && errs == 0:
		t.Fatalf("no tree and no refusal diagnostic: %v", codes(diags))
	case tree != nil && errs > 0:
		t.Fatalf("a tree and a refusal diagnostic: %v", codes(diags))
	case tree != nil:
		checkTree(t, tree, data)
	case utf8.Valid(data) && json.Valid(data) && diags[0].Code != CodeParseLimitExceeded && diags[0].Code != CodeFileTooLarge:
		t.Fatalf("valid JSON refused: %+v", diags)
	}
}

// TestJSONCFuzzRefusals exercises warning-class refusals without relying on
// random mutations to reach invalid bytes or the file-size boundary.
func TestJSONCFuzzRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data []byte
		code Code
	}{
		{"nul", []byte{0}, CodeParseError},
		{"invalid UTF-8", []byte{0xff}, CodeInvalidUTF8},
		{"oversized", append([]byte("{}"), bytes.Repeat([]byte{' '}, MaxFileBytes-1)...), CodeFileTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, diags := JSONC(t.Context(), Input{Path: "f.json", Data: tc.data})
			if tree != nil || len(diags) != 1 || diags[0].Code != tc.code {
				t.Fatalf("tree %v, diagnostics %v; want no tree and %s", tree != nil, codes(diags), tc.code)
			}
			checkJSONCFuzzResult(t, tree, diags, tc.data)
		})
	}
}

func TestJSONCDuplicateBomb(t *testing.T) {
	t.Parallel()
	dir := "../../../testdata/fixtures/parse-bombs/duplicate-json-keys"
	data, err := os.ReadFile(filepath.Join(dir, "input.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want []Diagnostic
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	tree, diags := JSONC(t.Context(), Input{Path: "input.json", Data: data})
	if !reflect.DeepEqual(diags, want) {
		t.Fatalf("diagnostics = %+v, want %+v", diags, want)
	}
	n := mustLookup(t, tree, "/a~1b/~0")
	if n.Number != "2" || len(tree.Root.Members) != 2 || tree.Root.Members[0].Value.Get("~").Number != "1" {
		t.Fatal("duplicate names must retain both subtrees and use the last")
	}
	checkTree(t, tree, data)
}
