// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

// tomlWant is one expected key-value pair: the dotted key of location.key,
// the JSON pointer of the same value, and the span of the pair.
type tomlWant struct {
	key     string
	pointer string
	span    TOMLSpan
}

func tspan(l1, c1, l2, c2 int) TOMLSpan {
	return TOMLSpan{Start: TOMLPos{Line: l1, Column: c1}, End: TOMLPos{Line: l2, Column: c2}}
}

func parseTOMLOK(t *testing.T, src string) *TOMLDoc {
	t.Helper()
	doc, diags := TOML(context.Background(), Input{Unit: "repo", Path: ".codex/config.toml", Data: []byte(src)})
	if len(diags) != 0 || doc == nil {
		t.Fatalf("TOML: doc=%v diagnostics=%+v, want a tree and no diagnostic", doc != nil, diags)
	}
	return doc
}

func checkEntries(t *testing.T, doc *TOMLDoc, want []tomlWant) {
	t.Helper()
	if len(doc.Entries) != len(want) {
		var got []string
		for _, e := range doc.Entries {
			got = append(got, e.Key)
		}
		t.Fatalf("got %d entries %q, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		e := doc.Entries[i]
		if e.Key != w.key || e.Pointer != w.pointer {
			t.Errorf("entry %d = (%q, %q), want (%q, %q)", i, e.Key, e.Pointer, w.key, w.pointer)
		}
		if w.span != (TOMLSpan{}) && e.Span != w.span {
			t.Errorf("entry %q span = %+v, want %+v", w.key, e.Span, w.span)
		}
		v, ok := doc.Lookup(e.Pointer)
		if !ok || v != e.Value {
			t.Errorf("Lookup(%q) = %p, %v; want the entry's value %p", e.Pointer, v, ok, e.Value)
		}
		checkKeyRoundTrip(t, e)
	}
}

// checkKeyRoundTrip asserts that location.key is TOML dotted-key syntax
// (scan-engine §3.1) that addresses the same value as the pointer: read
// back as a TOML key, it yields the entry's pointer and the same key.
func checkKeyRoundTrip(t *testing.T, e TOMLEntry) {
	t.Helper()
	back, diags := TOML(context.Background(), Input{Path: "k.toml", Data: []byte(e.Key + " = 0\n")})
	if back == nil || len(back.Entries) != 1 || back.Entries[0].Pointer != e.Pointer || back.Entries[0].Key != e.Key {
		t.Errorf("key %q does not read back as TOML to pointer %q: %+v", e.Key, e.Pointer, diags)
	}
}

// TestTOMLDottedKeysAndPositions is acceptance criterion 1: a Codex project
// table with a path key and the env table of an MCP server resolve to their
// dotted keys and to the start and end of each key-value pair.
func TestTOMLDottedKeysAndPositions(t *testing.T) {
	t.Parallel()

	src := "\uFEFFmodel = \"o3\"\n" +
		"\n" +
		"[projects.\"/home/alice/code\"]\n" +
		"trust_level = \"trusted\"\n" +
		"\n" +
		"[mcp_servers.linear]\n" +
		"command = \"npx\"\r\n" +
		"args = [\"-y\", \"ö-server\"]\n" +
		"\n" +
		"[mcp_servers.linear.env]\n" +
		"API_KEY = \"x\"\n" +
		"  \"key with space\".'a.b' = 1\n"
	doc := parseTOMLOK(t, src)
	checkEntries(t, doc, []tomlWant{
		{"model", "/model", tspan(1, 1, 1, 13)},
		{`projects."/home/alice/code".trust_level`, "/projects/~1home~1alice~1code/trust_level", tspan(4, 1, 4, 24)},
		{"mcp_servers.linear.command", "/mcp_servers/linear/command", tspan(7, 1, 7, 16)},
		{"mcp_servers.linear.args", "/mcp_servers/linear/args", tspan(8, 1, 8, 26)},
		{"mcp_servers.linear.env.API_KEY", "/mcp_servers/linear/env/API_KEY", tspan(11, 1, 11, 14)},
		{`mcp_servers.linear.env."key with space"."a.b"`, "/mcp_servers/linear/env/key with space/a.b", tspan(12, 3, 12, 29)},
	})

	v, ok := doc.Lookup("/mcp_servers/linear/args/1")
	if !ok || v.Kind != TOMLString || v.Text != "ö-server" || v.Span != tspan(8, 15, 8, 25) {
		t.Fatalf("Lookup(args/1) = %+v, %v; want the string ö-server at 8:15-8:25", v, ok)
	}
	if v, ok := doc.Lookup("/mcp_servers/linear/env/API_KEY"); !ok || v.Text != "x" || v.Kind != TOMLString {
		t.Fatalf("Lookup(API_KEY) = %+v, %v", v, ok)
	}
	for _, p := range []string{"/nope", "/mcp_servers/linear/args/2", "/mcp_servers/linear/args/-", "/model/x", "model"} {
		if v, ok := doc.Lookup(p); ok {
			t.Errorf("Lookup(%q) = %+v, want absent", p, v)
		}
	}
}

func TestTOMLKeyQuoting(t *testing.T) {
	t.Parallel()

	cases := []struct {
		segs []string
		want string
	}{
		{[]string{"a-b_C9"}, "a-b_C9"},
		{[]string{"a", "b.c"}, `a."b.c"`},
		{[]string{""}, `""`},
		{[]string{`q"uote`, `back\slash`}, `"q\"uote"."back\\slash"`},
		{[]string{"tab\there", "ö"}, `"tab\u0009here"."ö"`},
		// Invisible and bidirectional characters are escaped, so
		// that a report or SARIF viewer shows them instead of obeying them.
		{[]string{"a\u202Eb", "c\u2066d\u2069"}, `"a\u202Eb"."c\u2066d\u2069"`},
		{[]string{"zero\u200Bwidth\u200D", "\uFEFFbom\u00AD"}, `"zero\u200Bwidth\u200D"."\uFEFFbom\u00AD"`},
		{[]string{"tag\U000E0041", "line\u2028sep\u2029"}, `"tag\U000E0041"."line\u2028sep\u2029"`},
		{[]string{"c1\u0085ctl\u009F"}, `"c1\u0085ctl\u009F"`},
	}
	for _, tc := range cases {
		got := tomlDottedKey(tc.segs)
		if got != tc.want {
			t.Errorf("tomlDottedKey(%q) = %s, want %s", tc.segs, got, tc.want)
		}
		path := make(tomlPath, len(tc.segs))
		for i, seg := range tc.segs {
			path[i] = tomlStep{name: seg, idx: -1}
		}
		checkKeyRoundTrip(t, TOMLEntry{Key: got, Pointer: path.pointer()})
	}
}

// TestTOMLInlineTablesAndArraysOfTables is acceptance criterion 3: values in
// inline tables and arrays of tables have JSON pointers, the form the jsonc
// parser uses, and Lookup resolves each of them. An array index is a bare
// segment of the dotted key, so location.key stays TOML key syntax.
func TestTOMLInlineTablesAndArraysOfTables(t *testing.T) {
	t.Parallel()

	src := "[mcp_servers.linear]\n" +
		"env = { API_KEY = \"x\", nested = { deep = true } }\n" +
		"servers = [ { name = \"a\" }, { name = \"b\" } ]\n" +
		"\n" +
		"[[products]]\n" +
		"name = \"first\"\n" +
		"\n" +
		"[[products]]\n" +
		"name = \"second\"\n" +
		"[products.meta]\n" +
		"tag = \"t\"\n"
	doc := parseTOMLOK(t, src)
	checkEntries(t, doc, []tomlWant{
		{"mcp_servers.linear.env", "/mcp_servers/linear/env", tspan(2, 1, 2, 50)},
		{"mcp_servers.linear.env.API_KEY", "/mcp_servers/linear/env/API_KEY", tspan(2, 9, 2, 22)},
		{"mcp_servers.linear.env.nested", "/mcp_servers/linear/env/nested", tspan(2, 24, 2, 48)},
		{"mcp_servers.linear.env.nested.deep", "/mcp_servers/linear/env/nested/deep", tspan(2, 35, 2, 46)},
		{"mcp_servers.linear.servers", "/mcp_servers/linear/servers", tspan(3, 1, 3, 45)},
		{"mcp_servers.linear.servers.0.name", "/mcp_servers/linear/servers/0/name", tspan(3, 15, 3, 25)},
		{"mcp_servers.linear.servers.1.name", "/mcp_servers/linear/servers/1/name", tspan(3, 31, 3, 41)},
		{"products.0.name", "/products/0/name", tspan(6, 1, 6, 15)},
		{"products.1.name", "/products/1/name", tspan(9, 1, 9, 16)},
		{"products.1.meta.tag", "/products/1/meta/tag", tspan(11, 1, 11, 10)},
	})
	if v, ok := doc.Lookup("/products"); !ok || v.Kind != TOMLArray || len(v.Elems) != 2 {
		t.Fatalf("Lookup(/products) = %+v, %v; want an array of two tables", v, ok)
	}
	if v, ok := doc.Lookup("/mcp_servers/linear/env/nested/deep"); !ok || v.Kind != TOMLBool || v.Text != "true" {
		t.Fatalf("Lookup(deep) = %+v, %v", v, ok)
	}
}

// TestTOMLElementSpans: a scalar element has its own span; a table or an
// array inside an array has the span of the pair that holds it.
func TestTOMLElementSpans(t *testing.T) {
	t.Parallel()

	doc := parseTOMLOK(t, "x = 0\na = [[1, [2]], { k = 3 }]\n")
	pair := tspan(2, 1, 2, 26)
	for _, tc := range []struct {
		pointer string
		span    TOMLSpan
	}{
		{"/a", pair},
		{"/a/0", pair},
		{"/a/0/0", tspan(2, 7, 2, 8)},
		{"/a/0/1", pair},
		{"/a/0/1/0", tspan(2, 11, 2, 12)},
		{"/a/1", pair},
		{"/a/1/k", tspan(2, 18, 2, 23)},
	} {
		if v, ok := doc.Lookup(tc.pointer); !ok || v.Span != tc.span {
			t.Errorf("Lookup(%q) = %+v, %v; want span %+v", tc.pointer, v, ok, tc.span)
		}
	}
}

// TestTOMLRedefinitionIsParseError is acceptance criterion 2 (scan-engine
// §3.1 rule 2): a duplicate key or another TOML error is parse_error with its
// position, and there is no tree.
func TestTOMLRedefinitionIsParseError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		src       string
		line, col int
	}{
		{"duplicate key", "a = 1\nsecretish = 2\nsecretish = 3\n", 3, 1},
		{"duplicate in a table", "[t]\nx = 1\n\n  x = 2\n", 4, 3},
		{"table header twice", "[t]\nx = 1\n[t]\n", 3, 2},
		{"key then dotted key", "a = 1\na.b = 2\n", 2, 1},
		{"dotted key then key", "a.b = 1\na = 2\n", 2, 1},
		{"inline table is closed", "a = { x = 1 }\na.y = 2\n", 2, 1},
		{"inline table is closed to headers", "a = { x = 1 }\n[a.b]\n", 2, 2},
		{"duplicate inside an inline table", "x = { a = 1, a = 2 }\n", 1, 14},
		{"dotted table reopened by a header", "[a]\nb.c = 1\n[a.b]\n", 3, 2},
		{"array of tables then table", "[[t]]\n[t]\n", 2, 2},
		{"static array then array of tables", "t = []\n[[t]]\n", 2, 3},
		{"table then array of tables", "[t]\n[[t]]\n", 2, 3},
		{"value then table", "t = 1\n[t.x]\n", 2, 2},
		// [a.b.c] creates a.b implicitly; a dotted key may not
		// extend it later. TOML 1.0 ("Dotted keys create and define a table
		// for each key part before the last one, provided that such tables
		// were not previously created"; toml-lang/toml#846) and the go-toml
		// decoder reject this file, so parse_error is the intended outcome.
		{"dotted key extends a header's implicit table", "[a.b.c]\n[a]\nb.d = 1\n", 3, 1},
		{"syntax error", "a = 1\nb = \n", 2, 5},
		{"unterminated string", "a = \"open\n", 1, 10},
		{"character at start of value", "zebrakey = @@@\n", 1, 12},
		{"no newline between pairs", "alpha = 1 bravo = 2\n", 1, 11},
		{"invalid escape", "kilo = \"zzz\\q\"\n", 1, 12},
		{"unclosed header", "[qwerty\n", 1, 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, diags := TOML(context.Background(), Input{Unit: "repo", Path: "config.toml", Data: []byte(tc.src)})
			if doc != nil {
				t.Fatalf("got a tree for invalid TOML; want none")
			}
			if len(diags) != 1 {
				t.Fatalf("got %d diagnostics %+v, want 1", len(diags), diags)
			}
			d := diags[0]
			if d.Code != CodeParseError || d.Class != ClassError || d.Path != "config.toml" || d.Unit != "repo" {
				t.Fatalf("diagnostic = %+v, want parse_error for config.toml", d)
			}
			if d.Line != tc.line || d.Column != tc.col {
				t.Fatalf("position = %d:%d, want %d:%d (%s)", d.Line, d.Column, tc.line, tc.col, d.Message)
			}
			// No identifier of the input and no code point of
			// it (the library writes "U+0062 'b'") reaches the message.
			if d.Message == "" || strings.Contains(d.Message, "U+") {
				t.Fatalf("message %q echoes a character of the input or is empty", d.Message)
			}
			for _, w := range strings.FieldsFunc(tc.src, func(r rune) bool {
				return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			}) {
				if len(w) >= 3 && strings.Contains(d.Message, w) {
					t.Fatalf("message %q echoes %q of the input", d.Message, w)
				}
			}
		})
	}
}

// TestTOMLValidRedefinitionsAreAccepted pins the TOML forms that look like
// redefinitions but are valid, so that the duplicate check is not too eager.
func TestTOMLValidRedefinitionsAreAccepted(t *testing.T) {
	t.Parallel()

	for _, src := range []string{
		"[a.b]\nx = 1\n[a]\ny = 2\n",
		"[a]\nb.c = 1\nb.d = 2\n",
		"[[p]]\nx = 1\n[p.q]\ny = 1\n[[p]]\nx = 2\n[p.q]\ny = 2\n",
		"a.b.c = 1\na.b.d = 2\n",
	} {
		parseTOMLOK(t, src)
	}
}

// TestTOMLStringTextIsDecoded pins TOMLValue.Text of strings:
// escapes and line-ending backslashes of basic strings are decoded, literal
// strings are kept as written, and the newline that opens a multi-line
// string is trimmed. Other scalars keep their literal text.
func TestTOMLStringTextIsDecoded(t *testing.T) {
	t.Parallel()

	doc := parseTOMLOK(t, `basic = "a\tb\u00e9\"q\\"`+"\n"+
		`multi = """`+"\n"+`x \`+"\n"+`   y"""`+"\n"+
		`literal = 'c:\no\escape'`+"\n"+
		`rawmulti = '''`+"\n"+`raw\n`+"\n"+`line'''`+"\n"+
		"num = 0x1F\n")
	for _, tc := range []struct {
		pointer string
		kind    TOMLKind
		text    string
	}{
		{"/basic", TOMLString, "a\tbé\"q\\"},
		{"/multi", TOMLString, "x y"},
		{"/literal", TOMLString, `c:\no\escape`},
		{"/rawmulti", TOMLString, `raw\n` + "\nline"},
		{"/num", TOMLInteger, "0x1F"},
	} {
		v, ok := doc.Lookup(tc.pointer)
		if !ok || v.Kind != tc.kind || v.Text != tc.text {
			t.Errorf("Lookup(%q) = %+v, %v; want kind %d text %q", tc.pointer, v, ok, tc.kind, tc.text)
		}
	}
}

// tomlLines returns n lines made by format, whose %d is the line index.
func tomlLines(format string, n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.ReplaceAll(format, "%d", strconv.Itoa(i)))
	}
	return b.String()
}

// TestTOMLLimits checks the limits of §3.2 and which one fired:
// file size and bracket depth through the pre-scan (no key), dotted-key and
// header depth, members per table and elements per array through the
// builder (with the key and line of the offending pair), and a spent budget.
func TestTOMLLimits(t *testing.T) {
	t.Parallel()

	members := tomlLines("k%d = 1\n", MaxObjectMembers)
	cases := []struct {
		name  string
		src   string
		max   int64
		ctx   func() context.Context
		code  Code
		limit Limit
		key   string
		line  int
	}{
		{name: "file size", src: strings.Repeat("#", MaxFileBytes+1), code: CodeFileTooLarge},
		{name: "lowered file size", src: "a = 1\nb = 22\n", max: 12, code: CodeFileTooLarge},
		{
			name: "nested arrays", src: "a = " + strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1) + "\n",
			code: CodeParseLimitExceeded, limit: LimitDepth, line: 1,
		},
		{
			name: "dotted key depth", src: "x = 0\n" + strings.Repeat("k.", MaxDepth+1) + "k = 1\n",
			code: CodeParseLimitExceeded, limit: LimitDepth, key: strings.Repeat("k.", MaxDepth) + "k", line: 2,
		},
		{
			name: "header depth", src: "x = 0\n[" + strings.Repeat("t.", MaxDepth+1) + "t]\n",
			code: CodeParseLimitExceeded, limit: LimitDepth, key: strings.Repeat("t.", MaxDepth) + "t", line: 2,
		},
		{
			name: "members by pairs", src: members + "last = 1\n",
			code: CodeParseLimitExceeded, limit: LimitMembers, key: "last", line: MaxObjectMembers + 1,
		},
		{
			name: "members by a dotted key", src: members + "last.x = 1\n",
			code: CodeParseLimitExceeded, limit: LimitMembers, key: "last", line: MaxObjectMembers + 1,
		},
		{
			name: "members by a header", src: members + "[last]\n",
			code: CodeParseLimitExceeded, limit: LimitMembers, key: "last", line: MaxObjectMembers + 1,
		},
		{
			name: "members of an inline table",
			src:  "t = {" + strings.TrimSuffix(tomlLines(" k%d = 1,", MaxObjectMembers+1), ",") + " }\n",
			code: CodeParseLimitExceeded, limit: LimitMembers, key: "t.k10000", line: 1,
		},
		{
			name: "array elements", src: "a = [" + strings.Repeat("0,", MaxArrayElements) + "0]\n",
			code: CodeParseLimitExceeded, limit: LimitElements, key: "a", line: 1,
		},
		{
			name: "array elements that are arrays", src: "x = 0\na = [" + strings.Repeat("[],", MaxArrayElements) + "[]]\n",
			code: CodeParseLimitExceeded, limit: LimitElements, key: "a", line: 2,
		},
		{
			name: "array elements that are inline tables", src: "a = [\n" + strings.Repeat("{},", MaxArrayElements) + "\n{}]\n",
			code: CodeParseLimitExceeded, limit: LimitElements, key: "a", line: 3,
		},
		{
			name: "array of tables elements", src: strings.Repeat("[[p]]\n", MaxArrayElements+1),
			code: CodeParseLimitExceeded, limit: LimitElements, key: "p", line: MaxArrayElements + 1,
		},
		{name: "spent budget", src: "a = 1\n", ctx: func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, code: CodeParseTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			if tc.ctx != nil {
				ctx = tc.ctx()
			}
			doc, diags := TOML(ctx, Input{Path: "config.toml", Data: []byte(tc.src), MaxFileBytes: tc.max})
			if doc != nil || len(diags) != 1 {
				t.Fatalf("doc=%v diagnostics=%d, want no tree and one diagnostic", doc != nil, len(diags))
			}
			d := diags[0]
			if d.Code != tc.code || d.Limit != tc.limit || d.Key != tc.key || (tc.line != 0 && d.Line != tc.line) {
				t.Fatalf("diagnostic = %s limit %q key %.40q line %d, want %s limit %q key %.40q line %d",
					d.Code, d.Limit, d.Key, d.Line, tc.code, tc.limit, tc.key, tc.line)
			}
		})
	}
	parseTOMLOK(t, strings.Repeat("k.", MaxDepth-2)+"k = 1\n")
	parseTOMLOK(t, members)
	parseTOMLOK(t, "a = ["+strings.Repeat("0,", MaxArrayElements-1)+"0]\n")
}

// TestTOMLBudgetEndingDuringTheParse: the pre-scan passes, then the budget
// ends at one of the later checks. The parse stops there, also inside an array
// or an inline table, with parse_timeout and no tree.
func TestTOMLBudgetEndingDuringTheParse(t *testing.T) {
	t.Parallel()

	in := Input{Path: "config.toml", Data: []byte("a = [1, [2]]\nb = { c = 3 }\n"), Syntax: SyntaxTOML}
	pre := &countdownCtx{Context: context.Background(), left: 1 << 30}
	if _, ok := Prescan(pre, in); !ok {
		t.Fatal("pre-scan refused the input")
	}
	used := 1<<30 - pre.left
	checks := []TOMLPos{
		{},                              // before the first expression
		{1, 1}, {1, 6}, {1, 1}, {1, 10}, // a, 1, [2] (at its pair), 2
		{},             // before the second expression
		{2, 1}, {2, 7}, // b, c
	}
	for k, want := range checks {
		doc, diags := TOML(&countdownCtx{Context: context.Background(), left: used + k}, in)
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
			t.Errorf("budget ends at check %d: tree=%v, diagnostics=%+v; want no tree and parse_timeout", k, doc != nil, diags)
			continue
		}
		if d := diags[0]; d.Path != "config.toml" || d.Line != want.Line || d.Column != want.Column {
			t.Errorf("budget ends at check %d: parse_timeout at %d:%d, want %d:%d", k, d.Line, d.Column, want.Line, want.Column)
		}
	}
	doc, diags := TOML(&countdownCtx{Context: context.Background(), left: used + len(checks)}, in)
	if doc == nil || len(diags) != 0 {
		t.Errorf("budget lasting the whole parse: tree=%v, diagnostics=%+v", doc != nil, diags)
	}
}

// TestTOMLPathBytesLimit checks the path byte limit without exhausting memory:
// short pairs inherit a long header, including through dotted sub-tables.
func TestTOMLPathBytesLimit(t *testing.T) {
	long := strings.Repeat("a", 64<<10)
	cases := []struct {
		name, header, pair string
	}{
		{"header", "[\"" + long + "\"]\n", "k%s = 1\n"},
		{"dotted sub-tables", "[\"" + long + "\"]\n", "k%s.v = 1\n"},
		{"inline tables", "[\"" + long + "\"]\n", "k%s = { v = 1 }\n"},
		{"arrays of tables", "[[\"" + long + "\"]]\n", "k%s = 1\n"},
		{"array inline tables", "[\"" + long + "\"]\n", "k%s = [{ v = 1 }]\n"},
		{"escaped segments", "['" + strings.Repeat("~/\t", 16<<10) + "']\n", "k%s = 1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var src strings.Builder
			src.WriteString(tc.header)
			for i := range 64 {
				src.WriteString(strings.ReplaceAll(tc.pair, "%s", strconv.Itoa(i)))
			}
			doc, diags := TOML(context.Background(), Input{Unit: "repo", Path: "config.toml", Data: []byte(src.String())})
			if doc != nil || len(diags) != 1 {
				t.Fatalf("tree=%v, diagnostics=%d; want no tree and one limit diagnostic", doc != nil, len(diags))
			}
			d := diags[0]
			if d.Code != CodeParseLimitExceeded || d.Class != ClassError || d.Limit != "toml_path_bytes" ||
				d.Unit != "repo" || d.Path != "config.toml" || d.Line < 2 || d.Column < 1 ||
				d.Key != "" || d.Message != "limit: toml_path_bytes" {
				t.Fatalf("unexpected limit diagnostic: %+v", d)
			}
		})
	}
}

func TestTOMLPathEncodingSize(t *testing.T) {
	for _, name := range []string{
		"", "bare-key_9", "a.b", "~/", "\"\\", "\t\r\n\x00\x7f", "ö",
		"\u202E\u2066\u200B\uFEFF\u00AD\u0085\u2028", "\U000E0041x", "bad\xffutf8",
	} {
		path := tomlPath{{idx: 7}, {name: name, idx: -1}, {idx: 123}, {name: name, idx: -1}}
		if got, want := path.encodedBytes(), len(path.key())+len(path.pointer()); got != want {
			t.Errorf("encodedBytes(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestTOMLPathBytesBoundary(t *testing.T) {
	// These two entries occupy exactly 5 MiB of encoded keys and pointers:
	// (n+2)+(n+3) bytes for a, (n+3)+(n+4) for bb.
	name := strings.Repeat("a", (MaxFileBytes-12)/4)
	src := "[" + name + "]\na=1\nbb=2\n"
	doc := parseTOMLOK(t, src)
	total := 0
	for _, e := range doc.Entries {
		total += len(e.Key) + len(e.Pointer)
		if v, ok := doc.Lookup(e.Pointer); !ok || v != e.Value {
			t.Fatal("entry at the budget boundary does not resolve")
		}
	}
	if total != MaxFileBytes {
		t.Fatalf("encoded path bytes = %d, want %d", total, MaxFileBytes)
	}
	doc, diags := TOML(context.Background(), Input{Path: "config.toml", Data: []byte(src + "c=3\n")})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded ||
		diags[0].Limit != "toml_path_bytes" || diags[0].Line != 4 || diags[0].Column != 1 {
		t.Fatalf("tree=%v, diagnostics=%+v; want limit at 4:1", doc != nil, diags)
	}
}

// FuzzTOML checks that the parser never panics, that it returns a tree or an
// error diagnostic and never both, and that every entry's pointer resolves to
// its value inside the input.
func FuzzTOML(f *testing.F) {
	f.Add([]byte("[projects.\"/home/alice/code\"]\ntrust_level = \"trusted\"\n"))
	f.Add([]byte("[mcp_servers.x]\nenv = { K = \"v\", n = { d = [1, 2.5, 1979-05-27T07:32:00Z] } }\n"))
	f.Add([]byte("[[p]]\na = 1\n[[p]]\na = 2\n[p.q]\nb = '''\nx'''\n"))
	f.Add([]byte("a = 1\na = 2\n"))
	f.Add([]byte("\uFEFF\"\" = 0x1F\r\n'k'.\"\\u00e9\" = -inf\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var (
			doc   *TOMLDoc
			diags []Diagnostic
		)
		fuzzbound.Check(t, func() { doc, diags = TOML(context.Background(), Input{Path: "f.toml", Data: data}) })
		checkOutcome(t, doc != nil, diags)
		if (doc == nil) == (len(diags) == 0) {
			t.Fatalf("doc=%v with %d diagnostics; want exactly one of them", doc != nil, len(diags))
		}
		if doc == nil {
			if diags[0].Class != ClassError || diags[0].Message == "" {
				t.Fatalf("diagnostic %+v is not an error with a message", diags[0])
			}
			return
		}
		lines := strings.Count(string(data), "\n") + 1
		pathBytes := 0
		for _, e := range doc.Entries {
			pathBytes += len(e.Key) + len(e.Pointer)
			s := e.Span
			if s.Start.Line < 1 || s.Start.Column < 1 || s.End.Line > lines ||
				s.End.Line < s.Start.Line || (s.End.Line == s.Start.Line && s.End.Column <= s.Start.Column) {
				t.Fatalf("entry %q has span %+v outside the %d-line input", e.Key, s, lines)
			}
			if v, ok := doc.Lookup(e.Pointer); !ok || v != e.Value {
				t.Fatalf("Lookup(%q) does not resolve to the entry's value", e.Pointer)
			}
		}
		if pathBytes > maxTOMLPathBytes {
			t.Fatalf("encoded paths exceed budget: %d bytes", pathBytes)
		}
	})
}
