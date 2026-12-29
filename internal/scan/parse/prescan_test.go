// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/pelletier/go-toml/v2"
	yaml "go.yaml.in/yaml/v3"
)

// TestLimitsMatchTheDesignTable pins every value of scan-engine §3.2.
func TestLimitsMatchTheDesignTable(t *testing.T) {
	t.Parallel()

	table := []struct {
		name      string
		got, want int64
	}{
		{"MaxFileBytes", MaxFileBytes, 5 * 1024 * 1024},
		{"MaxDepth", MaxDepth, 128},
		{"MaxYAMLNodes", MaxYAMLNodes, 100_000},
		{"MaxYAMLAliases", MaxYAMLAliases, 1_000},
		{"MaxObjectMembers", MaxObjectMembers, 10_000},
		{"MaxArrayElements", MaxArrayElements, 100_000},
		{"MaxStringBytes", MaxStringBytes, 1024 * 1024},
		{"MaxLineBytes", MaxLineBytes, 64 * 1024},
		{"MaxScriptLines", MaxScriptLines, 200},
		{"MaxScriptBytes", MaxScriptBytes, 512 * 1024},
		{"ParseWallTime", int64(ParseWallTime), int64(time.Second)},
		{"MaxModelNodes", MaxModelNodes, 200_000},
		{"MemoryLimitBytes", MemoryLimitBytes, 256 * 1024 * 1024},
		{"MaxRegexInputBytes", MaxRegexInputBytes, 64 * 1024},
	}
	for _, row := range table {
		if row.got != row.want {
			t.Errorf("%s = %d, want %d", row.name, row.got, row.want)
		}
	}
}

func nestedJSON(levels int) []byte {
	return []byte(strings.Repeat("[", levels) + strings.Repeat("]", levels))
}

func nestedYAMLBlock(levels int) []byte {
	var b bytes.Buffer
	for i := range levels {
		b.WriteString(strings.Repeat(" ", i))
		b.WriteString("k:\n")
	}
	return b.Bytes()
}

// indent moves every line of a YAML document two spaces to the right.
func indent(doc []byte) string {
	return "  " + strings.ReplaceAll(strings.TrimSuffix(string(doc), "\n"), "\n", "\n  ") + "\n"
}

// TestPrescanDepth checks the nesting limit for each syntax: 128 levels are
// accepted, 129 give parse_limit_exceeded with limit depth.
func TestPrescanDepth(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		syntax Syntax
		data   func(levels int) []byte
	}{
		{"json array", SyntaxJSON, nestedJSON},
		{"json object", SyntaxJSON, func(n int) []byte {
			return []byte(strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n))
		}},
		{"toml array", SyntaxTOML, func(n int) []byte { return []byte("a = " + string(nestedJSON(n))) }},
		{"yaml flow", SyntaxYAML, func(n int) []byte { return []byte("a: " + string(nestedJSON(n-1))) }},
		{"yaml block", SyntaxYAML, nestedYAMLBlock},
		{"yaml compact sequence", SyntaxYAML, func(n int) []byte { return []byte(strings.Repeat("- ", n) + "x\n") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			if d, ok := Prescan(ctx, Input{Path: "f", Syntax: tc.syntax, Data: tc.data(MaxDepth)}); !ok {
				t.Fatalf("%d levels rejected: %+v", MaxDepth, d)
			}
			d, ok := Prescan(ctx, Input{Unit: "u", Path: "f", Syntax: tc.syntax, Data: tc.data(MaxDepth + 1)})
			if ok {
				t.Fatalf("%d levels accepted", MaxDepth+1)
			}
			if d.Code != CodeParseLimitExceeded || d.Class != ClassError || d.Limit != LimitDepth {
				t.Fatalf("diagnostic = %+v, want parse_limit_exceeded/error/depth", d)
			}
			if !strings.Contains(d.Message, "limit: depth") {
				t.Fatalf("message %q does not name the limit", d.Message)
			}
			if d.Unit != "u" || d.Path != "f" || d.Line < 1 || d.Column < 1 {
				t.Fatalf("diagnostic location = %+v, want unit, path and a position", d)
			}
		})
	}
}

// TestPrescanTOMLMultilineClosingQuotes guards against closing quotes hiding
// a subsequent array from the depth check (scan-engine §3.2).
func TestPrescanTOMLMultilineClosingQuotes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, quote, content, decoded string
	}{
		{"basic", `"`, "x", "x"},
		{"literal", "'", "x", "x"},
		{"escaped basic", `"`, `x\"`, `x"`},
	} {
		for _, quotes := range []int{3, 4, 5} {
			for _, depth := range []int{MaxDepth, MaxDepth + 1, 200} {
				t.Run(fmt.Sprintf("%s/quotes=%d/depth=%d", tc.name, quotes, depth), func(t *testing.T) {
					t.Parallel()
					data := []byte("a = " + strings.Repeat(tc.quote, 3) + tc.content +
						strings.Repeat(tc.quote, quotes) + "\nb = " + string(nestedJSON(depth)) + "\nc = \"y\"\n")
					var decoded struct{ A string }
					if err := toml.Unmarshal(data, &decoded); err != nil {
						t.Fatalf("regression fixture is not valid TOML: %v", err)
					}
					if diff := cmp.Diff(tc.decoded+strings.Repeat(tc.quote, quotes-3), decoded.A); diff != "" {
						t.Fatalf("decoded string (-want +got):\n%s", diff)
					}
					d, ok := Prescan(context.Background(), Input{Path: "f.toml", Syntax: SyntaxTOML, Data: data})
					want := Diagnostic{}
					if depth > MaxDepth {
						want = NewDiagnostic(CodeParseLimitExceeded, Location{Path: "f.toml", Line: 2, Column: 4 + MaxDepth + 1}, "limit: depth")
						want.Limit = LimitDepth
					}
					if ok != (depth <= MaxDepth) {
						t.Errorf("Prescan ok = %v, want %v", ok, depth <= MaxDepth)
					}
					if diff := cmp.Diff(want, d); diff != "" {
						t.Errorf("diagnostic (-want +got):\n%s", diff)
					}
				})
			}
		}
	}
}

// TestPrescanIgnoresBracketsInStringsAndComments checks that quoted and
// commented brackets do not count as nesting.
func TestPrescanIgnoresBracketsInStringsAndComments(t *testing.T) {
	t.Parallel()

	deep := strings.Repeat("[", MaxDepth+1)
	cases := []struct {
		name   string
		syntax Syntax
		data   string
	}{
		{"json string", SyntaxJSON, `{"a": "` + deep + `\" ` + deep + `"}`},
		{"jsonc line comment", SyntaxJSON, "{// " + deep + "\n}"},
		{"jsonc block comment", SyntaxJSON, "{/* " + deep + " */}"},
		{"toml basic string", SyntaxTOML, `a = "` + deep + `"`},
		{"toml literal string", SyntaxTOML, `a = '` + deep + `'`},
		{"toml multi-line string", SyntaxTOML, "a = \"\"\"\n\" " + deep + "\n\"\"\""},
		{"toml comment", SyntaxTOML, "# " + deep + "\na = 1"},
		{"yaml quoted", SyntaxYAML, `a: "` + deep + `"`},
		{"yaml single quoted", SyntaxYAML, `a: 'it''s ` + deep + `'`},
		{"yaml comment", SyntaxYAML, "a: 1 # " + deep},
		{"yaml block scalar", SyntaxYAML, "run: |\n" + indent(nestedYAMLBlock(MaxDepth+1)) + "b: 2\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if d, ok := Prescan(context.Background(), Input{Path: "f", Syntax: tc.syntax, Data: []byte(tc.data)}); !ok {
				t.Fatalf("rejected: %+v", d)
			}
		})
	}
}

// TestPrescanSize checks the file-size limit and that a caller may only lower it.
func TestPrescanSize(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	atLimit := bytes.Repeat([]byte(" "), MaxFileBytes)
	if d, ok := Prescan(ctx, Input{Path: "f", Syntax: SyntaxJSON, Data: atLimit}); !ok {
		t.Fatalf("file of exactly %d bytes rejected: %+v", MaxFileBytes, d)
	}

	over := bytes.Repeat([]byte(" "), MaxFileBytes+1)
	d, ok := Prescan(ctx, Input{Path: "f", Syntax: SyntaxJSON, Data: over})
	if ok || d.Code != CodeFileTooLarge || d.Class != ClassWarning {
		t.Fatalf("oversized file: ok=%v diagnostic=%+v, want file_too_large", ok, d)
	}

	// A configured walk.max_file_bytes lowers the limit ...
	d, ok = Prescan(ctx, Input{Path: "f", Syntax: SyntaxJSON, Data: []byte("[1, 2]"), MaxFileBytes: 3})
	if ok || d.Code != CodeFileTooLarge {
		t.Fatalf("lowered limit not applied: ok=%v diagnostic=%+v", ok, d)
	}
	// ... but never raises it.
	d, ok = Prescan(ctx, Input{Path: "f", Syntax: SyntaxJSON, Data: over, MaxFileBytes: 2 * MaxFileBytes})
	if ok || d.Code != CodeFileTooLarge {
		t.Fatalf("raised limit accepted: ok=%v diagnostic=%+v", ok, d)
	}
}

func TestPrescanUnterminatedJSONTokens(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, data, message string
		line, column        int
	}{
		{"opening quote", `"`, "unterminated string", 1, 2},
		{"string", `"MARKER-VALUE-2`, "unterminated string", 1, 16},
		{"escape at EOF", `"value\`, "unterminated string", 1, 8},
		{"escaped quote at EOF", `"value\"`, "unterminated string", 1, 9},
		{"odd escapes at EOF", `"value` + strings.Repeat(`\`, 3) + `"`, "unterminated string", 1, 11},
		{"string hides brackets", `{"k":"` + strings.Repeat("[", MaxDepth+1), "unterminated string", 1, MaxDepth + 8},
		{"unicode position", "[\n \"é\", \"value", "unterminated string", 2, 13},
		{"opening comment", `/*`, "unterminated block comment", 1, 1},
		{"comment ends in star", `/**`, "unterminated block comment", 1, 1},
		{"overlapping delimiters", `/*/`, "unterminated block comment", 1, 1},
		{"comment", `/* MARKER-VALUE-2`, "unterminated block comment", 1, 1},
		{"comment hides brackets", `/*` + strings.Repeat("[", MaxDepth+1), "unterminated block comment", 1, 1},
		{"comment position", "[\n \"é\", /*value", "unterminated block comment", 2, 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := Input{Unit: "u", Path: "f.json", Syntax: SyntaxJSON, Data: []byte(tc.data)}
			d, ok := Prescan(context.Background(), in)
			if ok {
				t.Fatal("unterminated token accepted")
			}
			want := Diagnostic{
				Code: CodeParseError, Class: ClassError, Unit: "u", Path: "f.json",
				Line: tc.line, Column: tc.column, Message: tc.message,
			}
			if diff := cmp.Diff(want, d); diff != "" {
				t.Fatalf("diagnostic (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPrescanClosedJSONTokens(t *testing.T) {
	t.Parallel()

	for _, data := range []string{
		`""`, `"value"`, `"value\""`,
		`"value` + strings.Repeat(`\`, 2) + `"`,
		`"value` + strings.Repeat(`\`, 4) + `"`,
		`"/*"`, `"//"`, `"["`,
		`/**/`, `/* " */`, `/* [ */`, `// comment at EOF`,
	} {
		t.Run(data, func(t *testing.T) {
			t.Parallel()
			if d, ok := Prescan(context.Background(), Input{Syntax: SyntaxJSON, Data: []byte(data)}); !ok {
				t.Fatalf("closed token rejected: %+v", d)
			}
		})
	}
}

// TestPrescanTimeBudget checks that an expired parse budget yields
// parse_timeout, without reading the real clock.
func TestPrescanTimeBudget(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d, ok := Prescan(ctx, Input{Path: "f", Syntax: SyntaxJSON, Data: []byte("{}")})
	if ok || d.Code != CodeParseTimeout || d.Class != ClassError {
		t.Fatalf("expired budget: ok=%v diagnostic=%+v, want parse_timeout", ok, d)
	}

	// The budget is checked while scanning, not only at the start.
	big := bytes.Repeat([]byte("[1],"), MaxFileBytes/4)
	cc := &cancelAfter{Context: context.Background(), after: 2}
	d, ok = Prescan(cc, Input{Path: "f", Syntax: SyntaxJSON, Data: big})
	if ok || d.Code != CodeParseTimeout {
		t.Fatalf("budget expiring mid-scan: ok=%v diagnostic=%+v, want parse_timeout", ok, d)
	}
	d, ok = Prescan(&cancelAfter{Context: context.Background(), after: 2}, Input{Path: "f", Syntax: SyntaxYAML, Data: bytes.Repeat([]byte("a: 1\n"), MaxFileBytes/8)})
	if ok || d.Code != CodeParseTimeout {
		t.Fatalf("yaml budget expiring mid-scan: ok=%v diagnostic=%+v, want parse_timeout", ok, d)
	}
}

// TestParseBudgetDeadline checks that the budget context carries the 1 s
// wall-time limit: the timeout handed to the context constructor is compared,
// without reading the clock or waiting.
func TestParseBudgetDeadline(t *testing.T) {
	t.Parallel()

	var got []time.Duration
	parent := context.Background()
	ctx, cancel := parseBudget(parent, func(p context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		if p != parent {
			t.Error("parse budget does not derive from the caller's context")
		}
		got = append(got, d)
		return context.WithCancel(p)
	})
	defer cancel()
	if diff := cmp.Diff([]time.Duration{ParseWallTime}, got); diff != "" {
		t.Fatalf("timeouts (-want +got):\n%s", diff)
	}
	if ctx == nil {
		t.Fatal("parse budget returned no context")
	}

	ctx, cancel = WithParseBudget(parent)
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("WithParseBudget context has no deadline")
	}
}

// TestPrescanYAMLQuoteInPlainScalar checks that a quote or bracket inside a
// plain scalar does not open a quoted scalar or a flow collection, which would
// hide the depth of the following lines.
func TestPrescanYAMLQuoteInPlainScalar(t *testing.T) {
	t.Parallel()

	deep := string(nestedJSON(MaxDepth + 1))
	cases := []struct {
		name string
		data string
		ok   bool
	}{
		{"double quote in plain value", "x: b \"c\ny: " + deep + "\n", false},
		{"single quote in plain value", "x: b 'c\ny: " + deep + "\n", false},
		{"quote in plain sequence item", "- b \"c\n- " + deep + "\n", false},
		{"quote in flow plain scalar", "a: [b \"c, " + deep + "]\n", false},
		{"bracket in plain value", "x: b [c\n" + string(nestedYAMLBlock(MaxDepth+1)), false},
		{"brace in plain value", "x: b {c\n" + string(nestedYAMLBlock(MaxDepth+1)), false},
		{"tagged flow", "a: !!seq " + deep + "\n", false},
		{"anchored flow", "a: &x " + deep + "\n", false},
		{"quote in plain continuation line", "a: x\n  \"y\nb: " + deep + "\n", false},
		{"plain value with quote and bracket", "x: b \"c [d\ny: [1]\n", true},
		{"multi-line quoted value", "a: \"x\n  " + deep + "\n  y\"\n", true},
		{"quoted flow key", "a: {\"k\":\"" + deep + "\"}\n", true},
		{"tagged quoted", "a: !t \"" + deep + "\"\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var v any
			if err := yaml.Unmarshal([]byte(tc.data), &v); err != nil {
				t.Fatalf("fixture is not valid YAML: %v", err)
			}
			d, ok := Prescan(context.Background(), Input{Path: "f.yaml", Syntax: SyntaxYAML, Data: []byte(tc.data)})
			if ok != tc.ok {
				t.Fatalf("Prescan ok = %v, want %v (diagnostic %+v)", ok, tc.ok, d)
			}
			if !ok && (d.Code != CodeParseLimitExceeded || d.Limit != LimitDepth) {
				t.Fatalf("diagnostic = %+v, want parse_limit_exceeded with limit depth", d)
			}
		})
	}
}

// TestPrescanYAMLCompactNesting checks the levels that begin inside a line:
// sequences and mappings after "- ", "? " and ": " count for the lines below
// them, and a block scalar ends at the next key of its own mapping.
func TestPrescanYAMLCompactNesting(t *testing.T) {
	t.Parallel()

	deep := string(nestedJSON(MaxDepth + 1))
	dashes := func(n int) string { return strings.Repeat("- ", n) }
	pairs := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(strings.Repeat(" ", 4*i) + "- a:\n")
		}
		return b.String()
	}
	cases := []struct {
		name string
		data string
		ok   bool
	}{
		{"key after a block scalar in a sequence item", "- run: |\n    x\n  with: " + deep + "\n", false},
		{"item after a nested block scalar item", "- - |\n    x\n  - " + deep + "\n", false},
		{"levels of an earlier line", dashes(65) + "a:\n" + strings.Repeat(" ", 132) + dashes(65) + "x\n", false},
		{"mapping in each sequence item", pairs(MaxDepth/2 + 1), false},
		{"explicit keys", strings.Repeat("? ", MaxDepth+1) + "x\n", false},
		{"sequence after a value indicator", "? a\n: " + dashes(MaxDepth+1) + "x\n", false},
		{"mapping in each sequence item at the limit", pairs(MaxDepth / 2), true},
		{"block scalar under a key of an item", "- run: |\n" + indent([]byte(indent(nestedYAMLBlock(MaxDepth+1)))) + "  b: 2\n", true},
		{"block scalar item", "- |\n" + indent(nestedYAMLBlock(MaxDepth+1)) + "- b\n", true},
		{"tagged block scalar item", "- !!str |\n " + strings.ReplaceAll(strings.TrimSpace(string(nestedYAMLBlock(MaxDepth+1))), "\n", "\n ") + "\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var n yaml.Node
			if err := yaml.Unmarshal([]byte(tc.data), &n); err != nil {
				t.Fatalf("fixture is not valid YAML: %v", err)
			}
			d, ok := Prescan(context.Background(), Input{Path: "f.yaml", Syntax: SyntaxYAML, Data: []byte(tc.data)})
			if ok != tc.ok {
				t.Fatalf("Prescan ok = %v, want %v (diagnostic %+v)", ok, tc.ok, d)
			}
			if !ok && (d.Code != CodeParseLimitExceeded || d.Limit != LimitDepth) {
				t.Fatalf("diagnostic = %+v, want parse_limit_exceeded with limit depth", d)
			}
		})
	}
}

// TestUnterminatedTokenHidesNoDepth checks that brackets after an unterminated
// string or comment, which the pre-scan does not count, never reach a tree:
// the parser refuses the file at that token.
func TestUnterminatedTokenHidesNoDepth(t *testing.T) {
	t.Parallel()

	deep := string(nestedJSON(MaxDepth + 1))
	for _, src := range []string{`{"a": "x, b: ` + deep + "}", "{\"a\": \"x\n, " + deep + "}", "{/* " + deep + "}"} {
		tree, diags := JSONC(context.Background(), Input{Path: "f.json", Data: []byte(src)})
		if tree != nil || len(diags) != 1 || diags[0].Code != CodeParseError {
			t.Errorf("JSONC(%.12q) = tree %v, %+v; want no tree and one parse_error", src, tree != nil, diags)
		}
	}
	for _, src := range []string{"a = \"x\nb = " + deep + "\n", "a = 'x\nb = " + deep + "\n", "a = \"\"\"x\nb = " + deep + "\n"} {
		doc, diags := TOML(context.Background(), Input{Path: "f.toml", Data: []byte(src)})
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseError {
			t.Errorf("TOML(%.12q) = tree %v, %+v; want no tree and one parse_error", src, doc != nil, diags)
		}
	}
	for _, src := range []string{"a: \"x\n  " + deep + "\n", "a: 'x\n  " + deep + "\n", "a: [\"x\n" + deep + "\n"} {
		doc, diags := YAML(context.Background(), Input{Path: "f.yaml", Data: []byte(src)})
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseError {
			t.Errorf("YAML(%.12q) = tree %v, %+v; want no tree and one parse_error", src, doc != nil, diags)
		}
	}
}

// TestPrescanUnknownSyntaxFailsClosed checks that an unknown syntax is not passed.
func TestPrescanUnknownSyntaxFailsClosed(t *testing.T) {
	t.Parallel()

	d, ok := Prescan(context.Background(), Input{Path: "f", Data: []byte("{}")})
	if ok || d.Class != ClassError {
		t.Fatalf("unknown syntax: ok=%v diagnostic=%+v, want an error diagnostic", ok, d)
	}
}

// cancelAfter is a context whose Err turns to Canceled after a number of
// calls, so that the test controls when the budget expires.
type cancelAfter struct {
	context.Context

	after int
	calls int
}

func (c *cancelAfter) Err() error {
	c.calls++
	if c.calls > c.after {
		return context.Canceled
	}
	return nil
}

// FuzzPrescan checks that the pre-scan never panics and returns either a
// pass or a diagnostic with a code of the table.
func FuzzPrescan(f *testing.F) {
	f.Add([]byte(`{"a": [1, "]", /* [ */ 2]}`), uint8(SyntaxJSON))
	f.Add([]byte("a = [[1], '''\n[''']\n[t.x]\n"), uint8(SyntaxTOML))
	f.Add([]byte("a:\n  - - b: |\n      [[[\n  c: 'x'\n"), uint8(SyntaxYAML))
	f.Fuzz(func(t *testing.T, data []byte, syntax uint8) {
		d, ok := Prescan(context.Background(), Input{Path: "f", Syntax: Syntax(syntax % 4), Data: data})
		if ok {
			return
		}
		known := false
		for _, c := range Codes() {
			known = known || c == d.Code
		}
		if !known || d.Message == "" {
			t.Fatalf("diagnostic %+v has an unknown code or no message", d)
		}
	})
}

func benchInput(syntax Syntax) []byte {
	var b bytes.Buffer
	for b.Len() < MaxFileBytes-200 {
		if syntax == SyntaxYAML {
			b.WriteString("jobs:\n  build:\n    steps:\n      - run: \"echo [x] {y}\" # c\n        with: {a: [1, 2]}\n")
		} else {
			b.WriteString(`{"mcpServers": {"x": {"command": "npx", "args": ["-y", "[pkg]"], "env": {"K": "v"}}}},`)
		}
	}
	return b.Bytes()
}

// prescanBudget is the most the pre-scan of a file at the size limit may take:
// a tenth of ParseWallTime, so that the parser keeps the rest.
const prescanBudget = 100 * time.Millisecond

// BenchmarkPrescan5MiB measures the pre-scan of an input at the file-size
// limit and fails when the mean is not under prescanBudget.
func BenchmarkPrescan5MiB(b *testing.B) {
	for _, syntax := range []Syntax{SyntaxJSON, SyntaxYAML} {
		data := benchInput(syntax)
		b.Run(syntax.String(), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if d, ok := Prescan(context.Background(), Input{Path: "f", Syntax: syntax, Data: data}); !ok {
					b.Fatalf("benchmark input rejected: %+v", d)
				}
			}
			if perOp := b.Elapsed() / time.Duration(b.N); perOp >= prescanBudget {
				b.Errorf("pre-scan of %d bytes took %v, want under %v", len(data), perOp, prescanBudget)
			}
		})
	}
}
