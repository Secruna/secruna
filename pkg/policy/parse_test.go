// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"

	"github.com/secruna/secruna/pkg/schema"
)

const (
	examplesDir = "../../docs/examples/policy"
	invalidDir  = "../schema/testdata/policy-invalid"
	goldenDir   = "testdata/parse"
	head        = "version: 1\nname: t\n"
)

// TestPackageSitsAtItsDocumentedPath restores the import-path check using the
// implemented model instead of the removed placeholder (tech-stack.md §3).
func TestPackageSitsAtItsDocumentedPath(t *testing.T) {
	t.Parallel()
	if got, want := reflect.TypeFor[Document]().PkgPath(), "github.com/secruna/secruna/pkg/policy"; got != want {
		t.Fatalf("package path %q, want %q", got, want)
	}
}

func TestDiagnosticFileIsPrintable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ file, want string }{
		{"p.yaml", "p.yaml"},
		{"p\r\n\x1b.yaml", "p???.yaml"},
		{"p\u0085\u2028\u2029.yaml", "p???.yaml"},
	} {
		d := refused(t, []byte("version: 2\n"), Options{File: tc.file, Layer: LayerUser})[0]
		want := tc.want + ":1:1: POL-E003 policy language version 2 is not supported (supported: 1)"
		if got := d.String(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestVersionProbeUsesExactKey(t *testing.T) {
	t.Parallel()
	for _, input := range []string{head + "VERSION: 2\n", "name: t\nVERSION: 2\n"} {
		for _, d := range refused(t, []byte(input), Options{Layer: LayerUser}) {
			if d.Code != CodeSchema {
				t.Errorf("case-variant key diagnosed as %s, want POL-E002", d.Code)
			}
		}
	}
}

// A.2 assigns org bundle and team documents to Control, with system files
// represented separately by LayerSystem. A caller may lower either size cap.
func TestSourceSizeLimits(t *testing.T) {
	t.Parallel()
	for _, layer := range []Layer{LayerBuiltin, LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser} {
		for _, limit := range []int{0, -1, MaxFileSize, 2 * MaxFileSize, 32} {
			t.Run(fmt.Sprintf("%s/%d", layer, limit), func(t *testing.T) {
				t.Parallel()
				sizeLimit := MaxFileSize
				if layer == LayerOrg || layer == LayerTeam {
					sizeLimit = MaxControlSize
				}
				if limit > 0 && limit < sizeLimit {
					sizeLimit = limit
				}
				opt := Options{Layer: layer, MaxSize: limit}
				data := []byte(head + "#" + strings.Repeat("x", sizeLimit-len(head)-1))
				if _, err := Parse(data, opt); err != nil {
					t.Fatalf("at limit: %v", err)
				}
				data = append(data, 'x')
				// Invalid YAML proves the limit is applied before parsing.
				copy(data, "{{{")
				want := fmt.Sprintf("cannot parse: document is larger than %d bytes", sizeLimit)
				got := refused(t, data, opt)[0]
				if got.Code != CodeParse || got.Message != want {
					t.Errorf("over limit: %+v; want POL-E001 %s", got, want)
				}
			})
		}
	}
}

// A.3.1 specifies these ranges/defaults; A.9 assigns range enforcement to
// POL-E015 (the semantic validator), outside the document reader.
func TestAskRangeConstants(t *testing.T) {
	t.Parallel()
	want := []Duration{60, 240 * 60, 30 * 60, 0, 110, 90, 60, 900, 900, 300}
	got := []Duration{
		MinTimeout, MaxTimeout, DefaultTimeout, MinHold, MaxHold, DefaultHold,
		MinGrantValidity, MaxGrantValidity, DefaultGrantValidity, UnattendedGrantValidity,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCollectionTagsMatchKind(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"settings: !!seq {}\n", "rules: !!map []\n"} {
		got := first(t, head+input)
		column := strings.Index(input, "!!") + 1
		want := Diagnostic{Line: 3, Column: column, Code: CodeParse, Message: "cannot parse: value does not match its tag"}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
	// The matching explicit tags remain valid.
	mustParse(t, head+"settings: !!map {}\nrules: !!seq []\n")
}

// The YAML library resolves the non-specific tag '!' away ('! 12' becomes an
// integer, where YAML 1.2 makes it a string), so the reader refuses it.
func TestNonSpecificTagRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body         string
		line, column int
	}{
		{"owner: ! 12\n", 3, 8},
		{"owner: !<!> 12\n", 3, 8},
		{"owner: &a ! 12\n", 3, 8},
		{"owner: &a\n  ! 12\n", 3, 8},
		{"owner: ! 'x'\n", 3, 8},
		{"description: ée\nowner: ! x\n", 4, 8},
		{"tags: [é, ! x]\n", 3, 11},
	} {
		want := Diagnostic{Line: tc.line, Column: tc.column, Code: CodeParse, Message: "cannot parse: non-specific tag"}
		if got := first(t, head+tc.body); got != want {
			t.Errorf("%q: got %+v, want %+v", tc.body, got, want)
		}
	}
	// A '!' inside a value, quoted or plain, is no tag.
	mustParse(t, head+"owner: \"! x\"\ndescription: a ! b\n")
	mustParse(t, head+"owner: &a # ! c\n  x\n")
}

// The check reads the source text, so it has to agree with the YAML library
// on what ends a line, what may stand before a tag and how the text is encoded.
func TestNonSpecificTagLayouts(t *testing.T) {
	t.Parallel()

	const flow = "{version: 1, name: t, owner: ! 12}\n"
	wide := func(order binary.AppendByteOrder) string {
		b := order.AppendUint16(nil, 0xfeff)
		for _, u := range utf16.Encode([]rune(flow)) {
			b = order.AppendUint16(b, u)
		}
		return string(b)
	}

	for _, tc := range []struct {
		name, doc    string
		line, column int
	}{
		{"comment after the anchor", head + "owner: &a # c\n  # d\n\n  ! 12\n", 3, 8},
		{"carriage returns", "version: 1\rname: t\rowner: ! 12\r", 3, 8},
		{"carriage return and line feed", "version: 1\r\nname: t\r\nowner: ! 12\r\n", 3, 8},
		{"next line", "version: 1 # c" + string(rune(0x85)) + "name: t\nowner: ! 12\n", 3, 8},
		{"line separator", "version: 1 # c" + string(rune(0x2028)) + "name: t\nowner: ! 12\n", 3, 8},
		{"paragraph separator", "version: 1 # c" + string(rune(0x2029)) + "name: t\nowner: ! 12\n", 3, 8},
		{"byte order mark", string(rune(0xfeff)) + flow, 1, 30},
		{"UTF-16, little endian", wide(binary.LittleEndian), 1, 30},
		{"UTF-16, big endian", wide(binary.BigEndian), 1, 30},
	} {
		want := Diagnostic{Line: tc.line, Column: tc.column, Code: CodeParse, Message: "cannot parse: non-specific tag"}
		if got := first(t, tc.doc); got != want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, want)
		}
	}
}

// Every schema object with fixed fields must be closed before JSON struct
// decoding. Dictionary objects have typed additionalProperties, and embedded
// test args intentionally hold arbitrary JSON rather than a Go struct.
func TestSchemaStructObjectsAreClosed(t *testing.T) {
	t.Parallel()
	src, ok := schema.Source(schema.PolicyV1)
	if !ok {
		t.Fatal("no policy schema")
	}
	var root any
	if err := json.Unmarshal(src, &root); err != nil {
		t.Fatal(err)
	}
	var walk func(any, string)
	walk = func(v any, path string) {
		switch v := v.(type) {
		case map[string]any:
			if v["type"] == "object" {
				_, fields := v["properties"]
				_, dictionary := v["additionalProperties"].(map[string]any)
				freeArgs := path == "/$defs/test_action/properties/args"
				if (fields || !dictionary && !freeArgs) && v["additionalProperties"] != false {
					t.Errorf("%s must have additionalProperties: false", path)
				}
			}
			for _, key := range slices.Sorted(maps.Keys(v)) {
				walk(v[key], path+"/"+key)
			}
		case []any:
			for i, child := range v {
				walk(child, fmt.Sprintf("%s/%d", path, i))
			}
		}
	}
	walk(root, "")
	for _, input := range []string{
		head + "rules: [{id: a, when: {kind: shell}, then: blocked, THEN: auto, reason: r}]\n",
		head + "rules: [{id: a, when: {kind: shell}, then: blocked, reason: r, Reason: r}]\n",
	} {
		for _, d := range refused(t, []byte(input), Options{Layer: LayerUser}) {
			if d.Code != CodeSchema {
				t.Errorf("case-variant field: %+v; want POL-E002", d)
			}
		}
	}
}

func TestModelFailurePositions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, pointer string
		line, column        int
	}{
		{"large duration", "rules:\n  - id: a\n    when: {kind: shell}\n    reason: r\n    then:\n      ask:\n        approvers: g\n        timeout: 1099511627777\n", "/rules/0/then/ask/timeout", 10, 9},
		{"exponent duration", "rules:\n  - id: a\n    when: {kind: shell}\n    reason: r\n    then:\n      ask:\n        approvers: g\n        timeout: 1e30\n", "/rules/0/then/ask/timeout", 10, 9},
		{"registry duration", "mcp:\n  servers:\n    a:\n      tools:\n        run:\n          ask:\n            approvers: g\n            hold: 1e30\n", "/mcp/servers/a/tools/run/ask/hold", 10, 13},
		{"embedded expectation", "tests:\n  - name: a\n    action: {shell: 'echo a'}\n    expect:\n      ask:\n        approvers: g\n        grant_validity: 1e30\n", "/tests/0/expect/ask/grant_validity", 9, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := Diagnostic{
				Line: tc.line, Column: tc.column, Code: CodeSchema,
				Message: tc.pointer + ": a value is outside what this binary supports",
			}
			if got := first(t, head+tc.body); got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

func readFile(t testing.TB, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return b
}

func glob(t testing.TB, pattern string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.FromSlash(pattern))
	if err != nil {
		t.Fatal(err)
	}

	return files
}

// mustParse parses a user-layer document that must be valid.
func mustParse(t *testing.T, doc string) *Document {
	t.Helper()

	d, err := Parse([]byte(doc), Options{File: "p.yaml", Layer: LayerUser})
	if err != nil || d == nil {
		t.Fatalf("Parse = %v, %v; want a document", d, err)
	}

	return d
}

// refused parses a document that must be refused and returns its diagnostics.
func refused(t *testing.T, doc []byte, opt Options) []Diagnostic {
	t.Helper()

	d, err := Parse(doc, opt)

	var perr *Error
	if d != nil || !errors.As(err, &perr) || len(perr.Diagnostics) == 0 {
		t.Fatalf("Parse = %v, %v; want no document and an *Error with diagnostics", d, err)
	}

	return perr.Diagnostics
}

// first is the first diagnostic without its file name.
func first(t *testing.T, doc string) Diagnostic {
	t.Helper()

	return refused(t, []byte(doc), Options{Layer: LayerUser})[0]
}

// TestParseExamples: acceptance criterion 1. The specification counts twelve examples;
// the design directory holds thirteen (A.14 counts 11-user-exceptions.yaml
// too) and every one of them must parse, 08c included.
func TestParseExamples(t *testing.T) {
	t.Parallel()

	files := glob(t, examplesDir+"/*.yaml")
	if len(files) != 13 {
		t.Fatalf("found %d example policies, want 13", len(files))
	}

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			d, err := Parse(readFile(t, file), Options{File: file, Layer: LayerTeam})
			if err != nil {
				t.Fatalf("Parse = %v, want nil", err)
			}

			if d.Version != 1 || d.Name == "" || d.Layer != LayerTeam || d.File != file {
				t.Errorf("version %d, name %q, layer %q, file %q", d.Version, d.Name, d.Layer, d.File)
			}

			for i, r := range d.Rules {
				if r.ID == "" || r.Then.Decision == "" || r.Reason == "" {
					t.Errorf("rule %d is incomplete: %+v", i, r)
				}
			}
		})
	}
}

// TestParseExampleModel checks values of the model against two examples.
func TestParseExampleModel(t *testing.T) {
	t.Parallel()

	d, err := Parse(readFile(t, examplesDir+"/02-org-approvers.yaml"), Options{Layer: LayerOrg})
	if err != nil {
		t.Fatal(err)
	}

	var routed int

	for _, r := range d.Rules {
		if a := r.Then.Ask; a.Approvers != "" {
			routed++

			if r.Then.Decision != DecisionAsk || a.Timeout == nil || *a.Timeout != 1800 {
				t.Errorf("rule %s: then = %+v, want ask with a timeout of 1800 s", r.ID, r.Then)
			}
		}
	}

	if routed == 0 {
		t.Error("no rule with approvers found in 02-org-approvers.yaml")
	}

	d, err = Parse(readFile(t, examplesDir+"/04-mcp-governed.yaml"), Options{Layer: LayerOrg})
	if err != nil {
		t.Fatal(err)
	}

	gh := d.MCP.Servers["github"]
	if d.MCP.Unlisted != DecisionBlocked || gh.Default == nil || gh.Default.Decision != DecisionAsk ||
		gh.Tools["merge_pull_request"].Ask.Approvers != "leads" || gh.Tools["delete_*"].Decision != DecisionBlocked {
		t.Errorf("mcp = %+v", d.MCP)
	}

	if m := d.Rules[0].When.MCP; m == nil || !slices.Equal(m.Server, OneOrMore{"postgres-dev"}) || m.ArgMatches["sql"] == "" {
		t.Errorf("rules[0].when.mcp = %+v", m)
	}

	last := d.Tests[len(d.Tests)-1].Expect
	if last.Then != nil || last.Decision != DecisionBlocked || last.Rule != "default/mcp.unlisted" {
		t.Errorf("last test expect = %+v", last)
	}

	if e := d.Tests[2].Expect; e.Then == nil || e.Then.Ask.Approvers != "leads" {
		t.Errorf("tests[2].expect = %+v", e)
	}
}

// TestParseInvalid: acceptance criterion 2, the six malformed documents.
func TestParseInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		file         string
		code         string
		line, column int
		message      string
	}{
		{"p1-unknown-top-level-key.yaml", CodeSchema, 7, 1, "/rule: unknown key"},
		{"p2-unknown-matcher.yaml", CodeSchema, 8, 26, "/rules/0/when/programme: unknown key"},
		{"p3-wrong-type.yaml", CodeSchema, 6, 1, "/rules: wrong type"},
		{"p4-missing-version.yaml", CodeSchema, 4, 1, "(root): a required key is missing"},
		{"p5-version-2.yaml", CodeVersion, 3, 1, "policy language version 2 is not supported (supported: 1)"},
		{"p6-duplicate-key.yaml", CodeParse, 7, 1, "cannot parse: duplicate key mode"},
	}

	if n := len(glob(t, invalidDir+"/*.yaml")); n != len(tests) {
		t.Fatalf("found %d malformed documents, want %d", n, len(tests))
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			got := refused(t, readFile(t, invalidDir+"/"+tc.file), Options{File: tc.file, Layer: LayerRepo})
			want := []Diagnostic{{File: tc.file, Line: tc.line, Column: tc.column, Code: tc.code, Message: tc.message}}

			if !reflect.DeepEqual(got, want) {
				t.Errorf("diagnostics:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestVersionNotSupported: acceptance criterion 3.
func TestVersionNotSupported(t *testing.T) {
	t.Parallel()

	got := refused(t, []byte("name: t\nversion: 2\nrule: []\n"), Options{File: "v2.yaml", Layer: LayerUser})
	if len(got) != 1 {
		t.Fatalf("diagnostics = %+v, want exactly one (a version 2 document is not checked against the version 1 schema)", got)
	}

	const want = "v2.yaml:2:1: POL-E003 policy language version 2 is not supported (supported: 1)"
	if s := got[0].String(); s != want {
		t.Errorf("message = %q, want %q", s, want)
	}

	if got[0].Message != "policy language version 2 is not supported (supported: 1)" {
		t.Errorf("message = %q", got[0].Message)
	}

	// A version that is no integer is a schema violation, not a known version.
	if d := first(t, "version: one\nname: t\n"); d.Code != CodeSchema || d.Line != 1 {
		t.Errorf("version: one = %+v, want POL-E002 on line 1", d)
	}
}

// TestSizeLimit: acceptance criterion 4. The oversized documents are not
// valid YAML, so a size message proves the refusal came before the parser.
func TestSizeLimit(t *testing.T) {
	t.Parallel()

	pad := func(n int) []byte {
		return append([]byte(head+"#"), []byte(strings.Repeat("x", n-len(head)-1))...)
	}

	tests := []struct {
		name  string
		doc   []byte
		limit int
		want  string // empty: accepted
	}{
		{"file at the limit", pad(MaxFileSize), 0, ""},
		{"file one byte over", append([]byte("{{{"), make([]byte, MaxFileSize-2)...), 0, "cannot parse: document is larger than 1048576 bytes"},
		{"control at the limit", pad(MaxControlSize), MaxControlSize, ""},
		{"control one byte over", append([]byte("{{{"), make([]byte, MaxControlSize-2)...), MaxControlSize, "cannot parse: document is larger than 262144 bytes"},
		{"a caller cannot raise the limit", append([]byte("{{{"), make([]byte, MaxFileSize-2)...), 8 << 20, "cannot parse: document is larger than 1048576 bytes"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opt := Options{File: "big.yaml", Layer: LayerUser, MaxSize: tc.limit}
			if tc.want == "" {
				if _, err := Parse(tc.doc, opt); err != nil {
					t.Fatalf("Parse(%d bytes) = %v, want nil", len(tc.doc), err)
				}

				return
			}

			got := refused(t, tc.doc, opt)
			want := []Diagnostic{{File: "big.yaml", Line: 1, Column: 1, Code: CodeParse, Message: tc.want}}

			if !reflect.DeepEqual(got, want) {
				t.Errorf("diagnostics = %+v, want %+v", got, want)
			}
		})
	}
}

func TestPositions(t *testing.T) {
	t.Parallel()

	d := mustParse(t, strings.Join([]string{
		"version: 1", // line 1
		"name: t",
		"scopes:",
		"  infra: &globs [\"infra/**\", \"deploy/**\"]",
		"  ops: *globs", // line 5
		"rules:",
		"  - id: a",
		"    when: { kind: shell, mcp: { server: x } }",
		"    then: blocked",
		"    reason: r", // line 10
		"  - { id: b, when: { kind: shell }, then: ask, reason: r }",
		"",
	}, "\n"))

	tests := []struct {
		pointer      string
		line, column int
		ok           bool
	}{
		{"", 1, 1, true},
		{"/name", 2, 1, true},
		{"/scopes/infra", 4, 3, true},
		{"/scopes/infra/1", 4, 30, true},
		{"/scopes/ops", 5, 3, true},
		{"/scopes/ops/1", 4, 30, true}, // through the alias: where the value is written
		{"/rules/0", 7, 5, true},
		{"/rules/0/when/kind", 8, 13, true},
		{"/rules/0/when/mcp/server", 8, 33, true},
		{"/rules/1", 11, 5, true},
		{"/rules/1/then", 11, 37, true},
		{"/rules/0/nope", 7, 5, false}, // not found: the nearest enclosing position
		{"/rules/7", 6, 1, false},
		{"/name/x", 2, 1, false},
	}

	for _, tc := range tests {
		line, column, ok := d.Position(tc.pointer)
		if line != tc.line || column != tc.column || ok != tc.ok {
			t.Errorf("Position(%q) = %d, %d, %v; want %d, %d, %v", tc.pointer, line, column, ok, tc.line, tc.column, tc.ok)
		}
	}

	// A key that needs escaping in a JSON pointer.
	d = mustParse(t, head+"rules:\n  - id: a\n    reason: r\n    then: auto\n    when:\n      mcp:\n        arg_equals:\n          \"a~b/c\": 1\n")
	if line, column, ok := d.Position("/rules/0/when/mcp/arg_equals/a~0b~1c"); line != 10 || column != 11 || !ok {
		t.Errorf("Position of an escaped key = %d, %d, %v", line, column, ok)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	rule := "rules:\n  - id: a\n    when: { kind: shell }\n    reason: r\n    then: "

	tests := []struct {
		name         string
		doc          string
		code         string
		line, column int
		message      string
	}{
		{"duplicate key in a nested block", head + "settings:\n  allow_pause: true\n  allow_pause: false\n", CodeParse, 5, 3, "cannot parse: duplicate key allow_pause"},
		{"duplicate key in a flow mapping", head + "settings: { on_error: block, on_error: allow }\n", CodeParse, 3, 30, "cannot parse: duplicate key on_error"},
		{"duplicate key in JSON", `{"version": 1, "name": "t", "name": "u"}`, CodeParse, 1, 29, "cannot parse: duplicate key name"},
		{"duplicate key through an alias", head + "x: &k mode\nmode: observe\n*k : enforce\n", CodeParse, 5, 1, "cannot parse: duplicate key mode"},
		{"an integer key and its string form", head + "scopes: { 1: [a], \"1\": [b] }\n", CodeParse, 3, 19, "cannot parse: duplicate key 1"},
		{"custom local tag", head + "owner: !secret abc\n", CodeParse, 3, 8, "cannot parse: custom tag"},
		{"custom tag on a mapping", head + "settings: !!set { a }\n", CodeParse, 3, 11, "cannot parse: custom tag"},
		{"custom tag on a key", head + "!env owner: abc\n", CodeParse, 3, 1, "cannot parse: custom tag"},
		{"binary tag", head + "owner: !!binary aGVsbG8=\n", CodeParse, 3, 8, "cannot parse: custom tag"},
		{"timestamp tag", head + "owner: !!timestamp 2026-01-01\n", CodeParse, 3, 8, "cannot parse: custom tag"},
		{"tag that contradicts the value", head + "owner: !!int abc\n", CodeParse, 3, 8, "cannot parse: value does not match its tag"},
		{"mapping as a key", head + "? { a: b }\n: c\n", CodeParse, 3, 3, "cannot parse: mapping key is not a scalar"},
		{"syntax error", head + "rules: [\n", CodeParse, 3, 1, "cannot parse: did not find expected node content"},
		{"unknown anchor is not echoed", head + "owner: *VALUE-MARKER\n", CodeParse, 1, 1, "cannot parse: unknown anchor"},
		{"two documents", head + "---\nversion: 1\nname: u\n", CodeParse, 3, 1, "cannot parse: more than one YAML document"},
		{"empty", "", CodeParse, 1, 1, "cannot parse: the document is empty"},
		{"comment only", "# nothing\n", CodeParse, 1, 1, "cannot parse: the document is empty"},
		{"not finite", head + "settings: { allow_pause: .inf }\n", CodeParse, 3, 26, "cannot parse: number is not finite"},
		{"number too long", head + "settings: { allow_pause: " + strings.Repeat("9", 65) + " }\n", CodeParse, 3, 26, "cannot parse: number is longer than 64 characters"},
		{"root is a list", "- version: 1\n", CodeSchema, 1, 1, "(root): wrong type"},
		{"root is null", "~\n", CodeSchema, 1, 1, "(root): wrong type"},
		{"unknown decision word", head + rule + "maybe\n", CodeSchema, 7, 5, "/rules/0/then: value is not one of the allowed values"},
		{"duration unit d", head + rule + "{ ask: { approvers: a, timeout: 7d } }\n", CodeSchema, 7, 34, "/rules/0/then/ask/timeout: value does not have the required form"},
		{"option without approvers", head + rule + "{ ask: { timeout: 5m } }\n", CodeSchema, 7, 13, "/rules/0/then/ask: timeout needs approvers"},
		// A.3.1 allows a hold of 0 seconds; the published schema starts at 1.
		{"hold of zero", head + rule + "{ ask: { approvers: a, hold: 0 } }\n", CodeSchema, 7, 34, "/rules/0/then/ask/hold: does not match the schema (minimum)"},
		{"yes is a string in YAML 1.2", head + "settings: { allow_pause: yes }\n", CodeSchema, 3, 13, "/settings/allow_pause: wrong type"},
		{"merge key is an ordinary key", head + "a: &a { on_error: block }\nsettings: { <<: *a }\n", CodeSchema, 3, 1, "/a: unknown key"},
		{"duration beyond the model", head + rule + "{ ask: { approvers: a, timeout: 1e30 } }\n", CodeSchema, 7, 34, "/rules/0/then/ask/timeout: a value is outside what this binary supports"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := refused(t, []byte(tc.doc), Options{Layer: LayerUser})
			want := Diagnostic{Line: tc.line, Column: tc.column, Code: tc.code, Message: tc.message}

			// A parse error stands alone; a schema violation may come with others.
			if !slices.Contains(got, want) || (tc.code == CodeParse && len(got) != 1) {
				t.Errorf("diagnostics:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestDecisionFormDiagnostics: a decision is one of several forms, and the
// validator reports what each form refuses. Only the violations of the form
// that the document uses are listed; the others would mislead.
func TestDecisionFormDiagnostics(t *testing.T) {
	t.Parallel()

	const (
		rule   = "rules: [{ id: a, when: { kind: shell }, reason: r, then: %s }]\n"
		expect = "tests: [{ name: a, action: { shell: x }, expect: %s }]\n"
		server = "mcp: { servers: { s: { default: %s } } }\n"
	)

	for _, tc := range []struct {
		body, form string
		want       []string
	}{
		{rule, "{ ask: { timeout: 5m } }", []string{"/rules/0/then/ask: timeout needs approvers"}},
		{rule, "{ ask: { hold: 5, timeout: 5m } }", []string{"/rules/0/then/ask: hold needs approvers", "/rules/0/then/ask: timeout needs approvers"}},
		{rule, "{ ask: { approvers: a, timeout: 7d } }", []string{"/rules/0/then/ask/timeout: value does not have the required form"}},
		{rule, "{ ask: { approvers: a, timeout: 0 } }", []string{"/rules/0/then/ask/timeout: does not match the schema (minimum)"}},
		{rule, "{ ask: { approvers: a, timeout: true } }", []string{"/rules/0/then/ask/timeout: wrong type"}},
		{rule, "{ ask: { approvers: a, tiemout: 5m } }", []string{"/rules/0/then/ask/tiemout: unknown key"}},
		{rule, "{ ask: 1 }", []string{"/rules/0/then/ask: wrong type"}},
		{rule, "{ ask: {}, x: 1 }", []string{"/rules/0/then/x: unknown key"}},
		{rule, "{ auto: { y: 1 } }", []string{"/rules/0/then/auto/y: unknown key"}},
		{expect, "{ ask: { timeout: 5m } }", []string{"/tests/0/expect/ask: timeout needs approvers"}},
		{server, "{ ask: { hold: 5 } }", []string{"/mcp/servers/s/default/ask: hold needs approvers"}},
		// No single form is meant: everything the validator says is listed.
		{rule, "{ x: 1 }", []string{
			"/rules/0/then: a required key is missing", "/rules/0/then: value is not one of the allowed values", "/rules/0/then/x: unknown key",
		}},
		{rule, "{ ask: {}, auto: {} }", []string{
			"/rules/0/then: value is not one of the allowed values", "/rules/0/then/ask: unknown key", "/rules/0/then/auto: unknown key",
		}},
	} {
		var got []string
		for _, d := range refused(t, []byte(head+fmt.Sprintf(tc.body, tc.form)), Options{Layer: LayerUser}) {
			if d.Code != CodeSchema || d.Line != 3 {
				t.Errorf("%s: %+v, want POL-E002 on line 3", tc.form, d)
			}
			got = append(got, d.Message)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.form, got, tc.want)
		}
	}

	// Outside a decision, ask and auto are ordinary unknown keys.
	for _, body := range []string{"ask: {}\n", "settings: { ask: {} }\n", "mode: { ask: 1 }\n"} {
		if got := first(t, head+body); got.Code != CodeSchema || got.Line != 3 || strings.HasPrefix(got.Message, "(root)") {
			t.Errorf("%q: %+v, want a positioned POL-E002", body, got)
		}
	}
}

// TestAskOptionsNeedApprovers: every option that the schema ties to approvers
// has the message that says so.
func TestAskOptionsNeedApprovers(t *testing.T) {
	t.Parallel()

	src, _ := schema.Source(schema.PolicyV1)

	var root struct {
		Defs struct {
			AskOptions struct {
				DependentRequired map[string][]string `json:"dependentRequired"`
			} `json:"ask_options"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(src, &root); err != nil {
		t.Fatal(err)
	}

	options := root.Defs.AskOptions.DependentRequired
	if len(options) == 0 {
		t.Fatal("the schema ties no ask option to approvers")
	}

	for option, needs := range options {
		if got, want := schemaMessage(option), option+" needs approvers"; got != want || !slices.Equal(needs, []string{"approvers"}) {
			t.Errorf("%s needs %v: message %q, want %q", option, needs, got, want)
		}
	}
}

// TestCoreSchema: scalars resolve by the YAML 1.2 core schema, not by YAML
// 1.1. mcp.arg_equals accepts strings, integers and booleans, so it shows how
// each scalar resolved.
func TestCoreSchema(t *testing.T) {
	t.Parallel()

	d := mustParse(t, head+`rules:
  - id: a
    reason: r
    then: !!str blocked
    when:
      mcp:
        arg_equals: { a: yes, b: 0x10, c: 0o17, d: 1_000, e: 2026-01-01, f: True, g: "5", h: +7, i: 010, j: !!str 12, k: !!int 12, l: on, m: 3.0, n: <<, o: 0b11 }
`)

	want := map[string]any{
		"a": "yes", "b": json.Number("16"), "c": json.Number("15"), "d": "1_000", "e": "2026-01-01", "f": true, "g": "5",
		"h": json.Number("7"), "i": json.Number("10"), "j": "12", "k": json.Number("12"), "l": "on", "m": json.Number("3"),
		"n": "<<", "o": "0b11",
	}

	if got := d.Rules[0].When.MCP.ArgEquals; !reflect.DeepEqual(got, want) {
		t.Errorf("arg_equals:\n got %#v\nwant %#v", got, want)
	}

	if d.Rules[0].Then.Decision != DecisionBlocked {
		t.Errorf("then = %+v", d.Rules[0].Then)
	}
}

func TestDurations(t *testing.T) {
	t.Parallel()

	d := mustParse(t, head+`rules:
  - { id: a, when: { kind: shell }, reason: r, then: { ask: { approvers: g, timeout: 30m, hold: 90s, grant_validity: 600 } } }
  - { id: b, when: { kind: shell }, reason: r, then: { ask: { approvers: g, timeout: 2h, hold: 45, two_person: true, context: full } } }
  - { id: c, when: { kind: shell }, reason: r, then: ask }
  - { id: d, when: { kind: shell }, reason: r, then: { ask: {} } }
  - { id: e, when: { kind: shell, port: 443, scheme: [https, ssh], secrets_in_args: any }, reason: r, then: { auto: { skip_native_prompt: true } } }
  - { id: f, when: { kind: [shell, net_fetch], port: [80, 8080], secrets_in_args: [jwt] }, reason: r, then: auto, final: true, mode: enforce }
`)

	seconds := func(v int64) *Duration { d := Duration(v); return &d }

	want := []Then{
		{Decision: DecisionAsk, Ask: AskOptions{Approvers: "g", Timeout: seconds(1800), Hold: seconds(90), GrantValidity: seconds(600)}},
		{Decision: DecisionAsk, Ask: AskOptions{Approvers: "g", Timeout: seconds(7200), Hold: seconds(45), TwoPerson: true, Context: "full"}},
		{Decision: DecisionAsk},
		{Decision: DecisionAsk},
		{Decision: DecisionAuto, SkipNativePrompt: true},
		{Decision: DecisionAuto},
	}

	for i, r := range d.Rules {
		if !reflect.DeepEqual(r.Then, want[i]) {
			t.Errorf("rule %s: then = %+v, want %+v", r.ID, r.Then, want[i])
		}
	}

	e, f := d.Rules[4].When, d.Rules[5].When
	if !slices.Equal(e.Port, Ports{443}) || !slices.Equal(e.Scheme, OneOrMore{"https", "ssh"}) || !e.SecretsInArgs.Any {
		t.Errorf("rule e: when = %+v", e)
	}

	if !slices.Equal(f.Kind, OneOrMore{"shell", "net_fetch"}) || !slices.Equal(f.Port, Ports{80, 8080}) ||
		f.SecretsInArgs.Any || !slices.Equal(f.SecretsInArgs.Patterns, []string{"jwt"}) || !d.Rules[5].Final || d.Rules[5].Mode != ModeEnforce {
		t.Errorf("rule f = %+v", d.Rules[5])
	}
}

// TestJSONDocument: a policy may be written as JSON (A.2), tabs included.
func TestJSONDocument(t *testing.T) {
	t.Parallel()

	d := mustParse(t, "{\n\t\"version\": 1,\n\t\"name\": \"t\",\n\t\"mode\": \"enforce\",\n"+
		"\t\"rules\": [\n\t\t{\"id\": \"a\", \"when\": {\"kind\": \"shell\"}, \"then\": {\"ask\": {\"approvers\": \"g\", \"timeout\": 600}}, \"reason\": \"r\"}\n\t]\n}\n")

	if d.Mode != ModeEnforce || len(d.Rules) != 1 || *d.Rules[0].Then.Ask.Timeout != 600 {
		t.Errorf("document = %+v", d)
	}

	if line, column, ok := d.Position("/rules/0/then"); line != 6 || column != 42 || !ok {
		t.Errorf("Position(/rules/0/then) = %d, %d, %v", line, column, ok)
	}
}

// TestLimits: an alias bomb, a self-referencing anchor and deep nesting are
// refused with POL-E001 instead of being expanded.
func TestLimits(t *testing.T) {
	t.Parallel()

	bomb := head + "x:\n  - &a [k, k, k, k, k, k, k, k, k, k]\n"
	for c := 'b'; c <= 'k'; c++ {
		prev := string(c - 1)
		bomb += "  - &" + string(c) + " [" + strings.Repeat("*"+prev+", ", 9) + "*" + prev + "]\n"
	}

	tests := []struct{ name, doc, want string }{
		{"alias bomb", bomb, "cannot parse: document expands beyond 4194304 bytes"},
		{"anchor that contains itself", head + "x: &a [*a, *a]\n", "cannot parse: nesting is deeper than 64 levels"},
		{"deep nesting", head + "x: " + strings.Repeat("[", 80) + strings.Repeat("]", 80) + "\n", "cannot parse: nesting is deeper than 64 levels"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := first(t, tc.doc); got.Code != CodeParse || got.Message != tc.want {
				t.Errorf("first diagnostic = %+v, want POL-E001 %q", got, tc.want)
			}
		})
	}
}

// TestMessagesCarryNoValue: a message names keys, never values (SEC-4), and a
// key name is made printable and bounded.
func TestMessagesCarryNoValue(t *testing.T) {
	t.Parallel()

	const marker = "VALUE-MARKER"

	docs := []string{
		head + "mode: " + marker + "\n",
		head + "rules: " + marker + "\n",
		head + "owner: [" + marker + "]\n",
		head + "owner: !" + marker + " x\n",
		head + "owner: &a x\nmode: *" + marker + "\n",
		"version: " + marker + "\nname: t\n",
	}

	for _, doc := range docs {
		for _, d := range refused(t, []byte(doc), Options{File: "m.yaml", Layer: LayerUser}) {
			if strings.Contains(d.String(), marker) {
				t.Errorf("message echoes a value: %s", d)
			}
		}
	}

	long := first(t, head+"\"k\\e[31m"+strings.Repeat("x", 500)+"\": 1\n")
	if strings.ContainsRune(long.Message, 0x1b) || len(long.Message) > 200 || !strings.HasSuffix(long.Message, "...: unknown key") {
		t.Errorf("message with a long key = %q", long.Message)
	}
}

// TestVersionMessageIsBounded: the unsupported version is the one value that a
// message names. It is an integer of bounded length, never free text.
func TestVersionMessageIsBounded(t *testing.T) {
	t.Parallel()

	form := regexp.MustCompile(`^policy language version -?[0-9]{1,80} is not supported \(supported: 1\)$`)
	for _, version := range []string{"0", "-1", "0x10", strings.Repeat("9", maxNumberLen), "0x" + strings.Repeat("f", maxNumberLen-2)} {
		if got := first(t, "version: "+version+"\nname: t\n"); got.Code != CodeVersion || !form.MatchString(got.Message) {
			t.Errorf("version %s: %+v", version, got)
		}
	}

	if got := first(t, "version: "+strings.Repeat("9", maxNumberLen+1)+"\nname: t\n"); got.Code != CodeParse || strings.Contains(got.Message, "99") {
		t.Errorf("version over the length limit: %+v", got)
	}
}

// TestSeveralDiagnostics: every schema violation is reported, sorted by position.
func TestSeveralDiagnostics(t *testing.T) {
	t.Parallel()

	got := refused(t, []byte("zzz: 1\nname: t\nversion: 1\nmode: sometimes\n"), Options{File: "s.yaml", Layer: LayerUser})

	var lines []string
	for _, d := range got {
		lines = append(lines, d.String())
	}

	want := []string{
		"s.yaml:1:1: POL-E002 /zzz: unknown key",
		"s.yaml:4:1: POL-E002 /mode: value is not one of the allowed values",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("messages:\n got %q\nwant %q", lines, want)
	}

	var many strings.Builder

	many.WriteString(head)

	for c := 'a'; c <= 'z'; c++ {
		many.WriteString("k" + string(c) + ": 1\n")
	}

	got = refused(t, []byte(many.String()), Options{File: "s.yaml", Layer: LayerUser})
	if last := got[len(got)-1]; len(got) != 21 || last.Message != "(root): 6 more schema violations are not listed" {
		t.Errorf("%d diagnostics, last = %+v", len(got), last)
	}
}

func TestParseValidationFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		err     error
		code    string
		line    int
		message string
	}{
		{"success", nil, "", 0, ""},
		{"empty", &schema.ValidationError{}, CodeSchema, 1, "(root): document does not match the schema"},
		{"wrapped empty", fmt.Errorf("validation: %w", &schema.ValidationError{}), CodeSchema, 1, "(root): document does not match the schema"},
		{"omitted", &schema.ValidationError{Omitted: 2}, CodeSchema, 1, "(root): 2 more schema violations are not listed"},
		{"unavailable", errors.New("validator detail must not escape"), CodeParse, 1, "cannot parse: the document cannot be validated"},
		{"positioned", &schema.ValidationError{Problems: []schema.Problem{{Pointer: "/mode", Keyword: "enum"}}}, CodeSchema, 3, "/mode: value is not one of the allowed values"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			input := head
			if tt.err != nil {
				// The model accepts this string; only schema validation rejects its enum value.
				input += "mode: invalid\n"
			}

			called := false
			doc, err := parse([]byte(input), Options{File: "p.yaml", Layer: LayerUser}, func(name string, data []byte) error {
				called = true
				if name != schema.PolicyV1 || !json.Valid(data) {
					t.Fatal("validator did not receive policy JSON and the policy schema name")
				}
				return tt.err
			})
			if !called {
				t.Fatal("schema validator was not called")
			}
			if tt.err == nil {
				if doc == nil || err != nil {
					t.Fatalf("successful validation: document present = %t, error = %v", doc != nil, err)
				}
				return
			}

			var perr *Error
			if doc != nil || !errors.As(err, &perr) {
				t.Fatalf("validation failure: document present = %t, error = %v; want no document and *Error", doc != nil, err)
			}
			want := []Diagnostic{{File: "p.yaml", Line: tt.line, Column: 1, Code: tt.code, Message: tt.message}}
			if !slices.Equal(want, perr.Diagnostics) {
				t.Errorf("diagnostics = %+v; want %+v", perr.Diagnostics, want)
			}
		})
	}
}

// TestLayerComesFromTheCaller: the layer is what the caller says (A.2); a
// document cannot name its own, and a caller must name one.
func TestLayerComesFromTheCaller(t *testing.T) {
	t.Parallel()

	for _, l := range []Layer{LayerBuiltin, LayerOrg, LayerSystem, LayerTeam, LayerRepo, LayerUser} {
		d, err := Parse([]byte(head), Options{Layer: l})
		if err != nil || d.Layer != l {
			t.Errorf("layer %q: Parse = %+v, %v", l, d, err)
		}
	}

	for _, l := range []Layer{"", "admin"} {
		if d, err := Parse([]byte(head), Options{Layer: l}); d != nil || !errors.Is(err, ErrUnknownLayer) {
			t.Errorf("layer %q: Parse = %v, %v; want ErrUnknownLayer", l, d, err)
		}
	}

	if d := first(t, head+"layer: org\n"); d.Code != CodeSchema || d.Message != "/layer: unknown key" {
		t.Errorf("a document that names its layer: %+v", d)
	}
}

// TestGolden: one stored message per code (testdata/parse/<case>.yaml and .golden).
func TestGolden(t *testing.T) {
	t.Parallel()

	files := glob(t, goldenDir+"/*.yaml")
	codes := map[string]bool{}

	for _, file := range files {
		name := filepath.Base(file)
		got := refused(t, readFile(t, file), Options{File: name, Layer: LayerUser})
		want := string(readFile(t, strings.TrimSuffix(file, ".yaml")+".golden"))

		if text := (&Error{Diagnostics: got}).Error() + "\n"; text != want {
			t.Errorf("%s:\n got %q\nwant %q", name, text, want)
		}

		for _, d := range got {
			codes[d.Code] = true
		}
	}

	if !codes[CodeParse] || !codes[CodeSchema] || !codes[CodeVersion] || len(codes) != 3 {
		t.Errorf("golden files cover the codes %v, want POL-E001, POL-E002 and POL-E003", codes)
	}
}

// jsonKeys lists the json member names of a struct type.
func jsonKeys(typ reflect.Type) []string {
	var keys []string

	for i := range typ.NumField() {
		if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			keys = append(keys, name)
		}
	}

	slices.Sort(keys)

	return keys
}

// TestModelCoversSchema: every key of the schema has a field in the model and
// the model has no other field, so that no key is dropped or invented.
func TestModelCoversSchema(t *testing.T) {
	t.Parallel()

	src, ok := schema.Source(schema.PolicyV1)
	if !ok {
		t.Fatal("no policy schema")
	}

	var root any
	if err := json.Unmarshal(src, &root); err != nil {
		t.Fatal(err)
	}

	// properties returns the property names of the schema object at path.
	properties := func(path ...any) []string {
		v := root

		for _, p := range append(path, "properties") {
			switch key := p.(type) {
			case string:
				m, _ := v.(map[string]any)
				v = m[key]
			case int:
				l, _ := v.([]any)
				if key >= len(l) {
					return nil
				}

				v = l[key]
			}
		}

		m, _ := v.(map[string]any)

		return slices.Sorted(maps.Keys(m))
	}

	tests := []struct {
		model reflect.Type
		want  []string
	}{
		{reflect.TypeFor[Document](), properties()},
		{reflect.TypeFor[AppliesTo](), properties("$defs", "applies_to")},
		{reflect.TypeFor[Settings](), properties("$defs", "settings")},
		{reflect.TypeFor[Native](), properties("$defs", "native")},
		{reflect.TypeFor[Secrets](), properties("$defs", "secrets")},
		{reflect.TypeFor[CustomSecret](), properties("$defs", "secrets", "properties", "custom", "items")},
		{reflect.TypeFor[ClassifyEntry](), properties("$defs", "classify_entry")},
		{reflect.TypeFor[ClassifyScope](), properties("$defs", "classify_scope")},
		{reflect.TypeFor[ClassifyDowngrade](), properties("properties", "allow_classify_downgrade", "items")},
		{reflect.TypeFor[AskOptions](), properties("$defs", "ask_options")},
		{reflect.TypeFor[thenForm](), []string{"ask", "auto"}},
		{reflect.TypeFor[MCP](), properties("$defs", "mcp")},
		{reflect.TypeFor[MCPServer](), properties("$defs", "mcp_server")},
		{reflect.TypeFor[Defaults](), properties("$defs", "defaults")},
		{reflect.TypeFor[ShellDefaults](), properties("$defs", "defaults", "properties", "shell")},
		{reflect.TypeFor[PathDefaults](), properties("$defs", "defaults", "properties", "file_read")},
		{reflect.TypeFor[PathDefaults](), properties("$defs", "defaults", "properties", "file_write")},
		{reflect.TypeFor[When](), properties("$defs", "when")},
		{reflect.TypeFor[MCPMatcher](), properties("$defs", "when", "properties", "mcp")},
		{reflect.TypeFor[SessionMatcher](), properties("$defs", "when", "properties", "session")},
		{reflect.TypeFor[TimeMatcher](), properties("$defs", "when", "properties", "time")},
		{reflect.TypeFor[Rule](), properties("$defs", "rule")},
		{reflect.TypeFor[Unattended](), properties("$defs", "unattended")},
		{reflect.TypeFor[UnattendedMCP](), properties("$defs", "unattended", "properties", "mcp")},
		{reflect.TypeFor[Time](), properties("$defs", "time")},
		{reflect.TypeFor[Freeze](), properties("$defs", "time", "properties", "freezes", "items")},
		{reflect.TypeFor[Window](), properties("$defs", "time", "properties", "windows", "additionalProperties")},
		{reflect.TypeFor[Exception](), properties("$defs", "exception")},
		{reflect.TypeFor[Test](), properties("$defs", "test")},
		{reflect.TypeFor[TestAction](), properties("$defs", "test_action")},
		{reflect.TypeFor[Expect](), properties("$defs", "test", "properties", "expect", "oneOf", 1)},
	}

	for _, tc := range tests {
		if got := jsonKeys(tc.model); !slices.Equal(got, tc.want) || len(tc.want) == 0 {
			t.Errorf("%s: model keys %v, schema keys %v", tc.model.Name(), got, tc.want)
		}
	}
}

// FuzzParsePolicy: acceptance criterion 5. Parse never panics and never
// returns both or neither of a document and an error, and every title and
// description of an accepted document keeps to the limits of A.3.3.
// checkRunTests holds for the embedded tests of an accepted document.
func FuzzParsePolicy(f *testing.F) {
	for _, pattern := range []string{examplesDir + "/*.yaml", invalidDir + "/*.yaml", goldenDir + "/*.yaml"} {
		for _, file := range glob(f, pattern) {
			f.Add(readFile(f, file))
		}
	}

	f.Add([]byte(`{"version": 1, "name": "t", "rules": []}`))
	f.Add([]byte(head + "x: &a [*a, *a]\n"))
	f.Add([]byte(head + "owner: !!binary aGVsbG8=\n? [a]\n: b\n"))
	f.Add([]byte(head + "tests: [{name: a, action: {shell: 'echo a'}, expect: {ask: {approvers: g, timeout: 1e30}}}]\n"))

	// Small documents for the branches that the files above do not reach: the
	// forms of a decision, tags, scalar forms, line ends and encodings.
	for _, form := range []string{"{ask: {timeout: 5m}}", "{ask: {approvers: g, hold: 0}}", "{ask: {}, auto: {}}", "{auto: {y: 1}}", "!!str ask", "! ask"} {
		f.Add([]byte(head + "rules: [{id: a, when: {kind: shell}, reason: r, then: " + form + "}]\n"))
	}

	for _, body := range []string{
		"owner: &a # c\n  ! 12\n", "owner: ! |\n  x\n", "settings: !!seq {}\n", "rules: !!map []\n",
		"scopes: {a: &g [x], b: *g}\n", "mode: 0x10\n", "mode: -.inf\n", "mode: 0o17\n", "\"a~b/c\": 1e400\n", "---\n",
	} {
		f.Add([]byte(head + body))
	}

	// Rule names at and over their limits, with a refused code point, and in a block scalar.
	for _, names := range []string{
		`title: "` + strings.Repeat("é", 80) + `", description: "` + strings.Repeat("d", 400) + `"`,
		`title: "` + strings.Repeat("é", 81) + `"`, `description: "` + strings.Repeat("d", 401) + `"`,
		`title: "a\u202Eb"`, `description: "a\nb"`, `title: ""`, `title: 42`,
	} {
		item := "rules: [{id: a, when: {kind: shell}, reason: r, then: ask, " + names + "}]\n"
		f.Add([]byte(head + item))
		f.Add([]byte(head + "unattended: {" + strings.TrimSuffix(item, "\n") + "}\n"))
	}

	f.Add([]byte(head + "rules:\n  - id: a\n    title: >\n      b\n      c\n    when: {kind: shell}\n    then: ask\n    reason: r\n"))
	f.Add([]byte("version: 1\rname: ! t\r"))
	f.Add([]byte("\xff\xfe[\x00!\x00 \x001\x00]\x00"))

	for _, text := range runTestsSeeds() {
		f.Add([]byte(text))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data, Options{File: "fuzz\r\n\x1b.yaml", Layer: LayerRepo})
		if err == nil {
			if d == nil || d.Version != 1 || d.Name == "" || d.Layer != LayerRepo {
				t.Fatalf("accepted without a valid document: %+v", d)
			}

			named := d.Rules
			if d.Unattended != nil {
				named = slices.Concat(named, d.Unattended.Rules)
			}

			for _, r := range named {
				if p := cmp.Or(nameProblem(r.Title, 80), nameProblem(r.Description, 400)); p != "" {
					t.Fatalf("accepted rule %q with a name that %s", r.ID, p)
				}
			}

			checkRunTests(t, d)

			return
		}

		var perr *Error
		if d != nil || !errors.As(err, &perr) || len(perr.Diagnostics) == 0 {
			t.Fatalf("Parse = %v, %v; want no document and diagnostics", d, err)
		}

		for _, diag := range perr.Diagnostics {
			known := diag.Code == CodeParse || diag.Code == CodeSchema || diag.Code == CodeVersion
			if !known || diag.Line < 1 || diag.Column < 1 || diag.Message == "" ||
				strings.IndexFunc(diag.String(), func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
				t.Fatalf("malformed diagnostic %+v", diag)
			}
		}
	})
}
