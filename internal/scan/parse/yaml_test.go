// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

const yamlBombDir = "../../../testdata/fixtures/parse-bombs/yaml"

func parseYAMLOK(t *testing.T, src string) (*YAMLDoc, []Diagnostic) {
	t.Helper()
	doc, diags := YAML(context.Background(), Input{Path: "w.yml", Data: []byte(src)})
	if doc == nil {
		t.Fatalf("YAML(%q) = nil, %+v", src, diags)
	}
	return doc, diags
}

func lookupYAML(t *testing.T, doc *YAMLDoc, pointer string) *YAMLValue {
	t.Helper()
	v, ok := doc.Lookup(pointer)
	if !ok {
		t.Fatalf("Lookup(%q) not found", pointer)
	}
	return v
}

func memberNames(v *YAMLValue) []string {
	names := make([]string, 0, len(v.Members))
	for _, m := range v.Members {
		names = append(names, m.Name)
	}
	return names
}

func memberOf(t *testing.T, v *YAMLValue, name string) YAMLMember {
	t.Helper()
	for _, m := range v.Members {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("member %q not in %v", name, memberNames(v))
	return YAMLMember{}
}

// TestYAMLOnIsStringKey: YAML 1.2, so on, yes and off stay strings (rule 3);
// non-string keys keep their scalar text.
func TestYAMLOnIsStringKey(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "on:\n  push:\n    branches: [main]\ntrue: 1\n1: one\n~: x\nflag: yes\nb: true\nn: 3\n")
	if len(diags) != 0 {
		t.Errorf("diagnostics = %+v, want none", diags)
	}
	if got, want := memberNames(doc.Root), []string{"on", "true", "1", "~", "flag", "b", "n"}; !reflect.DeepEqual(got, want) {
		t.Errorf("keys = %q, want %q", got, want)
	}
	if v := lookupYAML(t, doc, "/on"); v.Kind != YAMLMap {
		t.Errorf("/on kind = %v, want mapping", v.Kind)
	}
	if v := lookupYAML(t, doc, "/on/push/branches/0"); v.Kind != YAMLString || v.Text != "main" {
		t.Errorf("/on/push/branches/0 = %v %q, want string main", v.Kind, v.Text)
	}
	kinds := map[string]YAMLKind{"/flag": YAMLString, "/b": YAMLBool, "/n": YAMLInt, "/1": YAMLString, "/~0": YAMLString}
	for p, want := range kinds {
		if v := lookupYAML(t, doc, p); v.Kind != want {
			t.Errorf("%s kind = %v, want %v", p, v.Kind, want)
		}
	}
}

func TestYAMLPointerEscapingAndMisses(t *testing.T) {
	t.Parallel()
	doc, _ := parseYAMLOK(t, "a/b: 1\n\"~x\": 2\nlist: [a, b]\n")
	if v := lookupYAML(t, doc, "/a~1b"); v.Text != "1" {
		t.Errorf("/a~1b = %q, want 1", v.Text)
	}
	if v := lookupYAML(t, doc, "/~0x"); v.Text != "2" {
		t.Errorf("/~0x = %q, want 2", v.Text)
	}
	if v := lookupYAML(t, doc, ""); v != doc.Root {
		t.Errorf("empty pointer is not the root")
	}
	for _, p := range []string{"/missing", "/list/2", "/list/-1", "/list/01", "/list/x", "a", "/a~1b/c", "/~2"} {
		if _, ok := doc.Lookup(p); ok {
			t.Errorf("Lookup(%q) found a value", p)
		}
	}
}

// TestYAMLAliases: an alias yields a copy of the anchored value at the
// anchor's source position.
func TestYAMLAliases(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "x: &v hello\nlist: [*v, &w {k: 1}, *w]\n")
	if len(diags) != 0 {
		t.Errorf("diagnostics = %+v, want none", diags)
	}
	anchored := lookupYAML(t, doc, "/x")
	v := lookupYAML(t, doc, "/list/0")
	if v.Text != "hello" || v.Pos != anchored.Pos || v.Pos.Line != 1 || v == anchored {
		t.Errorf("/list/0 = %q at %+v, want a copy of hello at %+v", v.Text, v.Pos, anchored.Pos)
	}
	if v := lookupYAML(t, doc, "/list/2/k"); v.Text != "1" || v.Pos != (YAMLPos{Line: 2, Column: 19}) {
		t.Errorf("/list/2/k = %q at %+v, want 1 at 2:19", v.Text, v.Pos)
	}
}

// TestYAMLMergeKeyPositions: keys and values that come from a merged mapping
// point at the lines where they are written (criterion 4); explicit keys win.
func TestYAMLMergeKeyPositions(t *testing.T) {
	t.Parallel()
	src := "base: &base\n  shell: bash\n  timeout: 5\njob:\n  <<: *base\n  timeout: 10\n  name: build\n"
	doc, diags := parseYAMLOK(t, src)
	if len(diags) != 0 {
		t.Errorf("diagnostics = %+v, want none", diags)
	}
	job := lookupYAML(t, doc, "/job")
	if got, want := memberNames(job), []string{"shell", "timeout", "name"}; !reflect.DeepEqual(got, want) {
		t.Errorf("job keys = %q, want %q", got, want)
	}
	shell := memberOf(t, job, "shell")
	if shell.KeyPos != (YAMLPos{Line: 2, Column: 3}) || shell.Value.Pos != (YAMLPos{Line: 2, Column: 10}) || shell.Value.Text != "bash" {
		t.Errorf("merged shell = key %+v value %q at %+v, want key 2:3 value bash at 2:10", shell.KeyPos, shell.Value.Text, shell.Value.Pos)
	}
	timeout := memberOf(t, job, "timeout")
	if timeout.KeyPos != (YAMLPos{Line: 6, Column: 3}) || timeout.Value.Text != "10" || timeout.Value.Pos != (YAMLPos{Line: 6, Column: 12}) {
		t.Errorf("timeout = key %+v value %q at %+v, want key 6:3 value 10 at 6:12", timeout.KeyPos, timeout.Value.Text, timeout.Value.Pos)
	}
}

// TestYAMLMergeSequence: in <<: [*a, *b] the earlier mapping wins.
func TestYAMLMergeSequence(t *testing.T) {
	t.Parallel()
	doc, _ := parseYAMLOK(t, "a: &a {x: 1, y: 1}\nb: &b {y: 2, z: 2}\nc:\n  <<: [*a, *b]\n  z: 3\n")
	c := lookupYAML(t, doc, "/c")
	if got, want := memberNames(c), []string{"x", "y", "z"}; !reflect.DeepEqual(got, want) {
		t.Errorf("c keys = %q, want %q", got, want)
	}
	y := memberOf(t, c, "y")
	if y.Value.Text != "1" || y.KeyPos != (YAMLPos{Line: 1, Column: 14}) || y.Value.Pos != (YAMLPos{Line: 1, Column: 17}) {
		t.Errorf("/c/y = %q key %+v value %+v, want 1 key 1:14 value 1:17", y.Value.Text, y.KeyPos, y.Value.Pos)
	}
	if v := lookupYAML(t, doc, "/c/z"); v.Text != "3" || v.Pos.Line != 5 {
		t.Errorf("/c/z = %q at %+v, want 3 at line 5", v.Text, v.Pos)
	}
}

// TestYAMLMergeKeyForms: a key is the merge key when its node has the merge
// tag, also when it is quoted and tagged or reached through an alias; a string
// << is an ordinary key.
func TestYAMLMergeKeyForms(t *testing.T) {
	t.Parallel()
	const base = "base: &b {x: 1}\n"
	cases := []struct {
		name, src string
		want      []string
	}{
		{"plain", base + "c:\n  <<: *b\n  z: 2\n", []string{"x", "z"}},
		{"tagged and quoted", base + "c:\n  !!merge \"<<\": *b\n  z: 2\n", []string{"x", "z"}},
		{"alias of a merge key", base + "k: &m <<\nc:\n  *m : *b\n  z: 2\n", []string{"x", "z"}},
		{"quoted", base + "c:\n  \"<<\": *b\n  z: 2\n", []string{"<<", "z"}},
		{"alias of a string", base + "k: &m \"<<\"\nc:\n  *m : *b\n  z: 2\n", []string{"<<", "z"}},
	}
	for _, c := range cases {
		doc, diags := parseYAMLOK(t, c.src)
		if len(diags) != 0 {
			t.Errorf("%s: diagnostics = %+v, want none", c.name, diags)
		}
		if got := memberNames(lookupYAML(t, doc, "/c")); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: keys = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestYAMLMultiDocument(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "a: 1\n---\nb: 2\n")
	if _, ok := doc.Lookup("/b"); ok {
		t.Errorf("the second document was used")
	}
	if v := lookupYAML(t, doc, "/a"); v.Text != "1" {
		t.Errorf("/a = %q, want 1", v.Text)
	}
	if len(diags) != 1 || diags[0].Code != CodeYAMLMultiDocument || diags[0].Class != ClassWarning || diags[0].Line != 2 {
		t.Fatalf("diagnostics = %+v, want one yaml_multi_document warning at line 2", diags)
	}
	_, diags = parseYAMLOK(t, "---\na: 1\n...\n")
	if len(diags) != 0 {
		t.Errorf("single document with markers: diagnostics = %+v, want none", diags)
	}
}

// TestYAMLMultiDocumentPosition: the warning points at the line where the
// second document begins, also when that document does not parse, which the
// message then says.
func TestYAMLMultiDocumentPosition(t *testing.T) {
	t.Parallel()
	const broken = "does not parse"
	cases := []struct {
		name, src string
		line      int
		broken    bool
	}{
		{"whole", "a: 1\n---\nb: 2\n", 2, false},
		{"empty first document", "---\n---\nb: 2\n", 2, false},
		{"error on a later line", "a: 1\n---\nc: 1\nb: [secret-value\n", 2, true},
		{"error without a line", "a: 1\n---\nb: *secret-value\n", 2, true},
		{"error on the marker line", "a: 1\n--- ]\n", 2, true},
		{"explicit first document", "# c\n\n---\na: 1\n---\n]\n", 5, true},
		{"content on the first marker line", "--- {a: 1}\n---\n]\n", 2, true},
		{"marker inside a comment and a longer word", "a: ---x\n# ---\n---x: 1\n---\n]\n", 4, true},
		{"CRLF", "a: 1\r\n---\r\nb: [\r\n", 2, true},
		{"CR", "a: 1\r---\rb: [\r", 2, true},
		{"after an end marker", "a: 1\n...\n# c\n\n]\n", 5, true},
	}
	for _, c := range cases {
		doc, diags := parseYAMLOK(t, c.src)
		if doc.Root == nil {
			t.Errorf("%s: the first document has no root", c.name)
		}
		if len(diags) != 1 || diags[0].Code != CodeYAMLMultiDocument || diags[0].Line != c.line {
			t.Errorf("%s: diagnostics = %+v, want one yaml_multi_document at line %d", c.name, diags, c.line)
			continue
		}
		if m := diags[0].Message; strings.Contains(m, broken) != c.broken || strings.Contains(m, "secret-value") {
			t.Errorf("%s: message = %q, want %q in it: %v, and no input", c.name, m, broken, c.broken)
		}
	}
}

// TestYAMLTrailingContentIsNoDocument: text after the root of the first
// document that no document marker introduces makes the file malformed. It is a
// parse_error without a tree, not a second document.
func TestYAMLTrailingContentIsNoDocument(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src string
		line      int
	}{
		{"mapping", "{on: push}\njobs: {}\n", 2},
		{"bracket", "{on: push}\n\n}\n", 3},
		{"same line", "{on: push} }\n", 1},
		{"scanner error", "{on: push}\n'x\n", 2},
		{"before a second document", "{on: push}\n}\n---\nb: 1\n", 2},
		{"before a broken document", "{on: push}\n}\n---\n]\n", 2},
		{"explicit document", "---\n[a]\nb: 2\n", 3},
	}
	for _, c := range cases {
		doc, diags := YAML(context.Background(), Input{Path: "w.yml", Data: []byte(c.src)})
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseError || diags[0].Line != c.line {
			t.Errorf("%s: YAML = %v, %+v; want nil and one parse_error at line %d", c.name, doc, diags, c.line)
		}
	}
}

// TestYAMLRepeatedMergeKey: a mapping with more than one merge key merges them
// all, the earlier value of a key wins, and duplicate_key says so at the
// mapping's pointer.
func TestYAMLRepeatedMergeKey(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "a: &a {x: 1}\nb: &b {x: 2, y: 2}\nc: &c\n  <<: *a\n  <<: *b\nd: *c\n")
	c := lookupYAML(t, doc, "/c")
	if got, want := memberNames(c), []string{"x", "y"}; !reflect.DeepEqual(got, want) {
		t.Errorf("c keys = %q, want %q", got, want)
	}
	if v := lookupYAML(t, doc, "/c/x"); v.Text != "1" {
		t.Errorf("/c/x = %q, want the earlier value 1", v.Text)
	}
	if len(diags) != 1 || diags[0].Code != CodeDuplicateKey || diags[0].Line != 5 || diags[0].Key != "/c" ||
		!strings.Contains(diags[0].Message, "first at line 4 column 3, again at line 5 column 3;") ||
		strings.Contains(diags[0].Message, "the last is used") {
		t.Errorf("diagnostics = %+v, want one duplicate_key at line 5 key /c that names both positions", diags)
	}
}

// TestYAMLMergeValuePointer: the members of a merge value belong to the mapping
// that merges it, so a diagnostic inside the value has a pointer that resolves.
func TestYAMLMergeValuePointer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, src, key string }{
		{"mapping", "c:\n  <<: {a: 1, a: 2}\n", "/c/a"},
		{"sequence", "c:\n  <<: [{b: 1}, {a: 1, a: 2}]\n", "/c/a"},
		{"sequence inside the merged mapping", "c:\n  <<: {l: [0, {a: 1, a: 2}]}\n", "/c/l/1/a"},
		{"nested", "c:\n  <<: {<<: [{a: 1, a: 2}]}\n", "/c/a"},
		{"after a merge", "c:\n  <<: [{b: 1}]\n  l: [{a: 1, a: 2}]\n", "/c/l/0/a"},
		{"string key", "c:\n  \"<<\": {a: 1, a: 2}\n", "/c/<</a"},
	} {
		doc, diags := parseYAMLOK(t, c.src)
		if len(diags) != 1 || diags[0].Code != CodeDuplicateKey || diags[0].Key != c.key {
			t.Errorf("%s: diagnostics = %+v, want one duplicate_key with key %s", c.name, diags, c.key)
			continue
		}
		if v := lookupYAML(t, doc, diags[0].Key); v.Text != "2" {
			t.Errorf("%s: %s = %q, want 2", c.name, c.key, v.Text)
		}
	}
}

func TestYAMLDuplicateKeyLastWins(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "a: 1\na: 2\n")
	if v := lookupYAML(t, doc, "/a"); v.Text != "2" {
		t.Errorf("/a = %q, want the last value 2", v.Text)
	}
	if len(doc.Root.Members) != 1 {
		t.Errorf("members = %v, want one", memberNames(doc.Root))
	}
	if len(diags) != 1 || diags[0].Code != CodeDuplicateKey || diags[0].Line != 2 || diags[0].Key != "/a" {
		t.Errorf("diagnostics = %+v, want one duplicate_key at line 2 key /a", diags)
	}
}

// TestYAMLDuplicateKeyNamesBothPositions: the message carries the position of
// the first key and of the repeated one, as for JSON; a key written as an
// alias counts where the alias is written.
func TestYAMLDuplicateKeyNamesBothPositions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src string
		want      []string
	}{
		{"twice", "a: 1\nb: 2\na: 3\n", []string{"first at line 1 column 1, again at line 3 column 1;"}},
		{"three times", "m:\n  a: 1\n  a: 2\n  a: 3\n", []string{
			"first at line 2 column 3, again at line 3 column 3;",
			"first at line 2 column 3, again at line 4 column 3;",
		}},
		{"alias key", "x: &k a\nm:\n  *k : 1\n  a: 2\n", []string{"first at line 3 column 3, again at line 4 column 3;"}},
	}
	for _, c := range cases {
		_, diags := parseYAMLOK(t, c.src)
		if len(diags) != len(c.want) {
			t.Errorf("%s: diagnostics = %+v, want %d", c.name, diags, len(c.want))
			continue
		}
		for i, d := range diags {
			if d.Code != CodeDuplicateKey || !strings.Contains(d.Message, c.want[i]) {
				t.Errorf("%s: diagnostic %d = %s %q, want duplicate_key with %q", c.name, i, d.Code, d.Message, c.want[i])
			}
		}
	}
}

// TestYAMLDuplicateKeyInAliasedMapping: a duplicate key written once is
// reported once, at the anchored mapping's own pointer, however often an
// alias or a merge key expands that mapping.
func TestYAMLDuplicateKeyInAliasedMapping(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "base: &b {a: 1, a: 2}\nx: *b\ny: *b\nz:\n  <<: *b\n")
	if v := lookupYAML(t, doc, "/y/a"); v.Text != "2" {
		t.Errorf("/y/a = %q, want the last value 2", v.Text)
	}
	if len(diags) != 1 || diags[0].Code != CodeDuplicateKey || diags[0].Line != 1 || diags[0].Column != 17 || diags[0].Key != "/base/a" {
		t.Errorf("diagnostics = %+v, want one duplicate_key at 1:17 key /base/a", diags)
	}
}

// TestYAMLRefusals: rejected input yields no tree and one error diagnostic,
// never an empty "clean" document.
func TestYAMLRefusals(t *testing.T) {
	t.Parallel()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		ctx  context.Context
		src  string
		code Code
		line int
	}{
		{"syntax", context.Background(), "a: [1, 2\nb: 'secret-value\n", CodeParseError, 2},
		// Library errors that quote or follow the input. The library names no
		// line for an unknown anchor, wherever it is.
		{"unknown anchor", context.Background(), "a: *secret-value\n", CodeParseError, 0},
		{"unknown anchor on line 2", context.Background(), "a: 1\nb: *secret-value\n", CodeParseError, 0},
		{"unclosed flow", context.Background(), "[secret-value\n", CodeParseError, 1},
		{"tag handle", context.Background(), "a: !secret-value!x y\n", CodeParseError, 1},
		{"escape", context.Background(), "a: \"secret-value\\q\"\n", CodeParseError, 1},
		{"escape after BOM", context.Background(), "\xEF\xBB\xBFa: \"secret-value\\q\"\n", CodeParseError, 1},
		{"escape on line 2", context.Background(), "a: 1\nb: \"secret-value\\q\"\n", CodeParseError, 2},
		{"block header", context.Background(), "a: |secret-value\n  x\n", CodeParseError, 1},
		{"tab indent", context.Background(), "a:\n\tsecret-value: 1\n", CodeParseError, 2},
		{"nested value", context.Background(), "key: secret-value\n  bad: x\n", CodeParseError, 2},
		{"complex key", context.Background(), "? [a]\n: b\n", CodeParseError, 1},
		{"merge of a scalar", context.Background(), "a:\n  <<: 1\n", CodeParseError, 2},
		{"timeout", cancelled, "a: 1\n", CodeParseTimeout, 0},
		{"too large", context.Background(), strings.Repeat("#", MaxFileBytes+1), CodeFileTooLarge, 0},
	}
	for _, c := range cases {
		doc, diags := YAML(c.ctx, Input{Path: "w.yml", Data: []byte(c.src)})
		if doc != nil || len(diags) != 1 || diags[0].Code != c.code || diags[0].Class == ClassInfo || diags[0].Line != c.line {
			t.Errorf("%s: YAML = %v, %+v; want nil and one %s at line %d", c.name, doc, diags, c.code, c.line)
			continue
		}
		if strings.Contains(diags[0].Message, "secret-value") {
			t.Errorf("%s: message echoes the input: %q", c.name, diags[0].Message)
		}
	}
}

func TestYAMLEmptyAndBOM(t *testing.T) {
	t.Parallel()
	doc, diags := parseYAMLOK(t, "")
	if doc.Root != nil || len(diags) != 0 {
		t.Errorf("empty file = %+v, %+v; want no root and no diagnostics", doc.Root, diags)
	}
	doc, _ = parseYAMLOK(t, "\xEF\xBB\xBFk: é\n")
	if v := lookupYAML(t, doc, "/k"); v.Pos != (YAMLPos{Line: 1, Column: 4}) {
		t.Errorf("/k at %+v, want 1:4 after the BOM is removed", v.Pos)
	}
}

// TestYAMLWithoutDocumentIsNotAssessed: a file without a document has no root
// and no diagnostic of its own, so the workflow model must turn it into a
// parse_error and an Unparsed record, never into a workflow without findings.
func TestYAMLWithoutDocumentIsNotAssessed(t *testing.T) {
	t.Parallel()
	u := UnitInput{ID: "local/acme"}
	for _, src := range []string{"", "\n\n", "# only a comment\n", "\xEF\xBB\xBF"} {
		doc, diags := parseYAMLOK(t, src)
		if doc.Root != nil || len(diags) != 0 {
			t.Errorf("YAML(%q) = root %+v, %+v; want no root and no diagnostics", src, doc.Root, diags)
		}
		f := FileInput{Path: ".github/workflows/w.yml", Data: []byte(src)}
		for name, p := range map[string]Produced{
			"ModelWorkflow":      ModelWorkflow(context.Background(), u, f, GHAConfig{}),
			"ModelWorkflowSteps": ModelWorkflowSteps(context.Background(), u, f, StepInput{}),
		} {
			if len(p.Nodes) != 0 || len(p.Unparsed) != 1 || len(p.Diagnostics) != 1 || p.Diagnostics[0].Code != CodeParseError {
				t.Errorf("%s(%q) = %+v; want no node, one Unparsed record and one parse_error", name, src, p)
			}
		}
	}
}

// TestYAMLColumnsCountCodePoints: §3.1 columns count Unicode code points, so a
// two-byte é before a node moves it by one column, not two.
func TestYAMLColumnsCountCodePoints(t *testing.T) {
	t.Parallel()
	doc, _ := parseYAMLOK(t, "é: x\nb: [é, ü, z]\n")
	k := memberOf(t, doc.Root, "é")
	if k.KeyPos != (YAMLPos{Line: 1, Column: 1}) || k.Value.Pos != (YAMLPos{Line: 1, Column: 4}) {
		t.Errorf("é = key %+v value %+v, want key 1:1 value 1:4", k.KeyPos, k.Value.Pos)
	}
	if v := lookupYAML(t, doc, "/b/2"); v.Pos != (YAMLPos{Line: 2, Column: 11}) {
		t.Errorf("/b/2 at %+v, want 2:11", v.Pos)
	}
}

// errCountCtx is a context whose Err reports cancellation from its
// cancelAt-th call on (never when cancelAt is 0), and counts the calls.
type errCountCtx struct {
	context.Context
	calls, cancelAt int
}

func (c *errCountCtx) Err() error {
	c.calls++
	if c.cancelAt > 0 && c.calls >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

// TestYAMLBuilderTimeout: the tree builder itself checks the parse budget.
// The context expires at its last check, which comes from the builder after
// the pre-scan passed; the builder reports the node it stopped at, whereas a
// pre-scan timeout carries no line.
func TestYAMLBuilderTimeout(t *testing.T) {
	t.Parallel()
	src := []byte("a: [" + strings.Repeat("x, ", 2*yamlCheckNodes) + "x]\n")
	count := &errCountCtx{Context: context.Background()}
	if doc, diags := YAML(count, Input{Path: "w.yml", Data: src}); doc == nil {
		t.Fatalf("YAML without a deadline = nil, %+v", diags)
	}
	ctx := &errCountCtx{Context: context.Background(), cancelAt: count.calls}
	doc, diags := YAML(ctx, Input{Path: "w.yml", Data: src})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout || diags[0].Line != 1 || diags[0].Column == 0 {
		t.Errorf("YAML = %v, %+v; want nil and one parse_timeout at a node of line 1", doc, diags)
	}
}

// TestYAMLDecodeTimeout: the budget also stops the library while it reads the
// first document, or a later one. The builder has too few nodes here to check
// the context, so only the decode can notice that it ended.
func TestYAMLDecodeTimeout(t *testing.T) {
	t.Parallel()
	comments := strings.Repeat("# comment\n", 4*budgetCheckBytes/10)
	for name, src := range map[string]string{
		"comments":        "a: 1\n" + comments + "b: 2\n",
		"scalar":          "a: '" + strings.Repeat("x ", 2*budgetCheckBytes) + "'\n",
		"second document": "a: 1\n---\n" + comments + "b: 2\n",
	} {
		in := Input{Path: "w.yml", Data: []byte(src), Syntax: SyntaxYAML}
		pre := &errCountCtx{Context: context.Background()}
		if d, ok := Prescan(pre, in); !ok {
			t.Fatalf("%s: Prescan = %+v", name, d)
		}
		whole := &errCountCtx{Context: context.Background()}
		if doc, diags := YAML(whole, in); doc == nil {
			t.Fatalf("%s: YAML without a deadline = nil, %+v", name, diags)
		}
		if whole.calls < pre.calls+4 {
			t.Errorf("%s: the decode checked the context %d times, want at least 4", name, whole.calls-pre.calls)
		}
		ctx := &errCountCtx{Context: context.Background(), cancelAt: pre.calls + 3}
		doc, diags := YAML(ctx, in)
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
			t.Errorf("%s: YAML = %v, %+v; want nil and one parse_timeout", name, doc, diags)
		}
	}
}

// TestYAMLSecondDocumentTimeout: the budget also stops the check that the first
// document ends where a broken second one begins; that check reads last.
func TestYAMLSecondDocumentTimeout(t *testing.T) {
	t.Parallel()
	in := Input{Path: "w.yml", Data: []byte("a: 1\n---\n]\n")}
	count := &errCountCtx{Context: context.Background()}
	if doc, diags := YAML(count, in); doc == nil {
		t.Fatalf("YAML without a deadline = nil, %+v", diags)
	}
	doc, diags := YAML(&errCountCtx{Context: context.Background(), cancelAt: count.calls}, in)
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("YAML = %v, %+v; want nil and one parse_timeout", doc, diags)
	}
}

// TestYAMLMemberLimit: a mapping has at most MaxObjectMembers keys, counted as
// written, so that repeated keys count, and again after its merge keys are
// resolved.
func TestYAMLMemberLimit(t *testing.T) {
	t.Parallel()
	keys := func(prefix string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  %s%d: 1\n", prefix, i)
		}
		return b.String()
	}
	half := MaxObjectMembers / 2
	merged := func(extra int) string {
		return "a: &a\n" + keys("a", half) + "b:\n  <<: *a\n" + keys("b", half+extra)
	}
	for name, src := range map[string]string{
		"written": "a:\n" + keys("k", MaxObjectMembers),
		"merged":  merged(0),
	} {
		doc, diags := parseYAMLOK(t, src)
		if len(diags) != 0 {
			t.Errorf("%s: diagnostics at the limit = %+v, want none", name, diags)
		}
		if v := doc.Root.Members[len(doc.Root.Members)-1].Value; len(v.Members) != MaxObjectMembers {
			t.Errorf("%s: %d members, want %d", name, len(v.Members), MaxObjectMembers)
		}
	}
	cases := []struct {
		name, src, key string
		line           int
	}{
		{"written", "a:\n" + keys("k", MaxObjectMembers+1), "/a", MaxObjectMembers + 2},
		{"repeated", "a:\n" + strings.Repeat("  k: 1\n", MaxObjectMembers+1), "/a", MaxObjectMembers + 2},
		{"merged", merged(1), "/b", half + 3},
	}
	for _, c := range cases {
		doc, diags := YAML(context.Background(), Input{Path: "w.yml", Data: []byte(c.src)})
		if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded || diags[0].Limit != LimitMembers ||
			diags[0].Key != c.key || diags[0].Line != c.line {
			t.Errorf("%s: tree %v, %d diagnostics, first %+v; want no tree and one limit members at line %d key %s",
				c.name, doc != nil, len(diags), diags[:min(1, len(diags))], c.line, c.key)
		}
	}
}

// TestYAMLElementLimit: a sequence longer than MaxArrayElements is refused; the
// node limit, which counts the sequence itself too, is what reports it.
func TestYAMLElementLimit(t *testing.T) {
	t.Parallel()
	src := "[" + strings.Repeat("1,", MaxArrayElements) + "1]"
	doc, diags := YAML(context.Background(), Input{Path: "w.yml", Data: []byte(src)})
	if doc != nil || len(diags) != 1 || diags[0].Limit != LimitYAMLNodes {
		t.Errorf("tree %v, %+v; want no tree and limit yaml_nodes", doc != nil, diags)
	}
}

// TestYAMLNodePropertyPosition: an anchor and a tag are part of the node, so
// the value begins at them, also when its text is on a later line.
func TestYAMLNodePropertyPosition(t *testing.T) {
	t.Parallel()
	doc, _ := parseYAMLOK(t, "a: &x one\nb: !!str 2\nc: &y\n  three\nd: *x\n")
	for p, want := range map[string]YAMLPos{"/a": {1, 4}, "/b": {2, 4}, "/c": {3, 4}, "/d": {1, 4}} {
		if v := lookupYAML(t, doc, p); v.Pos != want {
			t.Errorf("%s at %+v, want %+v", p, v.Pos, want)
		}
	}
}

func TestYAMLKindString(t *testing.T) {
	t.Parallel()
	for k, want := range map[YAMLKind]string{
		YAMLMap: "map", YAMLSeq: "seq", YAMLString: "string", YAMLInt: "int", YAMLFloat: "float",
		YAMLBool: "bool", YAMLNull: "null", YAMLOther: "other", 0: "unknown", 99: "unknown",
	} {
		if got := fmt.Sprint(k); got != want {
			t.Errorf("YAMLKind(%d) = %q, want %q", uint8(k), got, want)
		}
	}
}

func readYAMLBombs(t testing.TB) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(yamlBombDir, "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no bomb fixtures: %v", err)
	}
	files := make(map[string][]byte, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(p)] = data
	}
	return files
}

// TestYAMLParseBombsGolden: every bomb fixture ends in the limit diagnostic
// of expected.json and never yields a tree. The context has no deadline, so
// that the count limits and not the real clock stop each bomb and the result
// does not depend on the load of the machine. Not parallel either: the
// allocation-heavy parallel tests of this package must not share its run.
func TestYAMLParseBombsGolden(t *testing.T) {
	got := map[string][]Diagnostic{}
	for name, data := range readYAMLBombs(t) {
		doc, diags := YAML(context.Background(), Input{Path: name, Data: data})
		if doc != nil {
			t.Errorf("%s: a bomb yielded a tree", name)
		}
		got[name] = diags
	}
	out, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(yamlBombDir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(out), bytes.TrimSpace(want)) {
		t.Errorf("bomb diagnostics differ from expected.json:\n%s", out)
	}
}

// TestYAMLBillionLaughsStopsEarly: criterion 2. The parse budget of one
// second must not be what stops it, and it allocates less than 50 MiB in
// total, which bounds the heap it can reach. Not parallel, so that the
// allocation counter sees this parse only.
func TestYAMLBillionLaughsStopsEarly(t *testing.T) {
	data := readYAMLBombs(t)["billion-laughs.yaml"]
	ctx, cancel := WithParseBudget(context.Background())
	defer cancel()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	doc, diags := YAML(ctx, Input{Path: "billion-laughs.yaml", Data: data})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if elapsed >= time.Second {
		t.Errorf("parse took %v, want under 1 s", elapsed)
	}
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseLimitExceeded ||
		(diags[0].Limit != LimitYAMLNodes && diags[0].Limit != LimitYAMLAliases) {
		t.Fatalf("YAML = %v, %+v; want parse_limit_exceeded yaml_nodes or yaml_aliases", doc, diags)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc >= 50<<20 {
		t.Errorf("allocated %d bytes, want below 50 MiB", alloc)
	}
}

func BenchmarkYAMLBillionLaughs(b *testing.B) {
	data := readYAMLBombs(b)["billion-laughs.yaml"]
	b.ReportAllocs()
	for b.Loop() {
		if doc, _ := YAML(context.Background(), Input{Data: data}); doc != nil {
			b.Fatal("a bomb yielded a tree")
		}
	}
}

// FuzzYAMLWorkflow: any input yields either a tree without error
// diagnostics or no tree and exactly one diagnostic that is not info, never a
// panic, and messages stay within the schema limit. The workflow producer
// takes the same input: a file without a workflow node, or with fewer job
// nodes than jobs, always has an Unparsed record. The step producer takes it
// as the workflow and as the local file that a workflow uses.
func FuzzYAMLWorkflow(f *testing.F) {
	for _, data := range readYAMLBombs(f) {
		f.Add(data)
	}
	for _, s := range []string{
		"on:\n  push:\n    branches: [main]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
		"a: &a {x: 1}\nb:\n  <<: [*a, {y: 2}]\n",
		"a: 1\n---\nb: 2\n",
		"{a: 1}\n}\n---\n]\n",
		"a: 1\n...\n]\n",
		"c:\n  <<: {a: 1, a: 2}\n  <<: [{b: 1}]\n",
		"? [a]\n: b\n",
		"*x\n",
		"a: !!binary aGk=\nb: !custom 1\nc: 2001-12-14\n",
		"# gh-aw-metadata: {\"a\":[1]}\non: [issues, workflow_call]\npermissions: {contents: write}\njobs:\n  a: {uses: ./x.yml, secrets: inherit}\n" +
			"  b: {runs-on: [self-hosted], env: {K: \"${{ secrets['A'] || toJSON(secrets) }}\"}, steps: [{uses: a/b@v1, with: {k: \"${{ secrets.B\"}}, 3]}\n",
		"on: push\npermissions: 3\njobs: {a: 1, a: {steps: x, runs-on: {group: g}}}\n",
		fuzzCaller, "# gh-aw-metadata: {}\n" + fuzzCaller, fuzzCalled, compositeAction,
		"on: push\njobs: {a: {steps: x}, b: {uses: [1]}, c: {steps: [1, {run: [x]}, {uses: ./../y}, {uses: ./x, env: 1}]}}\n",
		"runs: {using: composite, steps: [1, {env: 2}]}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var (
			doc   *YAMLDoc
			diags []Diagnostic
		)
		fuzzbound.Check(t, func() { doc, diags = YAML(context.Background(), Input{Path: "w.yml", Data: data}) })
		checkOutcome(t, doc != nil, diags)
		errs := 0
		for _, d := range diags {
			if d.Class == ClassError {
				errs++
			}
			if utf8.RuneCountInString(d.Message) > MaxMessageRunes {
				t.Fatalf("message too long: %d runes", utf8.RuneCountInString(d.Message))
			}
		}
		if doc == nil && (len(diags) != 1 || diags[0].Class == ClassInfo) {
			t.Fatalf("no tree with diagnostics %+v", diags)
		}
		if doc != nil && errs != 0 {
			t.Fatalf("a tree with error diagnostics %+v", diags)
		}
		var p Produced
		fuzzbound.Check(t, func() {
			p = ModelWorkflow(context.Background(), UnitInput{ID: "u"}, FileInput{Path: ".github/workflows/w.lock.yml", Data: data}, GHAConfig{})
		})
		jobs := 0
		if doc != nil {
			if j := yamlMember(doc.Root, "jobs"); j != nil {
				jobs = len(j.Members)
			}
		}
		if len(p.Unparsed) == 0 && (len(nodesOf(p, KindWorkflow)) != 1 || len(nodesOf(p, KindJob)) != jobs) {
			t.Fatalf("%d nodes for %d jobs without an Unparsed record", len(p.Nodes), jobs)
		}
		checkWorkflowSteps(t, data, []byte(compositeAction))
		checkWorkflowSteps(t, data, []byte(fuzzCalled))
		checkWorkflowSteps(t, []byte(fuzzCaller), data)
	})
}
