// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// vectorsWant is the number of rows of the earlier classifier's secret
// vectors that carry both current and required (SN-01 to SN-18).
const vectorsWant = 18

// vector is one conformance row. The value is stored as parts that are joined
// at test time, so that the fixture holds no contiguous credential-shaped
// literal. Current is the result of the original code
// and is recorded only; Required is the v2 result the test asserts.
type vector struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Parts    []string `json:"parts"`
	Current  *bool    `json:"current"`
	Required *bool    `json:"required"`
}

func (v vector) value() string { return strings.Join(v.Parts, "") }

// logRedact is Redact in the log form.
func logRedact(s string) string { return Default().Redact(s, FormLog) }

// parseVectors reads conformance vectors in JSON Lines form. It fails closed:
// an empty line, an unparsable or unknown field, a missing id, parts, current
// or required, a duplicate id, an empty file, and a line that itself holds a
// detectable secret (a value that was not split into parts) are errors. No
// error echoes the content of a line.
func parseVectors(r io.Reader) ([]vector, error) {
	var out []vector
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			return nil, fmt.Errorf("line %d: empty line", n)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var v vector
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("line %d: not a vector: %w", n, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("line %d: data after the vector", n)
		}
		switch {
		case v.ID == "":
			return nil, fmt.Errorf("line %d: no id", n)
		case seen[v.ID]:
			return nil, fmt.Errorf("line %d: duplicate id %s", n, v.ID)
		case len(v.Parts) == 0:
			return nil, fmt.Errorf("line %d (%s): no parts", n, v.ID)
		case v.Current == nil || v.Required == nil:
			return nil, fmt.Errorf("line %d (%s): current and required must both be present", n, v.ID)
		}
		if ms := Detect(string(raw), ""); len(ms) > 0 {
			return nil, fmt.Errorf("line %d (%s): the line holds a contiguous %s literal; split it into parts", n, v.ID, ms[0].Pattern)
		}
		seen[v.ID] = true
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read vectors: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("no vectors")
	}
	return out, nil
}

// loadVectors parses the file name of testdata/conformance/secrets and fails
// the test on any error.
func loadVectors(tb testing.TB, name string) []vector {
	tb.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", "conformance", "secrets", filepath.FromSlash(name)))
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	vs, err := parseVectors(f)
	if err != nil {
		tb.Fatalf("%s: %v", name, err)
	}
	return vs
}

// checkVector returns an error when detect and redact disagree with the
// required result of v: a required secret must be detected, and every span
// that Redact replaces (both profiles) must be replaced by its token of form;
// a required non-secret must give no finding.
func checkVector(v vector, form Form, detect func(value, keyName string) []Match, redact func(string) string) error {
	in := v.value()
	ms := detect(in, "")
	if got := len(ms) > 0; got != *v.Required {
		names := make([]string, 0, len(ms))
		for _, m := range ms {
			names = append(names, m.Pattern)
		}
		return fmt.Errorf("%s (%s): detected %v %v, required %v", v.ID, v.Name, got, names, *v.Required)
	}
	if err := checkRedaction(in, redactSpans(in), redact(in), form); err != nil {
		return fmt.Errorf("%s (%s): %w", v.ID, v.Name, err)
	}
	return nil
}

// redactSpans returns the spans that Redact replaces in text with the
// built-in table: the merged spans of both profiles.
func redactSpans(text string) []Match { return Default().redactMatches(text, "") }

// checkSpans returns an error unless ms are non-empty, named, in bounds of a
// value of length n, sorted and not overlapping.
func checkSpans(n int, ms []Match) error {
	last := 0
	for i, m := range ms {
		switch {
		case m.Pattern == "":
			return fmt.Errorf("match %d has no pattern name", i)
		case m.Start < last || m.End <= m.Start || m.End > n:
			return fmt.Errorf("match %d (%s): span [%d,%d) is empty, out of bounds or overlaps the previous one", i, m.Pattern, m.Start, m.End)
		}
		last = m.End
	}
	return nil
}

// checkRedaction returns an error unless out is in with every span of ms
// replaced by its token of form and the text between the spans unchanged.
// It is exact, so a detected span cannot survive in out, not even in part.
// No error carries text of in or out.
func checkRedaction(in string, ms []Match, out string, form Form) error {
	if err := checkSpans(len(in), ms); err != nil {
		return err
	}
	rest, last := out, 0
	for i, m := range ms {
		keep := in[last:m.Start]
		if !strings.HasPrefix(rest, keep) {
			return fmt.Errorf("match %d (%s): the text before the span changed or a span survives redaction", i, m.Pattern)
		}
		rest = rest[len(keep):]
		marker := replacement(form, m.Pattern, in[m.Start:m.End])
		if !strings.HasPrefix(rest, marker) || marker == in[m.Start:m.End] {
			return fmt.Errorf("match %d (%s): the detected span survives redaction", i, m.Pattern)
		}
		rest, last = rest[len(marker):], m.End
	}
	if rest != in[last:] {
		return errors.New("the text after the last span changed or a span survives redaction")
	}
	return nil
}

// TestConformance checks every vector of the earlier classifier that carries
// current and required against its required result (S2, S3), and that each
// detected span is redacted (S1).
func TestConformance(t *testing.T) {
	t.Parallel()

	vs := loadVectors(t, "vectors.jsonl")
	t.Logf("loaded %d vectors from testdata/conformance/secrets/vectors.jsonl (earlier classifier: %d rows)", len(vs), vectorsWant)
	ids := make([]string, 0, len(vs))
	for _, v := range vs {
		ids = append(ids, v.ID)
	}
	want := make([]string, 0, vectorsWant)
	for i := 1; i <= vectorsWant; i++ {
		want = append(want, fmt.Sprintf("SN-%02d", i))
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("vector ids = %v, want %v", ids, want)
	}
	for _, v := range vs {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			if err := checkVector(v, FormLog, Detect, logRedact); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestConformanceNegativeControl is the test of the test: vectors whose
// required result is flipped, a detector that finds nothing, a detector that
// flags everything, a redactor that returns its input and a redactor that
// keeps half of each span must each make checkVector fail.
func TestConformanceNegativeControl(t *testing.T) {
	t.Parallel()

	for _, v := range loadVectors(t, "negative/flipped.jsonl") {
		if checkVector(v, FormLog, Detect, logRedact) == nil {
			t.Errorf("%s: a vector with a flipped required result passed", v.ID)
		}
	}

	vs := loadVectors(t, "vectors.jsonl")
	none := func(string, string) []Match { return nil }
	all := func(value, _ string) []Match { return []Match{{Pattern: "all", Start: 0, End: max(len(value), 1)}} }
	identity := func(s string) string { return s }
	half := func(s string) string {
		var b strings.Builder
		last := 0
		for _, m := range redactSpans(s) {
			mid := m.Start + (m.End-m.Start)/2
			b.WriteString(s[last:m.Start])
			b.WriteString(replacement(FormLog, m.Pattern, s[m.Start:m.End]))
			b.WriteString(s[mid:m.End])
			last = m.End
		}
		return b.String() + s[last:]
	}
	broken := []struct {
		name   string
		detect func(string, string) []Match
		redact func(string) string
		catch  func(v vector) bool // the vectors the broken build must fail
	}{
		{"detector finds nothing", none, logRedact, func(v vector) bool { return *v.Required }},
		{"detector flags everything", all, logRedact, func(v vector) bool { return !*v.Required }},
		{"redactor off", Detect, identity, func(v vector) bool { return *v.Required }},
		{"redactor keeps half of each span", Detect, half, func(v vector) bool { return *v.Required }},
	}
	for _, b := range broken {
		caught, expected := 0, 0
		for _, v := range vs {
			if !b.catch(v) {
				continue
			}
			expected++
			if checkVector(v, FormLog, b.detect, b.redact) != nil {
				caught++
			}
		}
		if expected == 0 || caught != expected {
			t.Errorf("%s: %d of %d vectors caught it", b.name, caught, expected)
		}
	}
}

// TestParseVectorsFailsClosed feeds the loader broken files: each must be an
// error, never an empty or partial set that passes.
func TestParseVectorsFailsClosed(t *testing.T) {
	t.Parallel()

	ok := `{"id": "X-01", "name": "n", "parts": ["a"], "current": false, "required": false}`
	cases := map[string]string{
		"empty file":          "",
		"empty line":          ok + "\n\n" + ok,
		"not json":            "{",
		"unknown field":       `{"id": "X-01", "parts": ["a"], "current": false, "required": false, "expect": []}`,
		"trailing data":       ok + " {}",
		"no id":               `{"parts": ["a"], "current": false, "required": false}`,
		"duplicate id":        ok + "\n" + ok,
		"no parts":            `{"id": "X-01", "parts": [], "current": false, "required": false}`,
		"no required":         `{"id": "X-01", "parts": ["a"], "current": false}`,
		"no current":          `{"id": "X-01", "parts": ["a"], "required": false}`,
		"required not a bool": `{"id": "X-01", "parts": ["a"], "current": false, "required": "yes"}`,
		"contiguous literal":  `{"id": "X-01", "parts": ["use ` + j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") + `"], "current": true, "required": true}`,
	}
	for name, in := range cases {
		if vs, err := parseVectors(strings.NewReader(in)); err == nil {
			t.Errorf("%s: parseVectors accepted it (%d vectors)", name, len(vs))
		}
	}
	if vs, err := parseVectors(strings.NewReader(ok)); err != nil || len(vs) != 1 {
		t.Errorf("a valid line: got %d vectors, %v", len(vs), err)
	}
}

// TestNoEntropyOnlyDetection checks the limit stated in doc.go: a random run
// is a secret by entropy only when a key name hints at a credential, either
// in the text or as the keyName passed to Detect.
func TestNoEntropyOnlyDetection(t *testing.T) {
	t.Parallel()

	run := "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X"
	for _, c := range []struct {
		value, key string
		want       bool
	}{
		{"value " + run, "", false},
		{run, "", false},
		{run, "description", false},
		{run, "signing_key", true},
		{"hmac " + run, "", true},
	} {
		if got := len(Detect(c.value, c.key)) > 0; got != c.want {
			t.Errorf("Detect(run, key %q) found %v, want %v", c.key, got, c.want)
		}
	}
}

// TestDocRecordsRemovedDefects checks that doc.go records each removed defect
// S1 to S3 of the earlier classifier as a list item that names at least one test,
// and that every test doc.go names is declared in this package.
func TestDocRecordsRemovedDefects(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	doc, err := parser.ParseFile(fset, "doc.go", nil, parser.ParseComments|parser.PackageClauseOnly)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Doc == nil {
		t.Fatal("doc.go has no package documentation")
	}
	text := doc.Doc.Text()

	declared := map[string]bool{}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil {
				declared[fd.Name.Name] = true
			}
		}
	}

	testName := regexp.MustCompile(`\b(?:Test|Fuzz)[A-Z][A-Za-z0-9]*`)
	items := map[string]string{}
	item := regexp.MustCompile(`^\s*-\s+(S[0-9]+)\b`)
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		if m := item.FindStringSubmatch(line); m != nil {
			cur = m[1]
		} else if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "- ") {
			cur = ""
		}
		if cur != "" {
			items[cur] += line + "\n"
		}
	}
	for _, id := range []string{"S1", "S2", "S3"} {
		if len(testName.FindAllString(items[id], -1)) == 0 {
			t.Errorf("doc.go records no test that proves the removal of defect %s", id)
		}
	}
	for _, name := range testName.FindAllString(text, -1) {
		if !declared[name] {
			t.Errorf("doc.go names %s, which is not declared in the tests of this package", name)
		}
	}
}
