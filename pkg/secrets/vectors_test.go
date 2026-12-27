// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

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

// displayRedact is Redact in the display form.
func displayRedact(s string) string { return Default().Redact(s, FormDisplay) }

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
		if err := checkMarker(form, m.Pattern, marker); err != nil {
			return fmt.Errorf("match %d (%s): %w", i, m.Pattern, err)
		}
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

// checkMarker returns an error unless marker is the token of form for
// pattern. It spells the tokens out without replacement, so a replacement
// that drops, swaps or merges the family names is caught:
// "[REDACTED:<pattern>]" in the log form, "[REDACTED:<pattern> …]" in the
// display form.
func checkMarker(form Form, pattern, marker string) error {
	head := "[REDACTED:" + pattern
	switch {
	case form == FormDisplay && strings.HasPrefix(marker, head+" ") && strings.HasSuffix(marker, "]"):
		return nil
	case form == FormLog && marker == head+"]":
		return nil
	}
	return errors.New("the marker does not name the pattern family")
}

// The row count and the digest (importDigest) of the vectors as imported from
// the earlier classifier. That source is not in this repository, so the pins
// detect a change of vectors.jsonl, not a change of the source: a new import
// updates both.
const (
	importedRows   = 18
	importedDigest = "6f0d9be78bd95b27c90ade522258b006ed7edeeb826eceff16f2b7fe6ef824d5"
)

// importDigest returns the hexadecimal SHA-256 of vs, one JSON object per
// line. It covers every field in file order, and so also current, which no
// other check compares.
func importDigest(vs []vector) (string, error) {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, v := range vs {
		if err := enc.Encode(v); err != nil {
			return "", fmt.Errorf("%s: %w", v.ID, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkImport returns an error unless vs are the imported vectors: the same
// rows, in the same order, with the same content.
func checkImport(vs []vector) error {
	if len(vs) != importedRows {
		return fmt.Errorf("%d vectors, want the %d imported rows", len(vs), importedRows)
	}
	got, err := importDigest(vs)
	if err != nil {
		return err
	}
	if got != importedDigest {
		return fmt.Errorf("the vectors differ from the imported rows: digest %s, want %s", got, importedDigest)
	}
	return nil
}

// TestVectorsMatchImport checks that vectors.jsonl still holds the rows that
// were imported. A dropped, added, reordered or edited row is the negative
// control.
func TestVectorsMatchImport(t *testing.T) {
	t.Parallel()

	vs := loadVectors(t, "vectors.jsonl")
	if err := checkImport(vs); err != nil {
		t.Fatal(err)
	}

	last := len(vs) - 1
	edit := func(f func(v *vector)) []vector {
		out := slices.Clone(vs)
		f(&out[last])
		return out
	}
	flip := func(b *bool) *bool { f := !*b; return &f }
	swapped := slices.Clone(vs)
	swapped[0], swapped[last] = swapped[last], swapped[0]
	for name, changed := range map[string][]vector{
		"no rows":          nil,
		"last row dropped": vs[:last],
		"row added":        append(slices.Clone(vs), vector{ID: "SN-19", Parts: []string{"a"}, Current: new(bool), Required: new(bool)}),
		"rows swapped":     swapped,
		"name changed":     edit(func(v *vector) { v.Name += "x" }),
		"part changed":     edit(func(v *vector) { v.Parts = append(slices.Clone(v.Parts), "x") }),
		"parts joined":     edit(func(v *vector) { v.Parts = []string{v.value()} }),
		"current flipped":  edit(func(v *vector) { v.Current = flip(v.Current) }),
		"required flipped": edit(func(v *vector) { v.Required = flip(v.Required) }),
	} {
		if checkImport(changed) == nil {
			t.Errorf("%s: checkImport did not catch it", name)
		}
	}
}

// TestConformance checks every vector of the earlier classifier that carries
// current and required against its required result (S2, S3), and that each
// detected span is redacted (S1).
func TestConformance(t *testing.T) {
	t.Parallel()

	vs := loadVectors(t, "vectors.jsonl")
	t.Logf("loaded %d vectors from testdata/conformance/secrets/vectors.jsonl", len(vs))
	for i, v := range vs {
		if want := fmt.Sprintf("SN-%02d", i+1); v.ID != want {
			t.Fatalf("vector %d has id %s, want %s", i+1, v.ID, want)
		}
	}
	for _, v := range vs {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			if err := checkVector(v, FormLog, Detect, logRedact); err != nil {
				t.Error(err)
			}
			if err := checkVector(v, FormDisplay, Detect, displayRedact); err != nil {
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
	cases := map[string]struct{ in, want string }{
		"empty file":          {"", "no vectors"},
		"empty line":          {ok + "\n\n" + ok, "line 2: empty line"},
		"not json":            {"{", "line 1: not a vector"},
		"unknown field":       {`{"id": "X-01", "parts": ["a"], "current": false, "required": false, "expect": []}`, `unknown field "expect"`},
		"trailing data":       {ok + " {}", "line 1: data after the vector"},
		"no id":               {`{"parts": ["a"], "current": false, "required": false}`, "line 1: no id"},
		"duplicate id":        {ok + "\n" + ok, "line 2: duplicate id X-01"},
		"no parts":            {`{"id": "X-01", "parts": [], "current": false, "required": false}`, "line 1 (X-01): no parts"},
		"no required":         {`{"id": "X-01", "parts": ["a"], "current": false}`, "line 1 (X-01): current and required must both be present"},
		"no current":          {`{"id": "X-01", "parts": ["a"], "required": false}`, "line 1 (X-01): current and required must both be present"},
		"required not a bool": {`{"id": "X-01", "parts": ["a"], "current": false, "required": "yes"}`, "line 1: not a vector"},
		"contiguous literal":  {`{"id": "X-01", "parts": ["use ` + j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") + `"], "current": true, "required": true}`, "line 1 (X-01): the line holds a contiguous github_token literal"},
	}
	for name, c := range cases {
		vs, err := parseVectors(strings.NewReader(c.in))
		switch {
		case err == nil:
			t.Errorf("%s: parseVectors accepted it (%d vectors)", name, len(vs))
		case !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: error %q does not report the injected fault %q", name, err, c.want)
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

	run := run33()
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
// that every stated limit names one too, and that every test doc.go names is
// declared in this package.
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
	limits := statedLimits(text)
	if len(limits) == 0 {
		t.Error("doc.go states no limits")
	}
	for i, l := range limits {
		if !testName.MatchString(l) {
			t.Errorf("stated limit %d of doc.go names no test", i+1)
		}
	}
	control := statedLimits("# Stated limits\n\n  - One\n    (TestOne).\n  - Two.\n\n# Next\n\n  - Three (TestThree).\n")
	if len(control) != 2 || !testName.MatchString(control[0]) || testName.MatchString(control[1]) {
		t.Errorf("negative control: limits %q, want one with a test and one without", control)
	}
}

// statedLimits returns the list items of the section "Stated limits" of text,
// a package documentation.
func statedLimits(text string) []string {
	_, section, _ := strings.Cut(text, "# Stated limits\n")
	section, _, _ = strings.Cut(section, "\n# ")
	var items []string
	for _, line := range strings.Split(section, "\n") {
		switch {
		case strings.HasPrefix(strings.TrimSpace(line), "- "):
			items = append(items, line)
		case len(items) > 0:
			items[len(items)-1] += "\n" + line
		}
	}
	return items
}

// TestStatedLimits checks the limits of doc.go that no other test covers: a
// token of a family outside the table, below the minimum length, split across
// values or encoded is not reported, and Redact does not truncate. A token
// that is reported is the control.
func TestStatedLimits(t *testing.T) {
	t.Parallel()

	secret := j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx")
	if len(Detect(secret, "")) != 1 {
		t.Fatal("the control token is not detected")
	}
	for name, value := range map[string]string{
		"family outside the table": j("hf", "_", run24()),
		"below the minimum length": secret[:12],
		"split, first value":       secret[:len(secret)/2],
		"split, second value":      secret[len(secret)/2:],
		"encoded":                  base64.StdEncoding.EncodeToString([]byte(secret)),
	} {
		if ms := Detect(value, ""); len(ms) != 0 {
			t.Errorf("%s: Detect reports %s; update doc.go", name, formatSpans(ms))
		}
	}
	long := strings.Repeat("plain words ", 30_000)
	for _, form := range []Form{FormLog, FormDisplay} {
		if got := Default().Redact(long, form); got != long {
			t.Errorf("form %d: Redact returns %d bytes of a clean text of %d", form, len(got), len(long))
		}
	}
}

// TestMarkerNamesFamily checks that checkMarker accepts the token of every
// pattern in both forms, and, as its negative control, that it refuses a
// token without the family, with another family, in lower case, with the
// family only as a prefix, or in the other form.
func TestMarkerNamesFamily(t *testing.T) {
	t.Parallel()

	value := j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx")
	for _, p := range Patterns() {
		for _, form := range []Form{FormLog, FormDisplay} {
			if err := checkMarker(form, p.ID, replacement(form, p.ID, value)); err != nil {
				t.Errorf("%s, form %d: %v", p.ID, form, err)
			}
		}
	}
	for name, c := range map[string]struct {
		form   Form
		marker string
	}{
		"log, no family":            {FormLog, "[REDACTED]"},
		"log, other family":         {FormLog, "[REDACTED:gitlab_token]"},
		"log, lower case":           {FormLog, "[redacted]"},
		"log, family as prefix":     {FormLog, "[REDACTED:github_tokens]"},
		"log, display form":         {FormLog, "[REDACTED:github_token len=40 sha256:00000000]"},
		"display, no family":        {FormDisplay, "[REDACTED len=40 sha256:00000000]"},
		"display, other family":     {FormDisplay, "[REDACTED:gitlab_token len=40 sha256:00000000]"},
		"display, family as prefix": {FormDisplay, "[REDACTED:github_tokens len=40 sha256:00000000]"},
		"display, log form":         {FormDisplay, "[REDACTED:github_token]"},
	} {
		if checkMarker(c.form, "github_token", c.marker) == nil {
			t.Errorf("%s: checkMarker accepted it", name)
		}
	}
}

// shape is one row of shapes.jsonl: the pattern families that the vector of
// vectors.jsonl with the same id must give. The value and the required result
// are only in vectors.jsonl, so the two files cannot drift.
type shape struct {
	ID      string   `json:"id"`
	Origin  string   `json:"origin"`
	Status  string   `json:"status"`
	Pattern string   `json:"pattern"`
	Expect  []string `json:"expect"`
	Why     string   `json:"why"`
}

// parseShapes reads rows of shapes.jsonl for the vectors vs. It fails closed:
// an unparsable row, an unknown field (a value or a result copied from
// vectors.jsonl), an id that repeats or that no vector has, a missing expect,
// an expect that contradicts the required result, and an empty file are
// errors. No error echoes the content of a line.
func parseShapes(r io.Reader, vs []vector) ([]shape, error) {
	required := map[string]bool{}
	for _, v := range vs {
		required[v.ID] = *v.Required
	}
	var out []shape
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var s shape
		if err := dec.Decode(&s); err != nil {
			return nil, fmt.Errorf("line %d: not a shape: %w", n, err)
		}
		want, ok := required[s.ID]
		switch {
		case dec.More():
			return nil, fmt.Errorf("line %d: data after the shape", n)
		case !ok:
			return nil, fmt.Errorf("line %d: the id is not in vectors.jsonl", n)
		case seen[s.ID]:
			return nil, fmt.Errorf("line %d: duplicate id %s", n, s.ID)
		case s.Expect == nil:
			return nil, fmt.Errorf("line %d (%s): no expect", n, s.ID)
		case (len(s.Expect) > 0) != want:
			return nil, fmt.Errorf("line %d (%s): expect contradicts the required result", n, s.ID)
		}
		seen[s.ID] = true
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read shapes: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("no shapes")
	}
	return out, nil
}

// TestShapesConformance checks that the vectors SN-01 to SN-13 give exactly
// the pattern families that shapes.jsonl expects.
func TestShapesConformance(t *testing.T) {
	t.Parallel()

	vs := loadVectors(t, "vectors.jsonl")
	f, err := os.Open(filepath.Join("..", "..", "testdata", "conformance", "secrets", "shapes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	shapes, err := parseShapes(f, vs)
	if err != nil {
		t.Fatalf("shapes.jsonl: %v", err)
	}
	values := map[string]string{}
	for _, v := range vs {
		values[v.ID] = v.value()
	}
	var seen []string
	for _, s := range shapes {
		seen = append(seen, s.ID)
		var got []string
		for _, m := range Detect(values[s.ID], "") {
			got = append(got, m.Pattern)
		}
		if !slices.Equal(got, s.Expect) {
			t.Errorf("%s: detected %v, want %v", s.ID, got, s.Expect)
		}
	}
	want := make([]string, 0, 13)
	for i := 1; i <= 13; i++ {
		want = append(want, fmt.Sprintf("SN-%02d", i))
	}
	if !slices.Equal(seen, want) {
		t.Errorf("rows = %v, want %v", seen, want)
	}
}

// TestParseShapesFailsClosed feeds parseShapes broken files, among them rows
// that copy a value or a result from vectors.jsonl: each must be an error.
func TestParseShapesFailsClosed(t *testing.T) {
	t.Parallel()

	yes, no := true, false
	vs := []vector{{ID: "X-01", Parts: []string{"a"}, Required: &yes}, {ID: "X-02", Parts: []string{"b"}, Required: &no}}
	ok := `{"id": "X-01", "pattern": "p", "expect": ["p"]}` + "\n" + `{"id": "X-02", "pattern": "p", "expect": []}`
	if ss, err := parseShapes(strings.NewReader(ok), vs); err != nil || len(ss) != 2 {
		t.Fatalf("valid rows: got %d shapes, %v", len(ss), err)
	}
	for name, c := range map[string]struct{ in, want string }{
		"empty file":        {"", "no shapes"},
		"not json":          {"{", "line 1: not a shape"},
		"parts copied":      {`{"id": "X-01", "parts": ["a"], "expect": ["p"]}`, `unknown field "parts"`},
		"required copied":   {`{"id": "X-01", "required": true, "expect": ["p"]}`, `unknown field "required"`},
		"trailing data":     {`{"id": "X-01", "expect": ["p"]} {}`, "line 1: data after the shape"},
		"unknown id":        {`{"id": "X-03", "expect": []}`, "line 1: the id is not in vectors.jsonl"},
		"duplicate id":      {ok + "\n" + `{"id": "X-01", "expect": ["p"]}`, "line 3: duplicate id X-01"},
		"no expect":         {`{"id": "X-02"}`, "line 1 (X-02): no expect"},
		"expect is empty":   {`{"id": "X-01", "expect": []}`, "line 1 (X-01): expect contradicts"},
		"expect is present": {`{"id": "X-02", "expect": ["p"]}`, "line 1 (X-02): expect contradicts"},
	} {
		_, err := parseShapes(strings.NewReader(c.in), vs)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v does not report %q", name, err, c.want)
		}
	}
}

// skipDir reports whether name is a directory of a work tree that holds no
// committed files.
func skipDir(name string) bool {
	switch name {
	case ".git", ".cache", "bin", "dist", "node_modules", "coverage":
		return true
	}
	return false
}

// findJoined returns "path: id" for every regular file of fsys that holds the
// value of id in values, in walk order. It never returns a value.
func findJoined(fsys fs.FS, values map[string]string) ([]string, error) {
	ids := make([]string, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var found []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p != "." && skipDir(d.Name()):
			return fs.SkipDir
		case !d.Type().IsRegular():
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if bytes.Contains(data, []byte(values[id])) {
				found = append(found, p+": "+id)
			}
		}
		return nil
	})
	return found, err
}

// TestNoJoinedVectorValueInTree is the tree check of the acceptance criteria
// until the secret rules of Scan exist: no file of the repository holds the
// joined value of a multi-part vector that must be detected. A multi-part
// vector that must not be detected is left out, and must stay undetected. A
// planted file is the negative control.
func TestNoJoinedVectorValueInTree(t *testing.T) {
	t.Parallel()

	values := map[string]string{}
	for _, v := range loadVectors(t, "vectors.jsonl") {
		switch {
		case len(v.Parts) < 2:
		case *v.Required:
			values[v.ID] = v.value()
		case len(Detect(v.value(), "")) > 0:
			t.Errorf("%s is left out of the search but is detected", v.ID)
		}
	}
	if len(values) == 0 {
		t.Fatal("no multi-part vector to search for")
	}
	found, err := findJoined(os.DirFS(filepath.Join("..", "..")), values)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("searched the tree for the joined values of %d multi-part vectors: %d found", len(values), len(found))
	if len(found) > 0 {
		t.Errorf("joined vector values in the tree: %v", found)
	}

	planted := fstest.MapFS{
		"clean.txt":                 {Data: []byte("nothing here")},
		"a/planted.txt":             {Data: []byte("x " + values["SN-03"] + " y")},
		"node_modules/skipped.txt":  {Data: []byte(values["SN-03"])},
		"a/node_modules/inner.json": {Data: []byte(values["SN-01"])},
	}
	got, err := findJoined(planted, values)
	if want := []string{"a/planted.txt: SN-03"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("negative control: found %v, %v; want %v", got, err, want)
	}
}
