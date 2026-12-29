// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

// secVector is one record of testdata/conformance/secrets.jsonl in the
// format of guard-classification §9.2.
type secVector struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Pattern         string          `json:"pattern"`
	Origin          string          `json:"origin"`
	Status          string          `json:"status"`
	Legacy          json.RawMessage `json:"legacy"`
	Why             string          `json:"why"`
	Parts           []string        `json:"parts"`
	Expect          []string        `json:"expect"`
	Redacted        *string         `json:"redacted"`
	Display         *string         `json:"display"`
	PlainIdentifier *bool           `json:"plain_identifier"`
}

// loadSecVectors loads secrets.jsonl through the shared conformance loader
// and decodes every record strictly: an unknown member, a record without
// expect, or a record with only one of redacted and display fails the test.
// A record without both expects its input unchanged in both forms, so that
// the file never restates an input as one contiguous string (§8.2 parts).
func loadSecVectors(tb testing.TB) []secVector {
	tb.Helper()
	dir := filepath.Join("..", "..", "testdata", "conformance")
	f, err := conformance.Load(os.DirFS(dir), "secrets.jsonl", conformance.Placeholders{})
	if err != nil {
		tb.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "secrets.jsonl"))
	if err != nil {
		tb.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]secVector, 0, len(f.Vectors))
	for _, v := range f.Vectors {
		dec := json.NewDecoder(strings.NewReader(string(v.Raw)))
		dec.DisallowUnknownFields()
		var sv secVector
		if err := dec.Decode(&sv); err != nil {
			tb.Fatalf("line %d: %v", v.Line, err)
		}
		if sv.Expect == nil || (sv.Redacted == nil) != (sv.Display == nil) {
			tb.Fatalf("%s: expect must be present, and redacted and display together or not at all", sv.ID)
		}
		if sv.Redacted == nil {
			in := strings.Join(sv.Parts, "")
			sv.Redacted, sv.Display = &in, &in
		} else if *sv.Redacted == strings.Join(sv.Parts, "") {
			tb.Fatalf("%s: an unchanged output is written by leaving out redacted and display", sv.ID)
		}
		if ms := Detect(lines[v.Line-1], ""); len(ms) > 0 {
			tb.Fatalf("%s: the record holds a contiguous %s literal; split it into parts", sv.ID, ms[0].Pattern)
		}
		out = append(out, sv)
	}
	return out
}

// secIDs are the SEC ids that guard-classification §8.2 defines
// (001-036, 038, 039, 045-054).
func secIDs() []string {
	var ids []string
	for n := 1; n <= 54; n++ {
		if n == 37 || (n >= 40 && n <= 44) {
			continue
		}
		ids = append(ids, fmt.Sprintf("SEC-%03d", n))
	}
	return ids
}

// TestSecretsConformance is acceptance criterion 1: every vector of
// secrets.jsonl gives its expected findings, its exact log form (redacted) and
// its exact display form; every SN vector of S1A's vectors.jsonl gives its
// required result and is redacted in both forms. It counts 54 imported
// vectors (13 SK, 17 SR, 5 SI, 18 SN and one redaction vector written as two
// records) and the 48 SEC vectors of §8.2. No id occurs in both files.
func TestSecretsConformance(t *testing.T) {
	t.Parallel()

	sec := loadSecVectors(t)
	sn := loadVectors(t, "vectors.jsonl")

	seen := map[string]bool{}
	count := map[string]int{}
	var gotSEC []string
	for _, v := range sec {
		prefix, _, _ := strings.Cut(v.ID, "-")
		count[prefix]++
		seen[v.ID] = true
		if prefix == "SEC" {
			gotSEC = append(gotSEC, v.ID)
		}
	}
	for _, v := range sn {
		if seen[v.ID] {
			t.Fatalf("%s is in both secrets.jsonl and secrets/vectors.jsonl", v.ID)
		}
		prefix, _, _ := strings.Cut(v.ID, "-")
		count[prefix]++
	}
	imported := count["SK"] + count["SR"] + count["SI"] + count["SN"]
	if count["SRD"] == 2 {
		imported++
	}
	want := map[string]int{"SK": 13, "SR": 17, "SI": 5, "SN": 18, "SRD": 2, "SEC": 48}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%s vectors: %d, want %d", k, count[k], n)
		}
	}
	if len(count) != len(want) {
		t.Errorf("vector id prefixes %v, want exactly %v", count, want)
	}
	slices.Sort(gotSEC)
	if !slices.Equal(gotSEC, secIDs()) {
		t.Errorf("SEC ids = %v, want %v", gotSEC, secIDs())
	}
	if imported != 54 || len(gotSEC) != 48 {
		t.Fatalf("counted %d imported and %d SEC vectors, want 54 and 48", imported, len(gotSEC))
	}
	t.Logf("%d imported and %d SEC vectors", imported, len(gotSEC))

	for _, v := range sec {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			in := strings.Join(v.Parts, "")
			got := []string{}
			for _, m := range Detect(in, "") {
				got = append(got, m.Pattern)
			}
			if !slices.Equal(got, v.Expect) {
				t.Errorf("Detect = %v, want %v", got, v.Expect)
			}
			if out := Default().Redact(in, FormLog); out != *v.Redacted {
				t.Errorf("log form = %q, want %q", out, *v.Redacted)
			}
			if out := Default().Redact(in, FormDisplay); out != *v.Display {
				t.Errorf("display form = %q, want %q", out, *v.Display)
			}
			wantOrigin := "v1"
			if strings.HasPrefix(v.ID, "SEC-") {
				wantOrigin = "new"
			}
			if v.Origin != wantOrigin {
				t.Errorf("origin %q, want %q", v.Origin, wantOrigin)
			}
			if strings.HasPrefix(v.ID, "SI-") != (v.PlainIdentifier != nil) {
				t.Errorf("plain_identifier must be given for SI vectors and only for them")
			}
			if v.PlainIdentifier != nil && isPlainIdentifier(in) != *v.PlainIdentifier {
				t.Errorf("isPlainIdentifier = %v, want %v", !*v.PlainIdentifier, *v.PlainIdentifier)
			}
		})
	}
	outputs := snOutputs()
	for _, v := range sn {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			want, ok := outputs[v.ID]
			if ok != *v.Required {
				t.Fatalf("an exact output is given: %v, want one exactly for a required secret", ok)
			}
			if !ok {
				want = snOutput{log: v.value(), display: v.value()}
			}
			for form, exact := range map[Form]string{FormLog: want.log, FormDisplay: want.display} {
				redact := func(s string) string { return Default().Redact(s, form) }
				if err := checkVector(v, form, Detect, redact); err != nil {
					t.Error(err)
				}
				if out := redact(v.value()); out != exact {
					t.Errorf("form %d = %q, want %q", form, out, exact)
				}
			}
		})
	}
}

// snOutput is the exact redaction of a vector in both forms.
type snOutput struct{ log, display string }

// snOutputs returns the exact redaction of the SN vectors that are secrets,
// written out by hand (the digests with sha256sum), so that the expectation does
// not come from the code under test. Every other SN vector stays unchanged.
// vectors.jsonl itself holds imported rows only.
func snOutputs() map[string]snOutput {
	return map[string]snOutput{
		"SN-01": {"[REDACTED:aws_access_key_id]", "[REDACTED:aws_access_key_id ASIA… len=20 sha256:ba20eef0]"},
		"SN-02": {"[REDACTED:gitlab_token]", "[REDACTED:gitlab_token glpa… len=26 sha256:67e7f521]"},
		"SN-03": {
			"Authorization: Bearer [REDACTED:bearer_literal]",
			"Authorization: Bearer [REDACTED:bearer_literal len=24 sha256:93b0cabf]",
		},
		"SN-04": {
			"https://user:[REDACTED:basic_auth_url]@example.com/x",
			"https://user:[REDACTED:basic_auth_url len=14 sha256:76880d60]@example.com/x",
		},
		"SN-18": {"[REDACTED:google_api_key]", "[REDACTED:google_api_key AIza… len=39 sha256:e0aeef0e]"},
	}
}

// examplePattern is one pattern of the published example table.
type examplePattern struct {
	Name    string   `json:"name"`
	Profile string   `json:"profile"`
	Regex   string   `json:"regex"`
	Post    []string `json:"post"`
}

// TestPatternsMatchExampleTable compares the compiled-in table with the
// published docs/examples/classification/secret-patterns.json: the same
// patterns in the same order, with the same profile, expression and
// post-filters. The deliberate differences are listed here, so that any other
// one, on either side, fails.
func TestPatternsMatchExampleTable(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "classification", "secret-patterns.json"))
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		Patterns []examplePattern `json:"patterns"`
	}
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	got := Patterns()
	if len(got) != len(example.Patterns) {
		t.Fatalf("%d patterns, the example table has %d", len(got), len(example.Patterns))
	}
	// Filters that keep a second redaction from changing a replacement token.
	added := map[string]string{"basic_auth_url": "after_marker", "high_entropy_unkeyed": "not_key_of_marker"}
	for i, want := range example.Patterns {
		p := got[i]
		profile := p.Profile
		if profile == "" {
			profile = ProfileDetect
		}
		if p.ID != want.Name || profile != want.Profile {
			t.Errorf("row %d is %s (%s), the example table has %s (%s)", i+1, p.ID, profile, want.Name, want.Profile)
			continue
		}
		expr := want.Regex
		if p.ID == "password_pair" { // "api key = …" and "access key = …" count too
			expr = strings.NewReplacer("api[_-]?key", "api[_ -]?key", "access[_-]?key", "access[_ -]?key").Replace(expr)
		}
		if expandKeys(p) != expr {
			t.Errorf("%s: expression %q, the example table has %q", p.ID, expandKeys(p), expr)
		}
		post := want.Post
		if f := added[p.ID]; f != "" {
			post = append([]string{f}, post...)
		}
		if !slices.Equal(p.Post, post) {
			t.Errorf("%s: post-filters %q, want %q", p.ID, p.Post, post)
		}
	}
}

// TestNonSecretGuardMatchesVectors checks that the non-secret strings compiled
// into the package for the custom-pattern guard of §8.5 are exactly the SK-*
// vectors of secrets.jsonl and SN-05 to SN-17 of secrets/vectors.jsonl.
func TestNonSecretGuardMatchesVectors(t *testing.T) {
	t.Parallel()

	want := map[string]string{}
	for _, v := range loadSecVectors(t) {
		if strings.HasPrefix(v.ID, "SK-") {
			want[v.ID] = strings.Join(v.Parts, "")
		}
	}
	for _, v := range loadVectors(t, "vectors.jsonl") {
		if v.ID >= "SN-05" && v.ID <= "SN-17" {
			want[v.ID] = v.value()
		}
	}
	got := map[string]string{}
	for _, g := range nonSecretVectors() {
		if _, dup := got[g.ID]; dup {
			t.Errorf("%s is listed twice", g.ID)
		}
		got[g.ID] = g.Value
	}
	if len(want) != 13+13 {
		t.Fatalf("found %d guard vectors in the files, want 26", len(want))
	}
	for id, w := range want {
		if g, ok := got[id]; !ok || g != w {
			t.Errorf("%s: compiled guard string differs from the vector file (present %v)", id, ok)
		}
	}
	for id := range got {
		if _, ok := want[id]; !ok {
			t.Errorf("%s is compiled into the guard but is not a guard vector", id)
		}
	}
}
