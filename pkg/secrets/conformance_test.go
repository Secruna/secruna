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
	for _, v := range sn {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			for _, form := range []Form{FormLog, FormDisplay} {
				redact := func(s string) string { return Default().Redact(s, form) }
				if err := checkVector(v, form, Detect, redact); err != nil {
					t.Error(err)
				}
			}
		})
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
