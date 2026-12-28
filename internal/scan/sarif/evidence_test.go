// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// renderEvidence renders one finding with the evidence raw and returns the
// file and the decoded properties.evidence.
func renderEvidence(t *testing.T, raw string) ([]byte, any) {
	t.Helper()

	f := oneFinding()
	f.Evidence = json.RawMessage(raw)

	out, err := Render(oneResult(f), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	var ev any
	if err := json.Unmarshal(decodeLog(t, out).Runs[0].Results[0].Properties.Evidence, &ev); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}

	return out, ev
}

// walkEvidence calls visit for every key and string of v with the number of
// objects and arrays around it.
func walkEvidence(v any, depth int, visit func(s string, depth int)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			visit(k, depth+1)
			walkEvidence(e, depth+1, visit)
		}
	case []any:
		for _, e := range x {
			walkEvidence(e, depth+1, visit)
		}
	case string:
		visit(x, depth)
	}
}

// TestEvidenceKeysNeutralised (SEC-14): a key of the evidence is scanned
// content like a value: a secret in it is redacted and it is cut at 512
// characters. Keys that become equal are all kept, in a stable order.
func TestEvidenceKeysNeutralised(t *testing.T) {
	t.Parallel()

	key := syntheticKey()
	if secrets.Redact(key) == key {
		t.Fatal("negative control: the synthetic key is not redacted")
	}

	out, got := renderEvidence(t, `{"env":{"`+key+`":1}}`)
	if bytes.Contains(out, []byte(key)) {
		t.Error("a secret in an evidence key reached the SARIF file")
	}

	if diff := cmp.Diff(map[string]any{"env": map[string]any{secrets.Redact(key): 1.0}}, got); diff != "" {
		t.Errorf("redacted key (-want +got):\n%s", diff)
	}

	long := strings.Repeat("k", 10000)
	short := cut(long+"a", 512)
	raw := `{"` + long + `b":2,"` + long + `a":1,"` + long + `c":3,"` + short + ` (2)":4,"plain":5}`

	first, got := renderEvidence(t, raw)

	m, ok := got.(map[string]any)
	if !ok || len(m) != 5 {
		t.Fatalf("evidence has %d members, want all 5", len(m))
	}

	values := map[any]bool{}

	for k, v := range m {
		values[v] = true

		if n := utf8.RuneCountInString(k); n > 512+len(" (2) (2)") {
			t.Errorf("a key has %d characters, want it cut at 512", n)
		}
	}

	if diff := cmp.Diff(map[any]bool{1.0: true, 2.0: true, 3.0: true, 4.0: true, 5.0: true}, values); diff != "" {
		t.Errorf("values (-want +got):\n%s", diff)
	}

	if m[short] != 1.0 || m["plain"] != 5.0 {
		t.Errorf("first key = %v, plain = %v; want 1, 5", m[short], m["plain"])
	}

	for range 20 {
		if again, _ := renderEvidence(t, raw); !bytes.Equal(first, again) {
			t.Fatal("two renders of colliding keys differ")
		}
	}
}

// TestEvidenceDepthBounded: evidence down to 128 levels is kept as it is; what
// lies deeper is replaced by a visible marker, so a hostile nesting neither
// exhausts the renderer nor makes the file unreadable, and a secret summary
// below the limit is not written.
func TestEvidenceDepthBounded(t *testing.T) {
	t.Parallel()

	nested := func(levels int, leaf string) string {
		return strings.Repeat(`[`, levels) + leaf + strings.Repeat(`]`, levels)
	}

	for _, tc := range []struct {
		name   string
		levels int
		cut    bool
	}{
		{"at the limit", 128, false},
		{"one over", 129, true},
		{"hostile", 9000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, ev := renderEvidence(t, nested(tc.levels, `"leaf"`))

			var got []string

			deepest := 0

			walkEvidence(ev, 0, func(s string, depth int) {
				got, deepest = append(got, s), max(deepest, depth)
			})

			want := []string{"leaf"}
			if tc.cut {
				want = []string{tooDeep}
			}

			if diff := cmp.Diff(want, got); diff != "" || deepest != 128 {
				t.Errorf("deepest = %d, want 128; strings (-want +got):\n%s", deepest, diff)
			}
		})
	}

	out, _ := renderEvidence(t, nested(200, `{"secret_summary":{"prefix4":"abcd"}}`))
	if bytes.Contains(out, []byte("abcd")) || bytes.Contains(out, []byte("secret_summary")) {
		t.Error("a secret summary below the depth limit reached the SARIF file")
	}
}

// TestUnitPropertyCut (SEC-14): a unit id is cut at 512 characters in the
// result properties as it is in automationDetails.id.
func TestUnitPropertyCut(t *testing.T) {
	t.Parallel()

	unit := "github.com/acme/" + strings.Repeat("u", 10000)
	f := oneFinding()
	f.Unit = unit

	out, err := Render(withUnits([]string{unit}, f), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	run := decodeLog(t, out).Runs[0]
	want := cut(unit, 512)

	if got := run.Results[0].Properties.Unit; got != want {
		t.Errorf("properties.unit has %d characters, want 512", utf8.RuneCountInString(got))
	}

	if got := run.AutomationDetails.ID; got != "secruna-scan/"+want+"/" {
		t.Errorf("automationDetails.id has %d characters", utf8.RuneCountInString(got))
	}
}

// TestRenderHostileFindings: whatever a finding carries, Render does not panic;
// it returns an error, or a JSON file, the same each time, whose location is a
// relative reference and whose evidence has no secret summary, no nesting
// beyond the limit and no value over 512 characters.
func TestRenderHostileFindings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, evidence, path, text string
		wantErr                    bool
	}{
		{"secret summary", `{"server":"linear","secret_summary":{"prefix4":"abcd"}}`, ".mcp.json", "A hook runs.", false},
		{"summary members in a list", `{"a":[{"prefix4":"abcd","sha256_8":"01234567"}],"b":null}`, "a b/c:d.json", "", false},
		{"deep nesting", strings.Repeat(`[`, 300) + strings.Repeat(`]`, 300), "deep.json", "\x1b[31m\u202e", false},
		{"long strings", `{"` + strings.Repeat("k", 600) + `":"` + strings.Repeat("v", 600) + `"}`, strings.Repeat("p", 600), strings.Repeat("m", 1200), false},
		{"invalid evidence", `{`, "a.json", "\xff", true},
		{"path with a drive", `{}`, "C:/x", "", true},
		{"path above the unit", `{}`, "../x", "", true},
		{"text that is not UTF-8", `{}`, "a.json", "\xff", false},
		{"number no float64 holds", `6666666666E666666`, "a.json", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			finding := oneFinding()
			finding.Evidence, finding.Location.Path, finding.Message, finding.Title = json.RawMessage(tc.evidence), tc.path, tc.text, tc.text
			finding.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: tc.path, StartLine: 1}, Label: tc.text}}

			out, err := Render(oneResult(finding), Options{})
			if (err != nil) != tc.wantErr {
				t.Fatalf("Render: err = %v, want an error: %t", err, tc.wantErr)
			}

			if err != nil {
				if out != nil {
					t.Fatal("output together with an error")
				}

				return
			}

			if again, err := Render(oneResult(finding), Options{}); err != nil || !bytes.Equal(out, again) {
				t.Fatalf("second render differs (err = %v)", err)
			}

			r := decodeLog(t, out).Runs[0].Results[0]

			if u, err := url.Parse(r.Locations[0].PhysicalLocation.ArtifactLocation.URI); err != nil || u.IsAbs() || strings.HasPrefix(u.Path, "/") {
				t.Fatalf("location of %q is not a relative reference: %v", tc.path, err)
			}

			if n := utf8.RuneCountInString(r.Message.Text); n > maxMessage {
				t.Fatalf("message has %d characters", n)
			}

			if len(r.Properties.Evidence) == 0 {
				return
			}

			var ev any

			dec := json.NewDecoder(bytes.NewReader(r.Properties.Evidence))
			dec.UseNumber() // the renderer writes a number as it was

			if err := dec.Decode(&ev); err != nil {
				t.Fatalf("evidence: %v", err)
			}

			walkEvidence(ev, 0, func(s string, depth int) {
				// A key may end with a " (N)" that keeps it apart from an equal one.
				if utf8.RuneCountInString(s) > maxValue+16 || depth > maxEvidenceDepth {
					t.Fatalf("evidence string of %d characters at depth %d", utf8.RuneCountInString(s), depth)
				}
			})

			walkKeys(ev, func(k string) {
				if k == "secret_summary" || k == "prefix4" || k == "sha256_8" {
					t.Fatalf("evidence has the secret-summary member %q", k)
				}
			})
		})
	}
}

// walkKeys calls visit for every object key in v.
func walkKeys(v any, visit func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			visit(k)
			walkKeys(e, visit)
		}
	case []any:
		for _, e := range x {
			walkKeys(e, visit)
		}
	}
}
