// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestValidateBoundsDepth: a document may nest MaxDocumentDepth arrays and
// objects; one level more is refused before it is decoded. Brackets in strings
// and containers beside each other do not count.
func TestValidateBoundsDepth(t *testing.T) {
	t.Parallel()

	sch, err := jsonschema.NewCompiler().Compile(metaschema)
	if err != nil {
		t.Fatal(err)
	}

	// The metaschema accepts any value below "default".
	v := &Validator{name: "any", schema: sch}
	doc := func(value string) []byte { return []byte(`{"default":` + value + `}`) }

	const inner = MaxDocumentDepth - 1 // the levels below the object of doc

	arrays := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	objects := func(n int) string { return strings.Repeat(`{"a":`, n) + "0" + strings.Repeat("}", n) }

	tests := []struct {
		name string
		doc  []byte
		want error
	}{
		{"arrays at the limit", doc(arrays(inner)), nil},
		{"arrays over the limit", doc(arrays(inner + 1)), ErrTooDeep},
		{"objects at the limit", doc(objects(inner)), nil},
		{"objects over the limit", doc(objects(inner + 1)), ErrTooDeep},
		{"brackets in a string", doc(`"` + strings.Repeat("[", 2*MaxDocumentDepth) + `"`), nil},
		{"brackets after an escaped quote", doc(`"\"` + strings.Repeat("{", 2*MaxDocumentDepth) + `"`), nil},
		{"nesting after an escaped backslash", doc(`["\\",` + arrays(inner) + `]`), ErrTooDeep},
		{"siblings", doc("[" + strings.Repeat("[],", 2*MaxDocumentDepth) + "[]]"), nil},
		{"closing brackets first", []byte(strings.Repeat("]", 4) + arrays(MaxDocumentDepth)), ErrNotJSON},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := v.Validate(tt.doc); !errors.Is(err, tt.want) {
				t.Errorf("Validate = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestProblemsAreCapped: an error lists the first maxProblems problems in
// sorted order and counts the rest; at the cap nothing is counted.
func TestProblemsAreCapped(t *testing.T) {
	t.Parallel()

	for _, extra := range []int{0, 1, 7} {
		t.Run(fmt.Sprintf("%d over the cap", extra), func(t *testing.T) {
			t.Parallel()

			doc := scanConfigExample(t)

			var want []Problem

			for i := range maxProblems + extra {
				key := fmt.Sprintf("x_%02d", i)
				doc = withMember(t, doc, key, true)

				if i < maxProblems {
					want = append(want, Problem{Pointer: "/" + key, Keyword: "additionalProperties"})
				}
			}

			err := Validate(ScanConfigV1, doc)

			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Validate = %v, want a *ValidationError", err)
			}

			if !slices.Equal(verr.Problems, want) || verr.Omitted != extra {
				t.Errorf("Problems = %+v, Omitted = %d, want %+v, %d", verr.Problems, verr.Omitted, want, extra)
			}

			suffix := fmt.Sprintf("; and %d more", extra)
			if got := strings.HasSuffix(err.Error(), suffix); got != (extra > 0) {
				t.Errorf("Error() = %q; ends in %q: %v, want %v", err, suffix, got, extra > 0)
			}
		})
	}
}

// TestFormatIsAsserted: a date that is not in the calendar is refused, although
// draft 2020-12 makes "format" an annotation. The policy language v1 is frozen,
// so a reference that is not a URI stays valid there.
func TestFormatIsAsserted(t *testing.T) {
	t.Parallel()

	// result returns the example result with one finding moved to suppressed.
	result := func(expires string) []byte {
		var doc struct {
			Findings []json.RawMessage `json:"findings"`
		}

		orig := readFile(t, examplesDir+"/scan-result.json")
		if err := json.Unmarshal(orig, &doc); err != nil {
			t.Fatal(err)
		}

		return withMember(t, orig, "suppressed", []any{map[string]any{
			"finding": doc.Findings[0],
			"suppression": map[string]any{
				"rule": "SCN-101", "reason": "Reviewed.", "expires": expires, "source": ".secruna/scan.yaml",
			},
		}})
	}

	if err := Validate(ScanV1, result("2028-02-29")); err != nil {
		t.Errorf("leap day: Validate = %v, want nil", err)
	}

	want := []Problem{{Pointer: "/suppressed/0/suppression/expires", Keyword: "format"}}

	for _, expires := range []string{"2027-02-29", "2027-13-01", "2027-1-1", "tomorrow", "", marker} {
		err := Validate(ScanV1, result(expires))

		var verr *ValidationError
		if !errors.As(err, &verr) || !reflect.DeepEqual(verr.Problems, want) {
			t.Errorf("expires %q: Validate = %v, want exactly %+v", expires, err, want)

			continue
		}

		if strings.Contains(err.Error(), marker) {
			t.Errorf("error text echoes the rejected value: %s", err)
		}
	}

	var policy map[string]any
	if err := json.Unmarshal(yamlFile(t, policyExamplesDir+"/01-baseline.yaml"), &policy); err != nil {
		t.Fatal(err)
	}

	policy["rules"].([]any)[0].(map[string]any)["references"] = []any{"not a URI"}

	doc, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}

	if err := Validate(PolicyV1, doc); err != nil {
		t.Errorf("policy reference that is not a URI: Validate = %v, want nil", err)
	}
}
