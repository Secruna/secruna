// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// marker stands for a rejected value that must never reach an error message
// (acceptance criterion 5; SEC-4: an error never echoes the input).
const marker = "MARKER-VALUE-1"

// TestErrorsNeverEchoTheRejectedValue feeds documents whose rejected value is
// the marker through every error path of Validate and checks that no error
// text, and no field of a ValidationError, holds the marker.
func TestErrorsNeverEchoTheRejectedValue(t *testing.T) {
	t.Parallel()

	scanConfig := scanConfigExample(t)
	result := readFile(t, examplesDir+"/scan-result.json")

	tests := []struct {
		name    string
		schema  string
		doc     []byte
		wantErr error // nil: any *ValidationError
	}{
		{"enum", ScanConfigV1, withMember(t, scanConfig, "fail_on", marker), nil},
		{"const", ScanConfigV1, withMember(t, scanConfig, "schema", marker), nil},
		{"type", ScanConfigV1, withMember(t, scanConfig, "walk", marker), nil},
		{"result const", ScanV1, withMember(t, result, "schema", marker), nil},
		{"array item pattern", ScanConfigV1, withMember(t, scanConfig, "rules", map[string]any{"exclude": []any{marker}}), nil},
		{"nested object", BaselineV1, []byte(`{"schema":"` + marker + `","tool_version":"` + marker + `"}`), nil},
		{"feed", FeedV1, []byte(`{"schema":"secruna.feed/v1","feed_version":"` + marker + `"}`), nil},
		{"not JSON", ScanConfigV1, []byte(`{"schema": ` + marker + `}`), ErrNotJSON},
		{"string not closed", ScanConfigV1, []byte(`{"schema": "` + marker), ErrNotJSON},
		{"trailing data", ScanConfigV1, append(append([]byte{}, scanConfig...), []byte(" "+marker)...), ErrNotJSON},
		{"unknown schema name", marker, scanConfig, ErrUnknownSchema},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(tt.schema, tt.doc)
			if err == nil {
				t.Fatal("Validate = nil, want an error")
			}

			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate = %v, want %v", err, tt.wantErr)
			}

			var verr *ValidationError
			if tt.wantErr == nil && !errors.As(err, &verr) {
				t.Errorf("Validate = %v, want a *ValidationError", err)
			}

			t.Logf("%s", err)

			for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
				if strings.Contains(text, marker) {
					t.Errorf("error text echoes the rejected value: %s", text)
				}
			}
		})
	}
}

// TestValidateFailsClosed checks that absent, oversized or unparsable input
// and an unknown schema name are errors, never a pass (SEC-9, S4).
func TestValidateFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		schema string
		doc    []byte
		want   error
	}{
		{"nil document", ScanConfigV1, nil, ErrNotJSON},
		{"empty document", ScanConfigV1, []byte(" \n"), ErrNotJSON},
		{"two documents", ScanConfigV1, []byte(`{} {}`), ErrNotJSON},
		{"too large", ScanConfigV1, []byte(`"` + strings.Repeat("a", MaxDocumentSize) + `"`), ErrTooLarge},
		{"depth bomb", ScanConfigV1, []byte(strings.Repeat("[", 1<<20)), ErrTooDeep},
		{"empty schema name", "", []byte(`{}`), ErrUnknownSchema},
		{"schema file name in place of the name", "scan-v1.schema.json", []byte(`{}`), ErrUnknownSchema},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if err := Validate(tt.schema, tt.doc); !errors.Is(err, tt.want) {
				t.Fatalf("Validate = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestErrorBoundsMemberNames checks that a member name, which is content of the
// document, reaches the error text cut and without control characters, while
// Problem.Pointer keeps the exact pointer for callers that look it up.
func TestErrorBoundsMemberNames(t *testing.T) {
	t.Parallel()

	scanConfig := scanConfigExample(t)

	atLimit := strings.Repeat("k", maxTokenRunes)

	tests := []struct {
		name string
		key  string
		want string // the pointer as the error text prints it
	}{
		{"short", "x_unknown", "/x_unknown"},
		{"at the limit", atLimit, "/" + atLimit},
		{"over the limit", atLimit + marker, "/" + atLimit + "..."},
		{"multi-byte runes", strings.Repeat("é", maxTokenRunes+1), "/" + strings.Repeat("é", maxTokenRunes) + "..."},
		{"control characters", "a\x1b[2J\r\nb", "/a?[2J??b"},
		{"separator in the name", "a/b~c", "/a~1b~0c"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(ScanConfigV1, withMember(t, scanConfig, tt.key, true))

			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Validate = %v, want a *ValidationError", err)
			}

			want := "schema: document does not match " + ScanConfigV1 + ": " + tt.want + " (additionalProperties)"
			if got := err.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}

			if len(verr.Problems) != 1 || verr.Problems[0].Pointer != "/"+escape(tt.key) {
				t.Errorf("Problems = %+q, want the exact pointer of %q", verr.Problems, tt.key)
			}
		})
	}
}

// FuzzValidate checks for every embedded schema that validation never panics
// and that the marker reaches an error text only as part of a pointer (a member
// name, which criterion 3 requires), never as a value (S2, SEC-4).
func FuzzValidate(f *testing.F) {
	f.Add([]byte(`{"schema":"secruna.scan-config/v1","fail_on":"` + marker + `"}`))
	f.Add([]byte(`{"schema":"secruna.scan-config/v1","suppress":[{"rule":"` + marker + `"}]}`))
	f.Add([]byte(`{"schema":"secruna.scan/v1","suppressed":[{"suppression":{"expires":"` + marker + `"}}]}`))
	f.Add([]byte(`{"schema":"secruna.lock/v1","lock_version":1,"servers":[{"name":"` + marker + `"}]}`))
	f.Add([]byte(`{"schema":"secruna.policy/v1","rules":[{"id":"` + marker + `"}]}`))
	f.Add([]byte(`{"schema": ` + marker + `}`))
	f.Add([]byte(`[[[[[[[[`))

	validators := make(map[string]*Validator)

	for _, name := range Names() {
		v, err := NewValidator(name)
		if err != nil {
			f.Fatal(err)
		}

		validators[name] = v
	}

	f.Fuzz(func(t *testing.T, doc []byte) {
		for name, v := range validators {
			if err := v.Validate(doc); markerOutsidePointers(err) {
				t.Fatalf("%s: error text echoes a value: %s", name, err)
			}
		}
	})
}

// markerOutsidePointers reports whether the text of err holds the marker more
// often than the printed pointers account for, that is, whether the marker
// appears as an echoed value somewhere besides a member name.
func markerOutsidePointers(err error) bool {
	if err == nil {
		return false
	}

	inText := strings.Count(err.Error(), marker)
	if inText == 0 {
		return false
	}

	// Error prints every Problem's pointer once; the marker cannot overlap
	// itself, so the counts add up.
	inPointers := 0

	var verr *ValidationError
	if errors.As(err, &verr) {
		for _, p := range verr.Problems {
			inPointers += strings.Count(p.Pointer, marker)
		}
	}

	return inText > inPointers
}

// TestMarkerOutsidePointers checks the fuzz property itself: a marker inside
// a pointer is allowed, but the same marker echoed beside it is still caught.
func TestMarkerOutsidePointers(t *testing.T) {
	t.Parallel()

	inPointer := &ValidationError{
		Schema:   ScanConfigV1,
		Problems: []Problem{{Pointer: "/" + marker, Keyword: "additionalProperties"}},
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"no marker", errors.New("schema: bad"), false},
		{"marker as value", errors.New("schema: bad " + marker), true},
		{"marker only in a pointer", inPointer, false},
		{"marker in a pointer and echoed beside it", fmt.Errorf("%w: value %s", inPointer, marker), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := markerOutsidePointers(tt.err); got != tt.want {
				t.Errorf("markerOutsidePointers(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
