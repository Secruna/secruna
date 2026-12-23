// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// TestValidatorMatchesValidate checks that one compiled Validator, used for many
// documents at once, gives the result Validate gives for each of them.
func TestValidatorMatchesValidate(t *testing.T) {
	t.Parallel()

	scanConfig := readFile(t, "testdata/scan.json")

	docs := map[string][]byte{
		"valid":          scanConfig,
		"unknown member": withMember(t, scanConfig, "x_unknown", true),
		"wrong value":    withMember(t, scanConfig, "fail_on", marker),
		"not JSON":       []byte(`{`),
		"empty":          nil,
		"two documents":  []byte(`{} {}`),
		"too large":      []byte(strings.Repeat(" ", MaxDocumentSize+1)),
	}

	v, err := NewValidator(ScanConfigV1)
	if err != nil {
		t.Fatalf("NewValidator = %v, want nil", err)
	}

	var wg sync.WaitGroup

	for name, doc := range docs {
		want := Validate(ScanConfigV1, doc)
		if (want == nil) != (name == "valid") {
			t.Fatalf("%s: Validate = %v", name, want)
		}

		for range 4 {
			wg.Go(func() {
				if got := v.Validate(doc); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: Validator.Validate = %v, want %v", name, got, want)
				}
			})
		}
	}

	wg.Wait()
}

// TestValidatorFailsClosed: an unknown schema name gives no Validator, and a
// Validator that was not built by NewValidator accepts nothing.
func TestValidatorFailsClosed(t *testing.T) {
	t.Parallel()

	if v, err := NewValidator("no-such-schema"); v != nil || !errors.Is(err, ErrUnknownSchema) {
		t.Errorf("NewValidator = %v, %v, want nil, %v", v, err, ErrUnknownSchema)
	}

	var none *Validator
	for name, v := range map[string]*Validator{"nil": none, "zero": {}} {
		if err := v.Validate(readFile(t, "testdata/scan.json")); !errors.Is(err, ErrUnknownSchema) {
			t.Errorf("%s Validator: Validate = %v, want %v", name, err, ErrUnknownSchema)
		}
	}
}
