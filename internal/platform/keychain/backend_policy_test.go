// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

// strictBackend models a reachable service refusing access: it must not select the file.
type strictBackend struct{ memBackend }

func (*strictBackend) fallbackAllowed(error) bool { return false }

func TestReachableServiceDoesNotFallBack(t *testing.T) {
	for _, operation := range []string{"store", "load"} {
		t.Run(operation, func(t *testing.T) {
			b := &strictBackend{memBackend{fail: errors.New("{{secret:backend-error:1}}")}}
			var warning bytes.Buffer
			o := options(t, b, "", &warning)
			if operation == "store" {
				if storage, err := Store(t.Context(), o, testKey()); err == nil || storage != "" {
					t.Fatalf("reachable service failure wrote fallback: %s, %v", storage, err)
				}
				if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("file was created")
				}
			} else {
				if err := writeFile(o.Home, testKey()); err != nil {
					t.Fatal(err)
				}
				if key, storage, err := Load(t.Context(), PurposeSync, o); err == nil || key != nil || storage != "" {
					t.Fatal("reachable service failure read fallback")
				}
			}
			if warning.Len() != 0 {
				t.Fatal("refusal was reported as fallback")
			}
		})
	}
}

func TestFileKeySurvivesServiceBecomingAvailable(t *testing.T) {
	var warning bytes.Buffer
	b := &memBackend{fail: errUnavailable}
	o := options(t, b, "", &warning)
	if storage, err := Store(t.Context(), o, testKey()); err != nil || storage != StorageFile {
		t.Fatalf("Store: %s, %v", storage, err)
	}
	// The service now answers, but this account was enrolled into the file store.
	o.Backend = &strictBackend{}
	warning.Reset()
	for _, purpose := range []Purpose{PurposeSync, PurposeApprover, PurposeDoctor, PurposeLogout, PurposeScanUpload} {
		key, storage, err := Load(t.Context(), purpose, o)
		if err != nil || storage != StorageFile || !key.Equal(testKey()) {
			t.Fatalf("Load(%s): %s, %v", purpose, storage, err)
		}
	}
	if warning.Len() != 0 {
		t.Fatal("an absent item was reported as an unavailable service")
	}
	if err := os.Remove(keyFile(o)); err != nil {
		t.Fatal(err)
	}
	if key, _, err := Load(t.Context(), PurposeSync, o); !errors.Is(err, ErrNoKey) || key != nil {
		t.Fatal("absent key did not return ErrNoKey")
	}
}
