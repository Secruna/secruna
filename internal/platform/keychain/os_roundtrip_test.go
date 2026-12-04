// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build keychain_os && (darwin || windows)

package keychain

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// TestOSRoundTrip is acceptance criterion 5: store, load and delete through the real store of a macos-latest or
// windows-latest runner. It writes into the login keychain or Credential Manager of the user who runs it, so it
// runs only with -tags keychain_os (a CI runner), never in make test on a developer machine.
func TestOSRoundTrip(t *testing.T) {
	ctx := context.Background()
	var warn bytes.Buffer
	o := Options{Home: t.TempDir(), Account: "ci-roundtrip-t354", Getenv: func(string) string { return "" }, Warn: &warn}
	t.Cleanup(func() { _ = Delete(context.Background(), o) })

	storage, err := Store(ctx, o, testKey())
	if err != nil || storage != StorageOS {
		t.Fatalf("Store = %q, %v; warning %q", storage, err, warn.String())
	}
	key, storage, err := Load(ctx, PurposeSync, o)
	if err != nil || storage != StorageOS || !key.Equal(testKey()) {
		t.Fatalf("Load = %q, %v", storage, err)
	}
	if err := Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(ctx, PurposeSync, o); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load after Delete: %v", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("the operating-system store fell back: %q", warn.String())
	}
}
