// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows && keychain_os

package keychain

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

// readTarget reads the generic credential with exactly this target name through CredReadW, independent of the
// backend's own target construction. found is false for ERROR_NOT_FOUND; any other failure ends the test.
func readTarget(t *testing.T, target string) (blob string, found bool) {
	t.Helper()
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		t.Fatal(err)
	}
	var c *credential
	if r, _, e := advapi("CredReadW").Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&c))); r == 0 { //nolint:gosec // G103: Win32 pointer arguments
		if errors.Is(e, errorNotFound) {
			return "", false
		}
		t.Fatalf("CredReadW(%q): %v", target, e)
	}
	defer func() { _, _, _ = advapi("CredFree").Call(uintptr(unsafe.Pointer(c))) }() //nolint:gosec // G103: Win32 pointer argument
	return string(unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)), true        //nolint:gosec // G103: the blob CredReadW returned
}

// TestCredentialManagerRoundTrip (guard-runtime §14.2 and §16, FR-5.17): on Windows the device key goes into
// Credential Manager as a generic credential with the target "com.secruna.device:<device_id>" holding base64 of
// the 32-byte seed; no file fallback is written; Load returns the same key from the operating-system store; and
// Delete removes the target. It writes into the Credential Manager of the user who runs it, so it runs only with
// -tags keychain_os on a windows-latest runner.
func TestCredentialManagerRoundTrip(t *testing.T) {
	ctx := context.Background()
	const account = "dev_ci_credman_roundtrip"
	target := "com.secruna.device:" + account
	home := t.TempDir()
	var warn bytes.Buffer
	o := Options{Home: home, Account: account, Getenv: func(string) string { return "" }, Warn: &warn}
	t.Cleanup(func() { _ = Delete(context.Background(), o) })

	if storage, err := Store(ctx, o, testKey()); err != nil || storage != StorageOS {
		t.Fatalf("Store = %q, %v; warning %q", storage, err, warn.String())
	}
	blob, found := readTarget(t, target)
	if !found {
		t.Fatalf("no credential with the target %q after Store", target)
	}
	if want := base64.StdEncoding.EncodeToString(testKey().Seed()); blob != want {
		t.Fatalf("credential blob is not base64 of the seed")
	}
	if _, err := os.Stat(filepath.Join(home, "control", "device.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file fallback written next to the Credential Manager item: %v", err)
	}

	key, storage, err := Load(ctx, PurposeSync, o)
	if err != nil || storage != StorageOS || !key.Equal(testKey()) {
		t.Fatalf("Load = %q, %v; want the stored key from the operating-system store", storage, err)
	}

	if err := Delete(ctx, o); err != nil {
		t.Fatal(err)
	}
	if _, found := readTarget(t, target); found {
		t.Fatalf("the target %q is still present after Delete", target)
	}
	if _, _, err := Load(ctx, PurposeSync, o); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Load after Delete: %v; want ErrNoKey", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("the operating-system store fell back: %q", warn.String())
	}
}
