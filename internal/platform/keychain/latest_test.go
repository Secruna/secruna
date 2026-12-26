// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// laterKey is a second fixed key, stored after testKey.
func laterKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2b}, ed25519.SeedSize))
}

// TestLoadReturnsTheKeyStoredLastInTheFile: an item that an earlier Store left in the operating-system store never
// replaces the key that a later Store wrote to the file.
func TestLoadReturnsTheKeyStoredLastInTheFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail    error
		storage string
	}{
		"fallback":    {fail: errors.New("the store is locked")},
		"forced file": {storage: "file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := &memBackend{}
			var warn bytes.Buffer
			o := options(t, b, "", &warn)
			if storage, err := Store(t.Context(), o, testKey()); err != nil || storage != StorageOS {
				t.Fatalf("first Store = %q, %v", storage, err)
			}
			b.fail, o.Getenv = tc.fail, env(tc.storage)
			if storage, err := Store(t.Context(), o, laterKey()); err != nil || storage != StorageFile {
				t.Fatalf("second Store = %q, %v", storage, err)
			}
			// The store answers again and still holds the first key.
			b.fail, o.Getenv = nil, env("")
			warn.Reset()
			key, storage, err := Load(t.Context(), PurposeSync, o)
			if err != nil || storage != StorageFile || !key.Equal(laterKey()) {
				t.Fatalf("Load = %q, %v; want the key stored last, from the file", storage, err)
			}
			if warn.Len() != 0 {
				t.Fatalf("a store that answers was reported as unavailable: %q", warn.String())
			}
		})
	}
}

// TestOSStoreRemovesAnOlderKeyFile: after a Store into the operating-system store no older key is left in the file,
// so a later failure of that store is reported and never answered with the older key.
func TestOSStoreRemovesAnOlderKeyFile(t *testing.T) {
	t.Parallel()
	b := &memBackend{}
	o := options(t, b, "", &bytes.Buffer{})
	if err := writeFile(o.Home, testKey()); err != nil {
		t.Fatal(err)
	}
	if storage, err := Store(t.Context(), o, laterKey()); err != nil || storage != StorageOS {
		t.Fatalf("Store = %q, %v", storage, err)
	}
	if _, err := os.Lstat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the older key file is left: %v", err)
	}
	if key, storage, err := Load(t.Context(), PurposeSync, o); err != nil || storage != StorageOS || !key.Equal(laterKey()) {
		t.Fatalf("Load = %q, %v; want the key stored last", storage, err)
	}
	b.fail = errors.New("the store is locked")
	if key, _, err := Load(t.Context(), PurposeSync, o); !errors.Is(err, b.fail) || key != nil {
		t.Fatalf("Load = %v; want the store failure", err)
	}
}

// TestKeyFileBesideOSItem: a key file that cannot be used is refused although the operating-system store holds an
// item; a directory at that path is not a key that Store wrote and hides nothing.
func TestKeyFileBesideOSItem(t *testing.T) {
	t.Parallel()
	t.Run("corrupt", func(t *testing.T) {
		t.Parallel()
		o := options(t, &memBackend{}, "", &bytes.Buffer{})
		if _, err := Store(t.Context(), o, testKey()); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(keyFile(o)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile(o), []byte("not a key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if key, _, err := Load(t.Context(), PurposeSync, o); err == nil || errors.Is(err, ErrNoKey) || key != nil {
			t.Fatalf("Load beside a corrupt key file: %v", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		t.Parallel()
		o := options(t, &memBackend{}, "", &bytes.Buffer{})
		if err := os.MkdirAll(keyFile(o), 0o700); err != nil {
			t.Fatal(err)
		}
		if storage, err := Store(t.Context(), o, testKey()); err != nil || storage != StorageOS {
			t.Fatalf("Store = %q, %v", storage, err)
		}
		if key, storage, err := Load(t.Context(), PurposeSync, o); err != nil || storage != StorageOS || !key.Equal(testKey()) {
			t.Fatalf("Load = %q, %v", storage, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			return // a path below a file is reported as absent there
		}
		o := options(t, &memBackend{}, "", &bytes.Buffer{})
		if err := os.WriteFile(filepath.Join(o.Home, "control"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if storage, err := Store(t.Context(), o, testKey()); err == nil || storage != "" {
			t.Fatalf("Store = %q, %v; want an error when an older key file cannot be ruled out", storage, err)
		}
		if key, _, err := Load(t.Context(), PurposeSync, o); err == nil || key != nil {
			t.Fatal("Load returned a key when a later key file cannot be ruled out")
		}
	})
}
