// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// storedKeyFile stores the test key in the file and returns the options and the content of that file.
func storedKeyFile(t *testing.T) (Options, []byte) {
	t.Helper()
	o := options(t, &memBackend{}, "file", &bytes.Buffer{})
	if _, err := Store(t.Context(), o, testKey()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(keyFile(o))
	if err != nil {
		t.Fatal(err)
	}
	return o, raw
}

// loadContent loads the key from a key file with this content. A refusal returns no key, is not reported as an
// absent key and does not repeat a line of the file.
func loadContent(t *testing.T, o Options, content []byte) (ed25519.PrivateKey, error) {
	t.Helper()
	if err := os.WriteFile(keyFile(o), content, 0o600); err != nil {
		t.Fatal(err)
	}
	key, _, err := Load(t.Context(), PurposeSync, o)
	if err == nil {
		return key, nil
	}
	if key != nil || errors.Is(err, ErrNoKey) {
		t.Fatalf("a refused key file returned a key or was reported as absent: %v", err)
	}
	for line := range strings.Lines(string(content)) {
		if line = strings.TrimSpace(line); len(line) > 8 && strings.Contains(err.Error(), line) {
			t.Fatal("the error repeats the key file")
		}
	}
	return nil, err
}

// TestTruncatedKeyFileRefused cuts a good key file at every byte. Only the final newline may be missing.
func TestTruncatedKeyFileRefused(t *testing.T) {
	t.Parallel()
	o, raw := storedKeyFile(t)
	for n := range raw {
		key, err := loadContent(t, o, raw[:n])
		if whole := n == len(raw)-1; (err == nil) != whole || whole && !key.Equal(testKey()) {
			t.Errorf("Load of the first %d of %d bytes: %v", n, len(raw), err)
		}
	}
}

// TestAlteredKeyFile flips every bit of a good key file in turn. Load refuses the file or returns a whole key: a
// flip inside the seed gives another seed, which the file cannot show.
func TestAlteredKeyFile(t *testing.T) {
	t.Parallel()
	o, raw := storedKeyFile(t)
	refused := 0
	for i := range raw {
		for bit := range 8 {
			altered := slices.Clone(raw)
			altered[i] ^= 1 << bit
			key, err := loadContent(t, o, altered)
			switch {
			case err != nil:
				refused++
			case len(key) != ed25519.PrivateKeySize || !key.Equal(ed25519.NewKeyFromSeed(key.Seed())):
				t.Errorf("byte %d, bit %d: Load returned a key that does not fit its seed", i, bit)
			}
		}
	}
	if refused == 0 {
		t.Fatal("no altered key file was refused")
	}
}

// TestKeyFileSizeLimit: a good key is refused when the file is longer than the limit, not read up to it.
func TestKeyFileSizeLimit(t *testing.T) {
	t.Parallel()
	o, raw := storedKeyFile(t)
	for size, ok := range map[int]bool{maxKeyFile: true, maxKeyFile + 1: false, 16 * maxKeyFile: false} {
		padded := append(slices.Clone(raw), bytes.Repeat([]byte("\n"), size-len(raw))...)
		if key, err := loadContent(t, o, padded); (err == nil) != ok || ok && !key.Equal(testKey()) {
			t.Errorf("Load of a good key in a file of %d bytes: %v; want it loaded: %v", size, err, ok)
		}
	}
}
