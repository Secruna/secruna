// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package npmscripts

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type manifestReader struct{ read int }

func (r *manifestReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	r.read += len(p)
	if r.read > maxManifest+1 {
		return 0, io.ErrUnexpectedEOF
	}
	return len(p), nil
}

func TestManifestReadIsBounded(t *testing.T) {
	t.Parallel()

	r := &manifestReader{}
	if _, err := readManifest(r); !errors.Is(err, errTooLarge) {
		t.Fatalf("unbounded input: %v", err)
	}
	if r.read != maxManifest+1 {
		t.Fatalf("read %d bytes, want %d", r.read, maxManifest+1)
	}
}

func TestManifestSizeLimit(t *testing.T) {
	t.Parallel()

	for _, size := range []int{maxManifest, maxManifest + 1, 2 * maxManifest} {
		file := filepath.Join(t.TempDir(), "package.json")
		if err := os.WriteFile(file, []byte("{}"+strings.Repeat(" ", size-2)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := hooksOf(file)
		if size == maxManifest && err != nil || size > maxManifest && !errors.Is(err, errTooLarge) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

func FuzzManifest(f *testing.F) {
	for _, seed := range []string{`{}`, `null`, `{"scripts":{"prepare":"x"}}`, `{"gypfile":true}`, `{"scripts":[]}`, strings.Repeat("[", 10001)} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file := filepath.Join(t.TempDir(), "package.json")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := hooksOf(file)
		again, againErr := hooksOf(file)
		if (err == nil) != (againErr == nil) || !slices.Equal(got, again) {
			t.Fatal("manifest result is not deterministic")
		}
		if len(data) > maxManifest && !errors.Is(err, errTooLarge) {
			t.Fatal("oversized manifest was not refused")
		}
		if strings.TrimSpace(string(data)) == "null" && err == nil {
			t.Fatal("null manifest was accepted")
		}
	})
}
