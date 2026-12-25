// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

func TestRunCopiesByteForByte(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for _, dir := range []string{designDir, publishedDir, embedDir} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	for i, name := range files() {
		data := []byte{'{', byte('a' + i), '}', '\n'}
		if err := os.WriteFile(filepath.Join(root, designDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var stderr bytes.Buffer
	if code := run(root, io.Discard, &stderr); code != 0 {
		t.Fatalf("run = %d (%s), want 0", code, stderr.String())
	}

	for i, name := range files() {
		want := []byte{'{', byte('a' + i), '}', '\n'}

		for _, dir := range []string{publishedDir, embedDir} {
			got, err := os.ReadFile(filepath.Join(root, dir, name))
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(got, want) {
				t.Errorf("%s/%s = %q, want %q", dir, name, got, want)
			}
		}
	}
}

// TestFilesAreTheEmbeddedSchemas: a schema that is embedded but not in the list
// would keep its old bytes when the design copy changes.
func TestFilesAreTheEmbeddedSchemas(t *testing.T) {
	t.Parallel()

	var want []string
	for _, name := range schema.Names() {
		want = append(want, name+".schema.json")
	}

	if got := files(); !slices.Equal(got, want) {
		t.Errorf("files() = %q, want the embedded schemas %q", got, want)
	}
}

func TestRunRefusesAMissingSource(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	if code := run(t.TempDir(), io.Discard, &stderr); code != 2 {
		t.Fatalf("run = %d, want 2", code)
	}

	if stderr.Len() == 0 {
		t.Error("no message on stderr")
	}
}
