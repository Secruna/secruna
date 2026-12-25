// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package discover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/discover/permtest"
)

// A named pipe without a writer that replaces a candidate or a directory
// after it was listed is refused: neither the open nor the read waits for a
// writer.
func TestWalkDoesNotBlockOnSwappedInFifo(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		call func(w *Walker, fsys rootFS, dir string) error
		want error
	}{
		{"candidate", func(w *Walker, fsys rootFS, dir string) error {
			c := &countingFS{inner: fsys, swapOpen: map[string]string{".mcp.json": "pipe"}}
			_, err := w.walk(context.Background(), c, Unit{Root: dir})
			return err
		}, errChanged},
		{"directory", func(_ *Walker, fsys rootFS, _ string) error {
			_, err := fsys.ReadDir("pipe", 1)
			return err
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := tempRoot(t)
			writeFile(t, filepath.Join(dir, ".mcp.json"), "{}")
			pipe := filepath.Join(dir, "pipe")
			permtest.Fifo(t, pipe)
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatalf("OpenRoot: %v", err)
			}
			t.Cleanup(func() { _ = root.Close() })
			w, err := NewWalker(WalkConfig{Patterns: testPatterns()})
			if err != nil {
				t.Fatalf("NewWalker: %v", err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.call(w, rootFS{root}, dir) }()
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				// A writer releases the blocked open, so the test ends.
				if f, err := os.OpenFile(pipe, os.O_RDWR, 0); err == nil {
					defer func() { _ = f.Close() }()
				}
				t.Fatal("the walk waits for a writer of the named pipe")
			}
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
