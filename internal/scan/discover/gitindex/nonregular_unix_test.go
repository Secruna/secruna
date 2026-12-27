// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package gitindex

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/discover/permtest"
)

// TestNonRegularGitFilesFailClosed: a git file that is not a regular file
// after links (a device, a FIFO, a directory) is refused before it is opened
// (NFR-1.3). The test
// uses /dev/null, which this package can reach without syscall: before the
// guard, a config linked to it read as empty, defaulted to SHA-1 and the index
// was "read". Every git file (.git file, commondir, config, shared index) is
// read through readLimited.
func TestNonRegularGitFilesFailClosed(t *testing.T) {
	t.Parallel()
	if fi, err := os.Stat(os.DevNull); err != nil || fi.Mode().IsRegular() {
		t.Fatalf("%s unusable as a non-regular file: %v", os.DevNull, err)
	}
	files, err := Synthesize(Spec{Tracked: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	root := writeRepo(t, Files{Index: files.Index})
	config := filepath.Join(root, ".git", "config")
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(os.DevNull, config); err != nil {
		t.Fatal(err)
	}
	ix := Load(context.Background(), root)
	if ix.State != StateUnreadable || ix.Code != CodeUnreadable || ix.Tracked("x") != TrackedUnknown {
		t.Errorf("config linked to %s: state %q code %q, want unreadable %q", os.DevNull, ix.State, ix.Code, CodeUnreadable)
	}

	link := filepath.Join(t.TempDir(), "commondir")
	if err := os.Symlink(os.DevNull, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{os.DevNull, link, t.TempDir()} {
		if _, err := readLimited(name, maxGitFileBytes); !errors.Is(err, errNotRegular) {
			t.Errorf("readLimited(non-regular) error %v, want errNotRegular", err)
		}
	}
}

// TestSwappedInFifoDoesNotBlock: a git file that is replaced by a named pipe
// without a writer after it was checked is refused; the open does not wait for
// a writer.
func TestSwappedInFifoDoesNotBlock(t *testing.T) {
	t.Parallel()
	pipe := filepath.Join(t.TempDir(), "index")
	permtest.Fifo(t, pipe)
	done := make(chan error, 1)
	go func() {
		f, err := openRegular(pipe)
		if err == nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errNotRegular) {
			t.Errorf("err = %v, want errNotRegular", err)
		}
	case <-time.After(10 * time.Second):
		// A writer releases the blocked open, so the test ends.
		if f, err := os.OpenFile(pipe, os.O_RDWR, 0); err == nil {
			defer func() { _ = f.Close() }()
		}
		t.Fatal("the open waits for a writer of the named pipe")
	}
}
