// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package feed_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
)

// TestLocalFeedMustBeARegularFile (hardening of the local read): the local candidate is read only when the path
// itself is a regular file. A symbolic link, even to a validly signed feed of a higher version, a named pipe
// (which would block the read) and a directory are ignored with feed_invalid; the embedded feed stays in use.
func TestLocalFeedMustBeARegularFile(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"symlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			path := filepath.Join(home, filepath.FromSlash(feed.LocalFile))

			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}

			var err error

			switch kind {
			case "symlink":
				target := filepath.Join(home, "elsewhere.dsse.json")
				if err = os.WriteFile(target, signedFeed(t, 9, "2026-11-20T10:00:00.000Z"), 0o600); err == nil {
					err = os.Symlink(target, path)
				}
			case "fifo":
				err = syscall.Mkfifo(path, 0o600)
			case "directory":
				err = os.Mkdir(path, 0o700)
			}

			if err != nil {
				t.Fatalf("create the %s: %v", kind, err)
			}

			got := selectFeed(t, feed.Options{Keys: testKeys(t), Embedded: embedded(t), Home: home, Today: today})
			if diff := cmp.Diff(embeddedState("feed_invalid"), got); diff != "" {
				t.Errorf("selection (-want +got):\n%s", diff)
			}
		})
	}
}
