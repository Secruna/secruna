// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package feed_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
)

// TestUpdatePartialWritePreservesTarget forces a real short write using the child
// process's file-size limit (RLIMIT_FSIZE, which Windows does not have). A direct
// write to LocalFile must fail this test.
func TestUpdatePartialWritePreservesTarget(t *testing.T) {
	if len(os.Args) >= 3 && os.Args[len(os.Args)-2] == "--limited-feed-write" {
		limitedFeedWrite(t, os.Args[len(os.Args)-1])
		return
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, existing := range []bool{false, true} {
		name := "absent"
		if existing {
			name = "existing"
		}

		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			current := signedFeed(t, 3, "2026-11-20T10:00:00.000Z")
			var wantFiles []string
			if existing {
				putLocal(t, home, current)
				wantFiles = []string{"feed.dsse.json"}
			}

			// POSIX sh sets the limit only in the helper, never in the test runner.
			// "$@" passes the binary path as an argument, not as shell source.
			cmd := exec.CommandContext(t.Context(), "sh", "-c", `ulimit -f 1 && exec "$@"`,
				"sh", self, "-test.run=^TestUpdatePartialWritePreservesTarget$", "-test.v", "--", "--limited-feed-write", home)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("limited writer: %v\n%s", err, out)
			}
			t.Logf("limited writer:\n%s", out)

			if diff := cmp.Diff(wantFiles, files(t, home)); diff != "" {
				t.Errorf("files after partial write (-want +got):\n%s", diff)
			}
			data, err := os.ReadFile(localPath(home))
			if existing {
				if err != nil || !bytes.Equal(data, current) {
					t.Errorf("partial write changed the existing feed (err %v)", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Errorf("partial feed installed: read error %v", err)
			}
		})
	}
}

func limitedFeedWrite(t *testing.T, home string) {
	t.Helper()

	// Whitespace enlarges the envelope without changing its signed payload.
	newer := append(signedFeed(t, 4, "2026-11-24T10:00:00.000Z"), bytes.Repeat([]byte("\n"), 8192)...)
	probe := filepath.Join(t.TempDir(), "probe")
	f, err := os.Create(probe)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := f.Write(newer)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	if writeErr == nil || n <= 0 || n >= len(newer) {
		t.Fatalf("file-size limit did not force a partial write: n=%d, err=%v", n, writeErr)
	}
	t.Logf("partial write confirmed: %d of %d bytes", n, len(newer))

	o, _ := serve(t, body(newer))
	o.Home = home
	if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrWrite) {
		t.Fatalf("partial write: error %v; want ErrWrite", err)
	}
}

// TestUpdateRefusesALinkedFeedDirectory: a symbolic link in place of the feed directory is not followed. The update
// ends in ErrWrite; the mode and the content of the directory behind the link stay as they were, and a missing one
// is not created. Both entry points write below the same directory.
func TestUpdateRefusesALinkedFeedDirectory(t *testing.T) {
	for name, update := range map[string]func(feed.UpdateOptions) error{
		"Update":          func(o feed.UpdateOptions) error { _, err := feed.Update(t.Context(), o); return err },
		"UpdateInUseWith": func(o feed.UpdateOptions) error { _, err := feed.UpdateInUseWith(t.Context(), o); return err },
	} {
		for _, dangling := range []bool{false, true} {
			o := serveKeySet(t, v01Set(t), string(signedFeed(t, 5, newFeedDate)))
			target := filepath.Join(t.TempDir(), "elsewhere")

			if !dangling {
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.Chmod(target, 0o755); err != nil { // independent of the umask
					t.Fatal(err)
				}
			}

			link := filepath.Join(o.Home, "feed")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}

			if err := update(o); !errors.Is(err, feed.ErrWrite) {
				t.Errorf("%s, dangling %v: error %v; want ErrWrite", name, dangling, err)
			}

			if fi, err := os.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				t.Errorf("%s, dangling %v: the link was replaced (err %v)", name, dangling, err)
			}

			fi, err := os.Stat(target)
			if dangling {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s: the missing target was created (err %v)", name, err)
				}

				continue
			}

			if err != nil || fi.Mode().Perm() != 0o755 {
				t.Errorf("%s: mode of the target %v (err %v), want 0755", name, fi.Mode().Perm(), err)
			}

			if diff := cmp.Diff([]string(nil), files(t, o.Home)); diff != "" {
				t.Errorf("%s: files written through the link (-want +got):\n%s", name, diff)
			}
		}
	}
}
