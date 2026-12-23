// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format of the test tree.
	"encoding/hex"
	"errors"
	"io/fs"
	"strconv"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// gitID is the git object name of a blob in a SHA-1 repository.
func gitID(content []byte) string {
	h := sha1.New() //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(content)) + "\x00"))
	_, _ = h.Write(content)

	return hex.EncodeToString(h.Sum(nil))
}

// TestFollowedReadOfAnUnfetchedFile: a file that a configuration names and
// whose content organisation mode cannot fetch (over the size limit, a
// symbolic link, or not listed by a truncated tree below a directory it did
// not walk) is not read as absent: the error is ErrNotFetched, never
// fs.ErrNotExist, and nothing is requested. A truncated tree lists the top
// level and the configuration directories entirely, so a name there that
// it does not list is absent, as in a complete tree. A listed file is
// tracked, a symbolic link among them; one that may exist unlisted is
// unknown, never untracked.
func TestFollowedReadOfAnUnfetchedFile(t *testing.T) {
	t.Parallel()

	script := []byte("#!/bin/sh\necho ok\n")
	entries := []Entry{
		{Path: "scripts/run.sh", Mode: "100755", Type: "blob", SHA: gitID(script), Size: int64(len(script))},
		{Path: "scripts/big.sh", Mode: "100644", Type: "blob", SHA: gitID(nil), Size: MaxBlob + 1},
		{Path: "scripts/link.sh", Mode: "120000", Type: "blob", SHA: gitID([]byte("run.sh")), Size: 6},
	}

	for _, tc := range []struct {
		name      string
		truncated bool
		path      string
		err       error // nil: the read returns the script
		tracked   gitindex.Tracked
	}{
		{"listed", false, "scripts/run.sh", nil, gitindex.TrackedTrue},
		{"over the size limit", false, "scripts/big.sh", ErrNotFetched, gitindex.TrackedTrue},
		{"symbolic link", false, "scripts/link.sh", ErrNotFetched, gitindex.TrackedTrue},
		{"absent from a complete tree", false, "scripts/absent.sh", fs.ErrNotExist, gitindex.TrackedFalse},
		{"unlisted in a truncated tree", true, "tools/lint.sh", ErrNotFetched, gitindex.TrackedUnknown},
		{"unlisted at the top level of a truncated tree", true, "absent.sh", fs.ErrNotExist, gitindex.TrackedFalse},
		{"unlisted below .github of a truncated tree", true, ".github/absent.sh", fs.ErrNotExist, gitindex.TrackedFalse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tree := Tree{SHA: "tree", Entries: entries, Truncated: tc.truncated}
			if tc.truncated {
				tree.Entries = nil // the truncated tree did not walk scripts/
			}

			src, err := discover.NewMemSource(nil)
			if err != nil {
				t.Fatal(err)
			}

			asked := 0
			f := newFollower(tree, src, func(name string) ([]byte, error) {
				asked++
				if name != "scripts/run.sh" {
					t.Errorf("fetched %s", name)
				}

				return script, nil
			})

			data, err := f.read(tc.path, 1<<20)

			switch {
			case tc.err == nil && (err != nil || string(data) != string(script)):
				t.Errorf("read: %q, error %v; want the script", data, err)
			case tc.err != nil && !errors.Is(err, tc.err):
				t.Errorf("read: error %v, want %v", err, tc.err)
			case errors.Is(tc.err, ErrNotFetched) && errors.Is(err, fs.ErrNotExist):
				t.Errorf("read: error %v reads as absent", err)
			case tc.err != nil && asked != 0:
				t.Errorf("%d fetches for a file that is not fetched", asked)
			}

			if got := f.tracked(tc.path); got != tc.tracked {
				t.Errorf("tracked = %v, want %v", got, tc.tracked)
			}
		})
	}
}

// TestFollowedReadOfAnotherCommit: a followed file whose fetched content is
// not the blob that the tree lists (the branch moved after the tree was
// read) fails the read and the repository; it is not scanned.
func TestFollowedReadOfAnotherCommit(t *testing.T) {
	t.Parallel()

	listed := []byte("#!/bin/sh\necho listed\n")
	tree := Tree{SHA: "tree", Entries: []Entry{{Path: "run.sh", Mode: "100644", Type: "blob", SHA: gitID(listed), Size: int64(len(listed))}}}

	src, err := discover.NewMemSource(nil)
	if err != nil {
		t.Fatal(err)
	}

	f := newFollower(tree, src, func(string) ([]byte, error) { return []byte("#!/bin/sh\necho moved\n"), nil })

	if data, err := f.read("run.sh", 1<<20); !errors.Is(err, ErrContentChanged) || data != nil {
		t.Errorf("read: %q, error %v; want ErrContentChanged", data, err)
	}

	if !errors.Is(f.err, ErrContentChanged) {
		t.Errorf("the repository's error is %v, want ErrContentChanged", f.err)
	}
}
