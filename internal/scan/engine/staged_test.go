// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the git object-name format of the test repository.
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

func TestStagedIndexRejectsMultiplePaths(t *testing.T) {
	_, err := Scan(t.Context(), Options{
		Staged: true, GitIndexFile: "alternate index", Paths: []string{"first", "second"},
	})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("multiple repositories with one index: %v, want ErrUsage", err)
	}
}

// testBlobID is the SHA-1 git object name of a blob.
func testBlobID(content string) string {
	h := sha1.New() //nolint:gosec // G401: git object names are SHA-1 in SHA-1 repositories.
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(content)) + "\x00" + content))
	return hex.EncodeToString(h.Sum(nil))
}

// writeObject writes raw as the deflated loose object oid under gitDir.
func writeObject(t *testing.T, gitDir, oid, raw string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(gitDir, "objects", oid[:2])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, oid[2:]), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestStagedAuxiliary uses a real loose object for the staged bytes, so that
// each refusal case fails for its own cause and not for a missing object.
func TestStagedAuxiliary(t *testing.T) {
	w, err := discover.NewWalker(discover.WalkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(t.TempDir(), ".git")
	const staged = "echo staged"
	stagedOID := testBlobID(staged)
	writeObject(t, gitDir, stagedOID, "blob "+strconv.Itoa(len(staged))+"\x00"+staged)
	corruptOID := testBlobID("echo corrupt")
	writeObject(t, gitDir, corruptOID, "blob 3\x00bad")
	u := discover.Unit{GitDir: gitDir}

	type tc struct {
		name, path, oid   string
		state             gitindex.State
		mode              uint32
		limit             int64
		working           []byte
		cancel, readError bool
		want              string
		ok                bool
	}
	base := tc{path: "check.sh", oid: stagedOID, state: gitindex.StateRead, mode: 0o100644, limit: 100, working: []byte("echo working")}
	with := func(name string, change func(*tc)) tc {
		c := base
		c.name = name
		change(&c)
		return c
	}
	for _, c := range []tc{
		with("working differs uses loose object", func(c *tc) { c.want, c.ok = staged, true }),
		with("working matches without object", func(c *tc) {
			c.oid, c.want, c.ok = testBlobID("echo working"), "echo working", true
		}),
		with("empty working matches empty blob", func(c *tc) {
			c.oid, c.working, c.ok = testBlobID(""), []byte{}, true
		}),
		with("working read failure uses loose object", func(c *tc) { c.readError, c.want, c.ok = true, staged, true }),
		with("oversized working uses loose object", func(c *tc) {
			c.limit, c.working, c.want, c.ok = int64(len(staged)), []byte("echo working!"), staged, true
		}),
		// Oversized working bytes are not hashed as an empty blob.
		with("oversized working with empty staged blob", func(c *tc) { c.oid, c.limit = testBlobID(""), 5 }),
		with("unavailable object", func(c *tc) { c.oid = testBlobID("echo missing") }),
		with("corrupt object", func(c *tc) { c.oid = corruptOID }),
		with("absent index", func(c *tc) { c.state = gitindex.StateAbsent }),
		with("unreadable index", func(c *tc) { c.state = gitindex.StateUnreadable }),
		with("untracked", func(c *tc) { c.path = "other.sh" }),
		with("outside root", func(c *tc) { c.path = "../check.sh" }),
		with("staged symlink", func(c *tc) { c.mode = 0o120000 }),
		with("no budget", func(c *tc) { c.limit = 0 }),
		with("over budget", func(c *tc) { c.limit = 5 }),
		with("matching working over budget", func(c *tc) { c.limit, c.working = 5, []byte(staged) }),
		with("cancelled", func(c *tc) { c.cancel = true }),
	} {
		t.Run(c.name, func(t *testing.T) {
			idx := gitindex.Index{State: c.state, Format: gitindex.SHA1, Entries: []gitindex.Entry{{
				Path: "check.sh", Mode: c.mode, ObjectID: c.oid,
			}}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if c.cancel {
				cancel()
			}
			read := readStaged(ctx, w, u, idx, func(string, int64) ([]byte, error) {
				if c.readError {
					return nil, errors.New("read fault")
				}
				return c.working, nil
			})
			data, err := read(c.path, c.limit)
			switch {
			case !c.ok && (err == nil || data != nil):
				t.Fatalf("unknown staged content was accepted: %q", data)
			case c.ok && (err != nil || string(data) != c.want):
				t.Fatalf("staged content = %q, %v; want %q", data, err, c.want)
			}
		})
	}
}
