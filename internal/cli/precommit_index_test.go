// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// TestIndexWrittenByGit compares the index reader with git itself on split
// and sparse indexes that git wrote: the paths, modes and object ids are those
// of git ls-files. It is here because the packages below internal/scan/discover
// start no process, tests included.
func TestIndexWrittenByGit(t *testing.T) {
	t.Parallel()
	type step func(t *testing.T, git func(...string) string, repo string)
	split := func(t *testing.T, git func(...string) string, repo string) {
		git("update-index", "--split-index")
		// One replaced, one deleted and one added entry over the shared index.
		writeFile(t, filepath.Join(repo, "keep", "c.json"), "changed")
		writeFile(t, filepath.Join(repo, "keep", "new.json"), "new")
		git("add", "keep")
		git("rm", "-q", "--cached", "gone.json")
	}
	sparse := func(_ *testing.T, git func(...string) string, _ string) {
		git("sparse-checkout", "init", "--cone", "--sparse-index")
		git("sparse-checkout", "set", "keep")
	}
	for _, tc := range []struct {
		name          string
		steps         []step
		shared, dirs  bool
		tracked, gone string
	}{
		{name: "split", steps: []step{split}, shared: true, tracked: "keep/new.json", gone: "gone.json"},
		{name: "sparse", steps: []step{sparse}, dirs: true, tracked: "dir/sub/a.json", gone: "other.json"},
		// git refuses the reverse order and may keep one form only.
		{name: "split then sparse", steps: []step{split, sparse}, tracked: "dir/sub/a.json", gone: "gone.json"},
	} {
		for _, format := range []gitindex.ObjectFormat{gitindex.SHA1, gitindex.SHA256} {
			for _, version := range []string{"2", "4"} {
				t.Run(tc.name+"/"+string(format)+"/v"+version, func(t *testing.T) {
					t.Parallel()
					repo := t.TempDir()
					git := func(args ...string) string {
						t.Helper()
						// Any share of changed entries keeps the shared index.
						out, err := precommitGit(t, repo, "", append([]string{"-c", "splitIndex.maxPercentChange=100"}, args...)...)
						if err != nil {
							t.Fatalf("git %s failed: %v\n%s", args[0], err, out)
						}
						return out
					}
					git("init", "-q", "--template=", "--initial-branch=main", "--object-format="+string(format))
					git("config", "index.version", version)
					for _, p := range []string{".mcp.json", "dir/b.json", "dir/sub/a.json", "gone.json", "keep/c.json"} {
						name := filepath.Join(repo, filepath.FromSlash(p))
						writeFile(t, name, p)
						// Older than the index: git rewrites an entry as new
						// as its index instead of keeping the shared one.
						old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
						if err := os.Chtimes(name, old, old); err != nil {
							t.Fatal(err)
						}
					}
					git("add", ".")
					git("commit", "-q", "-m", "test: initial content")
					for _, run := range tc.steps {
						run(t, git, repo)
					}

					ix := gitindex.Load(t.Context(), repo)
					if ix.State != gitindex.StateRead || ix.Format != format {
						t.Fatalf("state %q reason %q format %q", ix.State, ix.Reason, ix.Format)
					}
					data, err := os.ReadFile(filepath.Join(repo, ".git", "index"))
					if err != nil {
						t.Fatal(err)
					}
					// The header of a split index counts its own entries only.
					if n := binary.BigEndian.Uint32(data[8:12]); tc.shared && int(n) >= len(ix.Entries) {
						t.Fatalf("git wrote no split index: %d of %d entries", n, len(ix.Entries))
					}
					if tc.dirs && len(ix.SparseDirs) == 0 {
						t.Fatal("git wrote no sparse directory entry")
					}

					var files, dirs []string
					for line := range strings.Lines(git("ls-files", "--sparse", "--stage")) {
						meta, path, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
						if strings.HasSuffix(path, "/") {
							dirs = append(dirs, path)
							continue
						}
						f := strings.Fields(meta)
						files = append(files, f[0]+" "+f[1]+" "+path)
					}
					var got []string
					for _, e := range ix.Entries {
						mode := "100644"
						if e.Mode != 0o100644 {
							mode = "unexpected"
						}
						got = append(got, mode+" "+e.ObjectID+" "+e.Path)
					}
					if diff := cmp.Diff(files, got); diff != "" {
						t.Errorf("entries (-git +reader):\n%s", diff)
					}
					if !slices.Equal(dirs, ix.SparseDirs) {
						t.Errorf("sparse directories %v, git has %v", ix.SparseDirs, dirs)
					}
					if ix.Tracked(tc.tracked) != gitindex.TrackedTrue || ix.Tracked(tc.gone) != gitindex.TrackedFalse {
						t.Errorf("%s tracked %s, %s tracked %s", tc.tracked, ix.Tracked(tc.tracked), tc.gone, ix.Tracked(tc.gone))
					}
				})
			}
		}
	}
}
