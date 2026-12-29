// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/parse"
)

func TestBenchrepo(t *testing.T) {
	a := generateDefault(t)
	tree := readTree(t, a)
	ha := hashes(tree)
	// The second run keeps its files in memory: the tree on disk must equal it
	// file by file, which compares two runs without a second tree of 35,000 files.
	// cmp takes seconds for a map of this size, so it runs only for the message.
	if hb := hashes(runInMemory(t, 1)); !maps.Equal(ha, hb) {
		t.Fatalf("determinism (-first +second): %s", cmp.Diff(ha, hb))
	}
	if maps.Equal(ha, hashes(runInMemory(t, 2))) {
		t.Fatal("seed has no effect")
	}
	counts := map[string]int{}
	maxDepth, agents := 0, 0
	for p, data := range tree {
		group := "regular"
		switch {
		case strings.HasPrefix(p, ".git/"):
			group = "git"
		case strings.HasPrefix(p, "node_modules/"):
			group = "node_modules"
		case strings.HasPrefix(p, "vendor/"):
			group = "vendor"
		}
		counts[group]++
		if strings.HasPrefix(p, "src/") {
			counts["source"]++
			maxDepth = max(maxDepth, strings.Count(p, "/"))
			if len(data) < 1024 || len(data) > 16*1024 || bytes.ContainsRune(data, 0) {
				t.Fatalf("bad source: %s", p)
			}
		}
		if group == "regular" && bytes.ContainsRune(data, 0) {
			counts["binary"]++
		}
		if len(data) == 6<<20 {
			counts["large"]++
		}
		if strings.HasPrefix(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			counts["workflow"]++
			var produced parse.Produced
			withoutClock(t, func(t *testing.T) {
				produced = parse.ModelWorkflowSteps(t.Context(), parse.UnitInput{ID: "benchmark"}, parse.FileInput{Path: p, Data: data}, parse.StepInput{})
			})
			for _, node := range produced.Nodes {
				value, _ := node.Root().Get("is_agent")
				if agent, _ := value.Bool(); node.Kind == parse.KindStep && agent {
					agents++
					break
				}
			}
		}
	}
	want := map[string]int{"regular": 10000, "git": 3, "node_modules": 20000, "vendor": 5000, "source": 9700, "binary": 20, "large": 1, "workflow": 100}
	if diff := cmp.Diff(want, counts); diff != "" {
		t.Fatalf("counts (-want +got): %s", diff)
	}
	if maxDepth != 8 || agents != 20 {
		t.Fatalf("source depth=%d agent workflows=%d", maxDepth, agents)
	}
	for depth := range 10 {
		for _, name := range []string{"CLAUDE.md", "AGENTS.md"} {
			if p := strings.Repeat("instructions/", depth) + name; tree[p] == nil {
				t.Errorf("missing instruction file: %s", p)
			}
		}
	}
	// Each repository table row has at least one planted representative.
	expectedDiscovery := map[string]bool{}
	for _, row := range discover.Table() {
		if row.Base != discover.BaseRepo || row.NotRead != "" {
			continue
		}
		found := false
		for _, pattern := range discover.RepoPatterns([]discover.Row{row}) {
			// Match the paths already read and hashed, rather than walking the
			// 35,000-file tree again for every expanded catalogue pattern.
			for p := range ha {
				matched, err := path.Match(pattern.Path, p)
				if err != nil {
					t.Fatal(err)
				}
				if !matched {
					continue
				}
				found = true
				if p != "CODEOWNERS" && p != "docs/CODEOWNERS" {
					expectedDiscovery[p] = true
				}
			}
		}
		if !found {
			t.Errorf("unpopulated row %s", row.Path.Linux)
		}
	}
	ix := gitindex.Load(t.Context(), a)
	if ix.State != gitindex.StateRead || len(ix.Entries) != 15000 {
		t.Fatalf("index: state=%s entries=%d reason=%s", ix.State, len(ix.Entries), ix.Reason)
	}
	// Every repository and vendor file is tracked; only node_modules is not.
	// A tracked vendor tree proves the walk skips it by name, not by index.
	for p := range ha {
		want := gitindex.TrackedTrue
		switch {
		case strings.HasPrefix(p, ".git/"):
			continue
		case strings.HasPrefix(p, "node_modules/"):
			want = gitindex.TrackedFalse
		}
		if got := ix.Tracked(p); got != want {
			t.Fatalf("git_tracked of %s: got %s want %s", p, got, want)
		}
	}
	for _, entry := range ix.Entries {
		data, ok := tree[entry.Path]
		oid := sha256.Sum256(append(fmt.Appendf(nil, "blob %d\x00", len(data)), data...))
		if !ok || entry.ObjectID != fmt.Sprintf("%x", oid) || entry.Mode != 0o100644 {
			t.Fatalf("bad index entry: %s", entry.Path)
		}
	}
	u, err := discover.Resolve(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	w, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(discover.Table()), Tracked: ix.Tracked})
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.Walk(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	if result.FilesExamined != 10000 || !result.Complete {
		t.Fatalf("walk examined=%d complete=%v", result.FilesExamined, result.Complete)
	}
	candidates := map[string]bool{}
	for _, f := range result.Files {
		candidates[f.Path] = true
	}
	if diff := cmp.Diff(expectedDiscovery, candidates); diff != "" {
		t.Fatalf("discovered locations (-want +got): %s", diff)
	}
	for depth := range 10 {
		for _, name := range []string{"CLAUDE.md", "AGENTS.md"} {
			p := strings.Repeat("instructions/", depth) + name
			if candidates[p] != (depth <= 3) {
				t.Errorf("wrong instruction candidate: %s", p)
			}
		}
	}
	assertCandidateOpens(t, a, result)
	assertScan(t, a, result) // last: it makes most of the tree unreadable
	t.Logf("regular=10000 git=3 source=9700 depth=8 binary=20 large=1 workflows=100 agent_workflows=20 node_modules=20000 vendor=5000 index_entries=%d files_examined=%d candidates=%d; identical hashes for %d files", len(ix.Entries), result.FilesExamined, len(result.Files), len(ha))
}

func TestRefuseExistingAndCancelled(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cancelled bool
	}{{"existing", false}, {"cancelled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelled {
				dir = filepath.Join(dir, "absent")
				cancel()
			}
			if err := generate(ctx, dir, 1); err == nil {
				t.Fatal("generation must refuse")
			}
		})
	}
}

func TestFlagLimits(t *testing.T) {
	for _, args := range [][]string{{"--seed", strings.Repeat("9", 10000)}, {"--out", strings.Repeat("x", 4097)}, {"--unknown"}, {"extra"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || strings.Contains(stderr.String(), args[len(args)-1]) {
			t.Fatal("invalid flags must fail without echoing input or writing success")
		}
	}
}

// generateDefault runs the tool without --out and returns the tree: it lands
// in the .cache directory that the repository's .gitignore excludes. It is the
// only full tree that the tests write, because it holds 35,000 files.
func generateDefault(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ok := t.Run("default_output", func(t *testing.T) {
		ignore, err := os.ReadFile("../../../.gitignore")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(defaultOut, ".cache/") || !bytes.Contains(ignore, []byte("\n/.cache/\n")) {
			t.Fatalf("default output %q is not under an ignored .cache/", defaultOut)
		}
		t.Chdir(dir)
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"--seed", "1"}, &stdout, &stderr); code != 0 {
			t.Fatalf("run without --out: code=%d", code)
		}
		ents, err := os.ReadDir(dir)
		if err != nil || len(ents) != 1 || ents[0].Name() != ".cache" {
			t.Fatalf("only .cache may be created in the working directory: %v %v", ents, err)
		}
	})
	if !ok {
		t.FailNow()
	}
	return filepath.Join(dir, filepath.FromSlash(defaultOut))
}

// readTree returns the content of every file below dir, each read once.
func readTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		out[p], err = os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// runInMemory generates the fixture for seed without a file system.
func runInMemory(t *testing.T, seed int64) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := files(t.Context(), seed, func(name string, data []byte) error {
		if _, dup := out[name]; dup {
			return fmt.Errorf("%s is generated twice", name)
		}
		out[name] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hashes(tree map[string][]byte) map[string][32]byte {
	out := make(map[string][32]byte, len(tree))
	for p, data := range tree {
		out[p] = sha256.Sum256(data)
	}
	return out
}

// countdown is a context that is cancelled after a fixed number of checks:
// it stops the generator in the middle of its writes.
type countdown struct {
	context.Context
	left int
}

func (c *countdown) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// TestFailureLeavesNothing: a generation that stops half-way removes the tree
// it created, so that the same command can run again; a destination it did not
// create keeps its content.
func TestFailureLeavesNothing(t *testing.T) {
	out := filepath.Join(t.TempDir(), "tree")
	var stdout, stderr bytes.Buffer
	if code := run(&countdown{t.Context(), 20}, []string{"--out", out}, &stdout, &stderr); code != 1 || stdout.Len() != 0 || strings.Contains(stderr.String(), out) {
		t.Fatalf("interrupted generation: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("partial tree left behind: %v", err)
	}
	existing := t.TempDir()
	kept := filepath.Join(existing, "kept.txt")
	if err := os.WriteFile(kept, []byte("acme\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(t.Context(), []string{"--out", existing}, &stdout, &stderr); code != 1 {
		t.Fatalf("existing destination: code=%d", code)
	}
	if data, err := os.ReadFile(kept); err != nil || string(data) != "acme\n" {
		t.Fatalf("existing destination changed: %q %v", data, err)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestStdoutFailure: a success that cannot be reported is not exit code 0.
func TestStdoutFailure(t *testing.T) {
	var stderr bytes.Buffer
	if code := reportDone(brokenWriter{}, &stderr); code != 1 || stderr.Len() == 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}
