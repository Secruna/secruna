// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/discover"
)

func TestBenchhome(t *testing.T) {
	dirs := []string{filepath.Join(t.TempDir(), "bench-user"), filepath.Join(t.TempDir(), "bench-user"), filepath.Join(t.TempDir(), "bench-user")}
	hashes := []map[string][32]byte{}
	for i, dir := range dirs {
		seed := int64(1)
		if i == 2 {
			seed = 2
		}
		if err := generate(t.Context(), dir, seed); err != nil {
			t.Fatal(err)
		}
		h := map[string][32]byte{}
		err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(filepath.Join(dir, p))
			if err != nil {
				return err
			}
			h[p] = sha256.Sum256(data)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	if diff := cmp.Diff(hashes[0], hashes[1]); diff != "" {
		t.Fatalf("determinism: %s", diff)
	}
	if cmp.Equal(hashes[0], hashes[2]) {
		t.Fatal("seed has no effect")
	}
	data, err := os.ReadFile(filepath.Join(dirs[0], ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Projects map[string]struct {
			MCPServers   map[string]json.RawMessage `json:"mcpServers"`
			AllowedTools []string                   `json:"allowedTools"`
			History      []json.RawMessage          `json:"history"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	// The 2 MiB is JSON content, not padding: at most 1 KiB of trailing
	// whitespace, and every project carries servers, tools and history.
	padding := len(data) - len(bytes.TrimRight(data, " \n"))
	if len(data) != 2<<20 || len(doc.Projects) != 500 || padding > 1024 {
		t.Fatalf("claude.json bytes=%d projects=%d padding=%d", len(data), len(doc.Projects), padding)
	}
	for name, p := range doc.Projects {
		if len(p.MCPServers) < 3 || len(p.AllowedTools) < 10 || len(p.History) < 10 {
			t.Fatalf("project %s is too small: servers=%d tools=%d history=%d", name, len(p.MCPServers), len(p.AllowedTools), len(p.History))
		}
	}
	// A server name that a project also uses is a conflict finding per project:
	// the benchmark would then time those findings instead of the reading.
	pluginData, err := os.ReadFile(filepath.Join(dirs[0], filepath.FromSlash(pluginRoot), ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plugin struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(pluginData, &plugin); err != nil || len(plugin.MCPServers) != clientServers {
		t.Fatalf("plugin servers=%d: %v", len(plugin.MCPServers), err)
	}
	for name := range plugin.MCPServers {
		if _, ok := doc.Projects["/bench/acme/project-000"].MCPServers[name]; ok {
			t.Errorf("plugin server %s has the name of a project server", name)
		}
	}
	// Every readable home-relative table row, including OS variants. System
	// policy locations and explicitly never-read account state are excluded.
	for _, goos := range []string{"linux", "darwin", "windows"} {
		bases := map[discover.Base]string{discover.BaseHome: "", discover.BaseClaude: ".claude", discover.BaseClaudeJSON: "", discover.BaseCursorCLI: ".cursor", discover.BaseCodex: ".codex", discover.BaseCopilot: ".copilot", discover.BaseZsh: "", discover.BaseFish: ".config/fish", discover.BaseAppConfig: ".config"}
		if goos == "darwin" {
			bases[discover.BaseAppConfig] = "Library/Application Support"
		}
		if goos == "windows" {
			bases[discover.BaseAppConfig] = "AppData/Roaming"
		}
		for _, row := range discover.Table() {
			base, ok := bases[row.Base]
			p := row.Path.For(goos)
			if !ok || row.NotRead != "" || p == "" {
				continue
			}
			// "**/" stands for up to MaxDepth directories. A plugin sits at
			// the deepest level, cache/<marketplace>/<plugin>/<version>.
			levels := []string{""}
			for range row.MaxDepth {
				levels = append(levels, levels[len(levels)-1]+"*/")
			}
			if strings.HasPrefix(p, "plugins/**/") {
				levels = levels[row.MaxDepth:]
			}
			found := false
			for _, level := range levels {
				pattern := filepath.ToSlash(filepath.Join(base, strings.ReplaceAll(p, "**/", level)))
				matches, err := fs.Glob(os.DirFS(dirs[0]), pattern)
				if err != nil {
					t.Fatalf("%s row %s: %v", goos, p, err)
				}
				found = found || len(matches) > 0
			}
			if !found {
				t.Errorf("%s unpopulated row %s/%s", goos, base, p)
			}
		}
	}
	t.Logf("identical hashes for %d home files; claude.json bytes=%d projects=%d padding=%d; all three OS catalogues populated", len(hashes[0]), len(data), len(doc.Projects), padding)
}

// TestDefaultOutputIgnored runs the tool without --out: the tree lands in
// the .cache directory that the repository's .gitignore excludes.
func TestDefaultOutputIgnored(t *testing.T) {
	ignore, err := os.ReadFile("../../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(defaultOut, ".cache/") || !bytes.Contains(ignore, []byte("\n/.cache/\n")) {
		t.Fatalf("default output %q is not under an ignored .cache/", defaultOut)
	}
	dir := t.TempDir()
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"--seed", "1"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run without --out: code=%d", code)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 1 || ents[0].Name() != ".cache" {
		t.Fatalf("only .cache may be created in the working directory: %v %v", ents, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".cache", "bench-user", ".claude.json")); err != nil {
		t.Fatal(err)
	}
}

func TestRefuseExistingAndCancelled(t *testing.T) {
	if err := generate(t.Context(), t.TempDir(), 1); err == nil {
		t.Fatal("must refuse existing destination")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := generate(ctx, filepath.Join(t.TempDir(), "absent"), 1); err == nil {
		t.Fatal("must refuse cancelled generation")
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
