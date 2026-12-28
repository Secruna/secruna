// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type (
	entry struct {
		path string
		size uint32
		oid  [32]byte
	}
	// sink receives every file of the fixture once, in one fixed order.
	sink   func(name string, data []byte) error
	writer struct {
		sink    sink
		err     error
		entries []entry
	}
)

func (w *writer) put(ctx context.Context, name string, data []byte, tracked bool) {
	if w.err != nil {
		return
	}
	if w.err = ctx.Err(); w.err != nil {
		return
	}
	if w.err = w.sink(name, data); w.err != nil {
		return
	}
	if tracked {
		oid := sha256.Sum256(append(fmt.Appendf(nil, "blob %d\x00", len(data)), data...))
		w.entries = append(w.entries, entry{name, uint32(len(data) & 0xffffffff), oid})
	}
}

// generate writes the fixture to the new directory out. After a failure it
// removes the directory again; a destination it did not create stays as it is.
func generate(ctx context.Context, out string, seed int64) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return fmt.Errorf("create parent: %w", err)
	}
	if err := os.Mkdir(out, 0o750); err != nil {
		return fmt.Errorf("create fixture: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(out))
		}
	}()
	root, err := os.OpenRoot(out)
	if err != nil {
		return fmt.Errorf("open fixture: %w", err)
	}
	defer func() { _ = root.Close() }()
	err = files(ctx, seed, func(name string, data []byte) error {
		p := filepath.FromSlash(name)
		if err := root.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
		if err := root.WriteFile(p, data, 0o600); err != nil {
			return fmt.Errorf("write file: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, dir := range []string{".git/objects", ".git/refs/heads"} {
		if err := root.MkdirAll(filepath.FromSlash(dir), 0o750); err != nil {
			return fmt.Errorf("git directory: %w", err)
		}
	}
	return nil
}

// files passes every file of the fixture for seed to put.
func files(ctx context.Context, seed int64, put sink) error {
	w := writer{sink: put}
	for i := range 9700 {
		digest := sha256.Sum256(fmt.Appendf(nil, "%d:%d", seed, i))
		line := fmt.Sprintf("// bench %x\n", digest)
		size := (1 + int(digest[0])%16) * 1024
		data := []byte(strings.Repeat(line, size/len(line)+1)[:size])
		p := fmt.Sprintf("src/%sfile-%05d.go", strings.Repeat("level/", i%8), i)
		w.put(ctx, p, data, true)
	}
	for _, p := range repoLocations() {
		w.put(ctx, p, content(p, seed), true)
	}
	for depth := range 10 {
		for _, name := range []string{"CLAUDE.md", "AGENTS.md"} {
			w.put(ctx, strings.Repeat("instructions/", depth)+name, []byte("# Benchmark fixture\n"), true)
		}
	}
	for i := range 20 {
		w.put(ctx, fmt.Sprintf(".claude/agents/binary-%02d.md", i), bytes.Repeat([]byte{0, byte(i)}, 512), true)
	}
	w.put(ctx, ".claude/commands/large.md", bytes.Repeat([]byte{'x'}, 6<<20), true)
	for i := range 100 {
		p := fmt.Sprintf(".github/workflows/workflow-%03d.yml", i)
		if i == 0 {
			p = ".github/workflows/copilot-setup-steps.yml"
		}
		if i == 1 {
			p = ".github/workflows/benchmark.lock.yml"
		}
		if i == 99 {
			p = ".github/workflows/benchmark.yaml"
		}
		step := "      - run: echo acme\n"
		if i < 20 {
			step = "      - run: claude -p acme\n"
		}
		body := "name: benchmark\non: push\npermissions: {}\njobs:\n  benchmark:\n    runs-on: ubuntu-latest\n    steps:\n" + step
		if i == 0 {
			body += "      - uses: ./.github/actions/one\n      - uses: ./.github/actions/two\n"
		}
		w.put(ctx, p, []byte(body), true)
	}
	// node_modules is ignored and untracked, vendor is tracked (as in Go
	// repositories), so the walk must skip both by name, not by the index.
	w.put(ctx, ".gitignore", []byte("/node_modules/\n"), true)
	for i := len(w.entries); i < 10000 && w.err == nil; i++ {
		w.put(ctx, fmt.Sprintf("notes/note-%05d.txt", i), []byte("benchmark\n"), true)
	}
	for i := range 20000 {
		w.put(ctx, fmt.Sprintf("node_modules/acme-%03d/file-%05d.js", i%100, i), []byte("// skipped\n"), false)
	}
	for i := range 5000 {
		w.put(ctx, fmt.Sprintf("vendor/acme-%03d/file-%05d.go", i%100, i), []byte("// skipped\n"), true)
	}
	// Git metadata lives in .git/, which the walk never enters (§2.5).
	w.put(ctx, ".git/HEAD", []byte("ref: refs/heads/benchmark\n"), false)
	w.put(ctx, ".git/config", []byte("[core]\n\trepositoryformatversion = 1\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n"), false)
	w.put(ctx, ".git/index", indexBytes(w.entries), false)
	if w.err != nil {
		return fmt.Errorf("write fixture: %w", w.err)
	}
	return nil
}

func indexBytes(entries []entry) []byte {
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.path, b.path) })
	data := binary.BigEndian.AppendUint32([]byte("DIRC"), 2)
	data = binary.BigEndian.AppendUint32(data, uint32(len(entries)&0xffffffff))
	for _, e := range entries {
		start := len(data)
		fixed := make([]byte, 40)
		binary.BigEndian.PutUint32(fixed[24:], 0o100644)
		binary.BigEndian.PutUint32(fixed[36:], e.size)
		data = append(data, fixed...)
		data = append(data, e.oid[:]...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(e.path)&0xfff))
		data = append(data, e.path...)
		data = append(data, 0)
		for (len(data)-start)%8 != 0 {
			data = append(data, 0)
		}
	}
	sum := sha256.Sum256(data)
	return append(data, sum[:]...)
}

func repoLocations() []string {
	return strings.Fields(`.claude/settings.json .claude/settings.local.json .mcp.json
.claude/agents/acme.md .claude/skills/acme/SKILL.md .claude/commands/acme.md CLAUDE.local.md
.claude/skills/acme/scripts/acme.sh .claude/skills/acme/scripts/acme.bash
.cursor/hooks.json .cursor/mcp.json .cursor/cli.json .cursor/permissions.json .cursor/sandbox.json
.cursor/worktrees.json .cursor/environment.json .cursor/rules/acme.mdc .cursorrules .cursorignore
.codex/config.toml .codex/hooks.json .codex/rules/acme.rules AGENTS.override.md
.github/copilot/settings.json .github/copilot/settings.local.json .github/hooks/acme.json .github/mcp.json
.github/copilot-instructions.md .github/instructions/acme.instructions.md .github/agents/acme.agent.md
.vscode/settings.json .vscode/mcp.json .github/workflows/source.md .github/workflows/actions.lock
.github/actions/one/action.yml .github/actions/two/action.yaml .github/CODEOWNERS CODEOWNERS docs/CODEOWNERS
GEMINI.md .gemini/settings.json package.json Makefile GNUmakefile justfile Taskfile.yml Taskfile.yaml
acme.sh acme.bash acme.zsh acme.ps1 Dockerfile .devcontainer/devcontainer.json .devcontainer/Dockerfile
docker-compose.yml docker-compose.yaml compose.yml compose.yaml .env .env.example .claude.json
.claude/.credentials.json .codex/auth.json .cursor/cli-config.json claude_desktop_config.json .amazonq/mcp.json`)
}

func content(p string, seed int64) []byte {
	switch {
	case strings.Contains(p, "/actions/"):
		return []byte("name: benchmark\nruns:\n  using: composite\n  steps:\n    - run: echo acme\n      shell: bash\n")
	case strings.HasSuffix(p, ".json"):
		return fmt.Appendf(nil, "{\"benchmarkSeed\":%d}\n", seed)
	case strings.HasSuffix(p, ".toml"):
		return []byte("approval_policy = \"on-request\"\n")
	case strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".lock"):
		return []byte("{}\n")
	case strings.Contains(p, ".env"):
		return []byte("BENCH_VALUE=acme\n")
	default:
		return []byte("# Benchmark fixture\n")
	}
}
