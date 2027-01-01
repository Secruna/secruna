// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

func TestMCP50Corpus(t *testing.T) {
	groups, err := loadCorpus("testdata/mcp50")
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].Client != "claude-code" || groups[0].Event != "PreToolUse" || len(groups[0].Payloads) != 1 {
		t.Fatal("want one Claude Code pre-execution MCP payload")
	}
	var payload struct {
		Tool string         `json:"tool_name"`
		Args map[string]any `json:"tool_input"`
	}
	if err := json.Unmarshal(groups[0].Payloads[0], &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Tool != "mcp__files__read_multiple_files" || len(payload.Args) != 50 {
		t.Fatal("want an MCP call with 50 arguments")
	}
	paths, urls, plain := 0, 0, 0
	for key, value := range payload.Args {
		switch key[:3] {
		case "pat":
			paths++
			if nested, ok := value.(map[string]any); ok {
				paths += len(nested["target"].([]any)) - 1
			}
		case "url":
			urls++
		case "tex":
			plain++
		}
	}
	if paths != 37 || urls != 10 || plain != 15 {
		t.Fatalf("paths=%d URLs=%d plain=%d; want 37/10/15", paths, urls, plain)
	}
}

// BenchmarkHookProcessMCP50 measures Start through Wait using the latency harness,
// including process startup and all hook steps, with no overhead subtraction.
// Run with -benchtime=500x on an idle host; fewer than 100 samples are not assessed.
// It fails above the per hook process limits of NFR-3.1, p95 50 ms and p99 150 ms. The
// median is reported as p50-ms and not limited (ADR 0039).
func BenchmarkHookProcessMCP50(b *testing.B) {
	bin := filepath.Join(b.TempDir(), "secruna")
	goTool := "../../tools/go"
	if runtime.GOOS == "windows" {
		bin += ".exe"
		goTool = "go" // go test places the pinned toolchain first on PATH
	}
	build := exec.CommandContext(b.Context(), goTool, "build", "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		b.Fatalf("build: %v: %s", err, out)
	}
	pol, err := genPolicy(200, 20, 50)
	if err != nil {
		b.Fatal(err)
	}
	home, err := newHome(b.TempDir(), 1, pol)
	if err != nil {
		b.Fatal(err)
	}
	workspace, err := filepath.EvalSymlinks(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	for _, dir := range []string{"notes", "src/dir0", "src/dir1", "src/dir2", "src/dir3", "src/dir4"} {
		if err := os.MkdirAll(filepath.Join(workspace, filepath.FromSlash(dir)), 0o700); err != nil {
			b.Fatal("cannot create the argument directory tree")
		}
	}
	groups, err := loadCorpus("testdata/mcp50")
	if err != nil {
		b.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(groups[0].Payloads[0], &payload); err != nil {
		b.Fatal(err)
	}
	payload["cwd"] = workspace
	raw, err := json.Marshal(payload)
	if err != nil {
		b.Fatal(err)
	}
	a, err := action.Normalise("claude-code", "PreToolUse", raw, action.Env{
		OS: runtime.GOOS, Home: home, Mode: "interactive", ModeSource: "default",
		Time: &schema.ActionTime{Local: "2026-12-01T12:00:00", Weekday: "tue"},
	})
	if err != nil || len(a.Paths) != 37 || len(a.Hosts) != 10 || a.PathsUnresolved {
		b.Fatal("MCP fixture must resolve 37 paths and 10 hosts")
	}
	n := 0
	spawn := func() sample {
		n++
		s, err := timeCommand(b.Context(), spawnTimeout, func(ctx context.Context) *exec.Cmd {
			return hookCmd(ctx, bin, home, "PreToolUse", unique(raw, n))
		})
		if err != nil || s.failedClosed() || len(s.Stderr) != 0 {
			b.Fatalf("hook sample %d failed: exit=%d, error=%v", n, s.Exit, err)
		}
		return s
	}
	for range 21 { // first call compiles, then 20 warm-up calls as in benchhook latency
		spawn()
	}
	if _, err := os.Stat(filepath.Join(home, "state", "compiled", "index.json")); err != nil {
		b.Fatal("warm-up did not populate the policy cache")
	}
	var ms []float64
	for b.Loop() {
		ms = append(ms, spawn().MS)
	}
	s := summarize(ms)
	for _, metric := range []struct {
		name  string
		value float64
	}{{"p50", s.P50}, {"p95", s.P95}, {"p99", s.P99}, {"max", s.Max}} {
		b.ReportMetric(metric.value, fmt.Sprintf("%s-ms", metric.name))
	}
	if s.N < 100 || s.P95 > 50 || s.P99 > 150 {
		b.Fatalf("full-process MCP latency: n=%d p50=%.3f p95=%.3f p99=%.3f ms; require >=100 samples, p95 <= 50 ms and p99 <= 150 ms (p50 reported)", s.N, s.P50, s.P95, s.P99)
	}
}
