// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
)

// TestDeterministicCLITwoRoots is the production-CLI half of the determinism
// check (FR-1.21, NFR-0.10): flag parsing, the engine and Finish run on
// two copies of the corpus under different absolute paths, and the JSON bytes
// are compared by SHA-256. It lives in package cli because rule R5 forbids
// internal/scan/* (tests included) from importing internal/cli. The real clock
// is confined to the CLI entry point; --today fixes the semantic date and
// --deterministic removes timing and host facts, run.os included, from the
// output; without it run.os names the operating system.
func TestDeterministicCLITwoRoots(t *testing.T) {
	t.Parallel()

	dirs := []string{
		filepath.Join(t.TempDir(), "a"),
		filepath.Join(t.TempDir(), "checkout", "second", "b"),
	}

	var sums []string

	for _, dir := range dirs {
		materialise(t, dir)

		var stdout, stderr bytes.Buffer

		args := []string{"scan", dir, "--format", "json", "--fail-on", "none", "--deterministic", "--today", "2027-01-15"}
		if code := cli.Run(context.Background(), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitOK {
			t.Fatalf("CLI exit %d: %s", code, stderr.String())
		}

		data := stdout.Bytes()

		var v struct {
			Run      map[string]any `json:"run"`
			Findings []any          `json:"findings"`
		}
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatalf("decode result: %v", err)
		}

		if diff := cmp.Diff([]any{"--deterministic", "--today=2027-01-15"}, v.Run["flags"]); diff != "" {
			t.Errorf("CLI flags (-want +got):\n%s", diff)
		}

		if v.Run["deterministic"] != true || len(v.Findings) == 0 {
			t.Fatal("expected a deterministic result with findings")
		}

		for _, field := range []string{"started_at", "finished_at", "duration_ms", "host", "roots", "os"} {
			if _, ok := v.Run[field]; ok {
				t.Errorf("CLI emitted run.%s", field)
			}
		}

		if bytes.Contains(data, []byte(filepath.ToSlash(dir))) || bytes.Contains(data, []byte(dir)) {
			t.Error("CLI emitted the checkout path")
		}

		sum := sha256.Sum256(data)
		sums = append(sums, hex.EncodeToString(sum[:]))
	}

	if sums[0] != sums[1] {
		t.Fatalf("CLI SHA-256 differs: %s and %s", sums[0], sums[1])
	}

	t.Logf("CLI SHA-256 (both checkouts): %s", sums[0])

	var stdout, stderr bytes.Buffer

	args := []string{"scan", dirs[0], "--format", "json", "--fail-on", "none", "--today", "2027-01-15"}
	if code := cli.Run(context.Background(), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitOK {
		t.Fatalf("CLI exit %d: %s", code, stderr.String())
	}

	var v struct {
		Run map[string]any `json:"run"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &v); err != nil {
		t.Fatalf("decode result: %v", err)
	}

	if want := runtime.GOOS; slices.Contains([]string{"darwin", "linux", "windows"}, want) && v.Run["os"] != want {
		t.Errorf("run.os without --deterministic = %v, want %s", v.Run["os"], want)
	}
}
