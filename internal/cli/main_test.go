// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"testing"
)

// TestMain preserves replay's -update flag and cleans up the shared executable
// after every caller has finished, including parallel tests. A copy of this test
// binary that a test installed as a hook is started as "guard hook ..."; it exits
// instead of running every test again.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "guard" {
		os.Exit(3)
	}
	flag.Bool("update", false, "rewrite the golden files of the replay testdata")
	code := m.Run()
	if binaryCache.dir != "" {
		if err := os.RemoveAll(binaryCache.dir); err != nil {
			fmt.Fprintln(os.Stderr, "remove binary fixture:", err)
			code = 1
		}
	}
	os.Exit(code)
}

func TestBuildBinaryReuse(t *testing.T) {
	var first string
	var firstInfo os.FileInfo
	var version run
	t.Run("first caller", func(t *testing.T) {
		first = buildBinary(t)
		var err error
		firstInfo, err = os.Stat(first)
		if err != nil {
			t.Fatal(err)
		}
		version = runBinary(t, first, t.TempDir(), "--version")
		if version.code != 0 || version.stdout == "" {
			t.Fatalf("version: %+v", version)
		}
	})
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first caller's executable was not cleaned up: %v", err)
	}
	check := func(t *testing.T) {
		t.Helper()
		bin := buildBinary(t)
		info, err := os.Stat(bin)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(firstInfo, info) {
			t.Fatal("reused executable must link the immutable build, not rewrite it")
		}
		if got := runBinary(t, bin, t.TempDir(), "--version"); got != version {
			t.Fatalf("reused executable: %+v, want %+v", got, version)
		}
	}
	t.Run("without compiler", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		check(t)
	})
	t.Run("concurrent callers", func(t *testing.T) {
		for i := range 4 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				check(t)
			})
		}
	})
}
