// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/rules"
)

func TestVersionIdentity(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), []string{arg}, &out, &errOut, cli.Build{Version: "0.1.0"})
		want := "secruna 0.1.0 (commit unknown, built unknown, rules 2026.11)\n"
		if code != cli.ExitOK || errOut.Len() != 0 || out.String() != want {
			t.Errorf("%s: exit=%d stderr=%q stdout diff (-want +got):\n%s", arg, code, errOut.String(), cmp.Diff(want, out.String()))
		}
	}
}

func TestStartupColdLoaders(t *testing.T) {
	if !slices.Contains(os.Args, "startup-child") {
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestStartupColdLoaders$", "-test.v", "startup-child")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cold process: %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	for _, arg := range []string{"--version", "version", "help"} {
		var out, errOut bytes.Buffer
		code := cli.Run(t.Context(), []string{arg}, &out, &errOut, cli.Build{Version: "0.1.0"})
		want := cli.ExitOK
		if arg == "help" {
			want = cli.ExitUsage // existing root-help contract
		}
		if code != want {
			t.Fatalf("%s exit=%d, want %d", arg, code, want)
		}
		r, d := rules.LoadCounts()
		if r != 0 || d != 0 {
			t.Fatalf("%s loaded rules=%d data lists=%d", arg, r, d)
		}
		t.Logf("%s: rule loads=%d, data-list loads=%d", arg, r, d)
	}
	// Prove the counters observe real loads and that Once suppresses repeats.
	var catalogue rules.Catalogue
	for range 2 {
		if _, err := catalogue.Rules(); err != nil {
			t.Fatal(err)
		}
		if _, err := rules.BuiltinDataLists(); err != nil {
			t.Fatal(err)
		}
	}
	if r, d := rules.LoadCounts(); r != 1 || d != 1 {
		t.Fatalf("positive control: rule loads=%d data-list loads=%d, want 1,1", r, d)
	}
}

// This is a process startup performance test, not a unit test: its clock
// measures twenty launches of the actual binary, excluding the build.
func TestStartupMedian(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	times := make([]time.Duration, 20)
	for i := range times {
		start := time.Now()
		got := runBinary(t, bin, dir, "--version")
		times[i] = time.Since(start)
		if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, "rules 2026.11") {
			t.Fatalf("--version: %+v", got)
		}
	}
	slices.Sort(times)
	median := (times[9] + times[10]) / 2
	t.Logf("median of 20 --version runs: %v (limit 100ms)", median)
	if median > 100*time.Millisecond {
		t.Errorf("startup median %v exceeds 100ms", median)
	}
}

func TestCorpusWorkerDeterminism(t *testing.T) {
	bin := buildBinary(t)
	for _, name := range corpusFixtures(t) {
		t.Run(name, func(t *testing.T) {
			fx := materialiseCorpus(t, name, t.TempDir())
			for _, scope := range []string{"repo", "user", "all"} {
				var outputs []string
				for _, workers := range []string{"1", "8"} {
					args := []string{"scan", "--scope", scope, "--deterministic", "--format", "json"}
					if scope != "user" {
						args = append(args, fx.repo)
					}
					cmd := exec.CommandContext(t.Context(), bin, args...)
					cmd.Dir = fx.work
					cmd.Env = []string{"HOME=" + fx.home, "USERPROFILE=" + fx.home, "PATH=" + filepath.Join(fx.repo, "bin") + ":/usr/bin:/bin", "GOMAXPROCS=" + workers}
					var out, errOut bytes.Buffer
					cmd.Stdout, cmd.Stderr = &out, &errOut
					err := cmd.Run()
					var ee *exec.ExitError
					if err != nil && (!errors.As(err, &ee) || ee.ExitCode() != 1) {
						t.Fatalf("workers=%s scope=%s: %v stderr=%s", workers, scope, err, errOut.String())
					}
					if out.Len() == 0 || errOut.Len() != 0 {
						t.Fatalf("empty result or stderr: %s", errOut.String())
					}
					outputs = append(outputs, out.String())
				}
				if diff := cmp.Diff(outputs[0], outputs[1]); diff != "" {
					t.Errorf("scope=%s workers 1 vs 8 (-1 +8):\n%s", scope, diff)
				}
				t.Logf("%s: compared %d bytes for workers 1 and 8", scope, len(outputs[0]))
			}
		})
	}
}
