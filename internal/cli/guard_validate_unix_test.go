// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
)

// TestGuardValidateCompileGolden: the output of guard validate --compile as text and with
// --format json (policy-language B.12), for a Linux host whatever this machine is. The JSON
// output is the report alone, the same bytes as state/compile-report.json; the validation lines
// go to standard error.
func TestGuardValidateCompileGolden(t *testing.T) {
	for _, tc := range []struct{ format, golden string }{
		{"text", "valid.compile.golden"},
		{"json", "valid.compile.json"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			state := filepath.Join(home, ".secruna")
			code, out, errs := validate(t, cli.GuardValidateOptions{
				File: "testdata/validate/valid.yaml", Compile: true, Format: tc.format, OS: "linux",
				Home: state, BinaryPath: filepath.Join(home, "bin", "secruna"), Version: "0.0.0-test", Now: initClock,
			})
			if code != cli.ExitOK {
				t.Fatalf("exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
			}
			if tc.format == "json" {
				if file, err := os.ReadFile(filepath.Join(state, "state", "compile-report.json")); err != nil || string(file) != out {
					t.Errorf("stdout is not the written report (%v)", err)
				}
				if !strings.Contains(errs, "POL-W022") || !strings.Contains(errs, "result   valid") {
					t.Errorf("stderr lacks the validation:\n%s", errs)
				}
			}
			got := strings.ReplaceAll(out, home, "/home/alice")
			path := filepath.Join("testdata", "validate", tc.golden)
			if *updateValidate {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("output differs from %s (-want +got):\n%s", path, diff)
			}
		})
	}
}
