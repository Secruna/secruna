// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// fakeTypst answers --version and fonts like a supported Typst and writes a stand-in PDF on compile.
const fakeTypst = `#!/bin/sh
case "$1" in
--version) echo "typst 0.15.1" ;;
fonts) echo "Libertinus Serif" ;;
compile) for a; do out=$a; done; printf '%%PDF-1.7 stand-in' > "$out" ;;
esac
`

// TestReportPDFStartsTypst: the report command starts the typst found on PATH and exits 0 when it
// wrote the PDF, 3 when the PDF cannot be written; internal/cli starts it, the report package only
// fills its working directory.
func TestReportPDFStartsTypst(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "typst"), []byte(fakeTypst), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)

	in := writeReportInput(t, func(s string) string { return s })
	out := filepath.Join(filepath.Dir(in), "r.pdf")

	if _, stderr, code := runCLI(t, "report", "--format", "pdf", in, "-o", out); code != 0 {
		t.Fatalf("exit %d, stderr %q; want 0", code, stderr)
	}

	if b, err := os.ReadFile(out); err != nil || string(b) != "%PDF-1.7 stand-in" {
		t.Errorf("PDF %q, %v; want the stand-in that the fake typst wrote", b, err)
	}

	absent := filepath.Join(filepath.Dir(in), "absent", "r.pdf")
	want := "secruna report: write the report: the PDF output file cannot be written\n"
	if _, stderr, code := runCLI(t, "report", "--format", "pdf", in, "-o", absent); code != cli.ExitInternal || stderr != want {
		t.Errorf("output in an absent directory: exit %d, stderr %q; want 3 and %q", code, stderr, want)
	}
}

// TestReportPDFMerged: the file that report merge writes is accepted by report --format pdf.
func TestReportPDFMerged(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "typst"), []byte(fakeTypst), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)

	merged, out := filepath.Join(dir, "merged.json"), filepath.Join(dir, "r.pdf")
	a, b := writeUserResult(t, dir, "alice-laptop"), writeUserResult(t, dir, "bob-laptop")

	for _, args := range [][]string{
		{"report", "merge", a, b, "-o", merged},
		{"report", "--format", "pdf", merged, "-o", out},
	} {
		if _, stderr, code := runCLI(t, args...); code != 0 {
			t.Fatalf("%q: exit %d, stderr %q; want 0", args[1], code, stderr)
		}
	}

	if _, err := os.Stat(out); err != nil {
		t.Errorf("no PDF was written: %v", err)
	}
}
