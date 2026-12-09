// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"os"
	"path/filepath"
	"testing"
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
// wrote the PDF, so the command supplies the program start that the report package does not make.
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
}
