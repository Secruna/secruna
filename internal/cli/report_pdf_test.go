// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

func pdfOptions() report.PDFOptions {
	return report.PDFOptions{Title: "Agent configuration assessment", ClientName: "Acme", Assessor: "Alice"}
}

// renderPDF renders as the report command does: the CLI starts Typst on the working directory
// that the report package fills; the report package starts no process.
func renderPDF(ctx context.Context, res schema.Result, out string, opts report.PDFOptions, r cli.TypstRunner) error {
	input, err := report.PreparePDF(res, opts)
	if err != nil {
		return err
	}

	return r.Render(ctx, out, func(dir string) (int64, error) { return input.Epoch, input.WriteDir(ctx, dir) })
}

func readPDFResult(t *testing.T) schema.Result {
	t.Helper()

	raw, err := os.ReadFile(reportFixture)
	if err != nil {
		t.Fatal(err)
	}

	res, err := report.ReadResult(raw)
	if err != nil {
		t.Fatalf("ReadResult(%s): %v", reportFixture, err)
	}

	return res
}

// TestRenderPDFNoTypst: without typst on PATH the render is refused with installation
// instructions, before any file is written.
func TestRenderPDFNoTypst(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	out := filepath.Join(dir, "r.pdf")

	r := cli.TypstRunner{Getenv: func(name string) string {
		if name == "PATH" {
			return filepath.Join(dir, "empty")
		}

		return dir
	}}

	err := renderPDF(t.Context(), readPDFResult(t), out, pdfOptions(), r)
	if !errors.Is(err, cli.ErrTypstUnavailable) {
		t.Fatalf("error %v, want ErrUnavailable", err)
	}

	for _, want := range []string{"Install Typst", "https://github.com/typst/typst/releases"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}

	if _, err := os.Stat(out); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an output was written: %v", err)
	}
}
