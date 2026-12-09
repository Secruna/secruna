// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build integration && unix

// The tests of this file need the real Typst CLI (0.14 or 0.15) and pdftotext on PATH; a missing
// program fails them. They run with the build tag integration:
// go test -tags integration ./internal/scan/report -run 'TestPDFVerify'

package report_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/report/typst"
	"github.com/secruna/secruna/pkg/schema"
)

// renderSHA renders res to out and returns the SHA-256 of the PDF.
func renderSHA(t *testing.T, res schema.Result, out string, opts report.PDFOptions) string {
	t.Helper()

	if err := report.RenderPDF(t.Context(), res, out, opts); err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

// pdfText extracts the text of a PDF with pdftotext and requires it to be nonempty.
func pdfText(t *testing.T, path string) []byte {
	t.Helper()

	text, err := exec.CommandContext(t.Context(), "pdftotext", "-enc", "UTF-8", path, "-").Output()
	if err != nil {
		t.Fatalf("pdftotext: %v", err)
	}

	if len(strings.TrimSpace(string(text))) == 0 {
		t.Fatal("pdftotext extracted no text: the property would hold vacuously")
	}

	return text
}

// TestPDFVerifyDeterminism is NFR-2.4: the multi-repository result of the corpus rendered twice,
// each time from a temporary directory of a different path and into a different file, gives PDFs
// with the same SHA-256. Negative control: a render with another title differs, so equal hashes are
// not those of two empty or constant files.
func TestPDFVerifyDeterminism(t *testing.T) {
	merged, _ := mergedCorpus(t, pdfCorpus(t))
	if n := repositoryUnits(t, merged); n < 2 {
		t.Fatalf("the merged result has %d repository units, want 2 or more", n)
	}

	dir := t.TempDir()
	sums := make([]string, 2)

	for i, tmp := range []string{"t", "a-longer-temporary-directory"} {
		if err := os.Mkdir(filepath.Join(dir, tmp), 0o700); err != nil {
			t.Fatal(err)
		}

		t.Setenv("TMPDIR", filepath.Join(dir, tmp)) // the private directory of the render is created below it
		sums[i] = renderSHA(t, merged, filepath.Join(dir, tmp+".pdf"), pdfOptions())
	}

	t.Logf("SHA-256 of the two renders: %s %s", sums[0], sums[1])

	if sums[0] != sums[1] {
		t.Errorf("two renders of the same multi-repository result differ: %s, %s", sums[0], sums[1])
	}

	other := pdfOptions()
	other.Title = "Another title"

	if renderSHA(t, merged, filepath.Join(dir, "other.pdf"), other) == sums[0] {
		t.Error("negative control: a render with another title has the same SHA-256")
	}
}

// TestPDFVerifyRedactionCorpus is FR-1.8 for the PDF (scan-engine §13.5 and §6.5 item 6): for every
// corpus fixture that plants a templated secret, and for the merged multi-repository result, the
// text of the PDF holds no planted secret and no run of 8 or more of its characters outside the
// public prefix of its template. The PDF shows the findings, so the text is not vacuous.
func TestPDFVerifyRedactionCorpus(t *testing.T) {
	cases, spans := pdfCorpus(t), publicSpans(t)
	merged, all := mergedCorpus(t, cases)
	dir, planted := t.TempDir(), 0

	for i, c := range append(cases, pdfCase{name: "merged", fx: uploadFixture{secrets: all}, res: merged}) {
		out := filepath.Join(dir, "r"+string(rune('a'+i))+".pdf")
		if err := report.RenderPDF(t.Context(), c.res, out, pdfOptions()); err != nil {
			t.Fatalf("%s: RenderPDF: %v", c.name, err)
		}

		text := pdfText(t, out)
		joined := string(pdfTextForms(text)[2]) // a rule id broken across lines is still found
		for _, f := range c.res.Findings {
			if !strings.Contains(joined, f.RuleID) {
				t.Errorf("%s: the PDF text lacks the finding %s", c.name, f.RuleID)
			}
		}

		leaks := pdfLeaks(text, c.fx.secrets, spans)
		for _, j := range leaks {
			t.Errorf("%s: the PDF text holds 8 or more characters of planted secret #%d", c.name, j+1)
		}

		planted += len(c.fx.secrets)
		t.Logf("%s: %d planted secrets, %d findings, %d occurrences in the PDF text", c.name, len(c.fx.secrets), len(c.res.Findings), len(leaks))
	}

	if planted == 0 {
		t.Fatal("the corpus planted no secret: the property was not exercised")
	}
}

// TestPDFVerifyRedactionNegativeControl is the test of the test: the data file is built from the
// scratch unredacted result (one finding per secret, the secret as its message) and handed to Typst
// directly, past the writer that scans data.json. The search must then find every planted secret
// in the PDF text, so a secret that reaches the PDF is reported.
func TestPDFVerifyRedactionNegativeControl(t *testing.T) {
	cases, spans := pdfCorpus(t), publicSpans(t)
	controls := 0

	for _, c := range cases {
		raw, ok := unredacted(c)
		if !ok {
			continue
		}

		data, err := report.PDFData(raw, pdfOptions())
		if err != nil {
			t.Fatalf("%s: PDFData: %v", c.name, err)
		}

		out := filepath.Join(t.TempDir(), "unredacted.pdf")
		compileScratch(t, data, out)

		if got := pdfLeaks(pdfText(t, out), c.fx.secrets, spans); len(got) != len(c.fx.secrets) {
			t.Errorf("%s: the search finds %d of %d secrets in the PDF of the unredacted result", c.name, len(got), len(c.fx.secrets))
		}

		controls++
	}

	if controls == 0 {
		t.Fatal("no corpus result has a finding to carry the secrets")
	}
}

// compileScratch writes data and the embedded template into a scratch directory and compiles it with
// the Typst command of the report, without the secret scan of the report's writer.
func compileScratch(t *testing.T, data []byte, out string) {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "data.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}

	files := typst.Files()

	err := fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}

		if d.IsDir() {
			return os.Mkdir(filepath.Join(dir, filepath.FromSlash(p)), 0o700)
		}

		b, err := fs.ReadFile(files, p)
		if err != nil {
			return err
		}

		return os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}

	runner := typst.Runner{Exec: execTypst}

	bin, err := runner.Locate(t.Context())
	if err != nil {
		t.Fatalf("typst: %v", err)
	}

	if err := runner.Compile(t.Context(), bin, dir, out, 0); err != nil {
		t.Fatalf("typst compile: %v", err)
	}
}
