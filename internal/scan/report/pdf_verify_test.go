// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build integration && unix

// The tests of this file need the real Typst CLI (0.14 or 0.15) and pdftotext on PATH; a missing
// program fails them. They run with the build tag integration:
// go test -tags integration ./internal/scan/report -run 'TestPDFVerify'

package report_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/report/typst"
	"github.com/secruna/secruna/pkg/schema"
)

// renderSHA renders res to out and returns the SHA-256 of the PDF.
func renderSHA(t *testing.T, render pdfRender, res schema.Result, out string, opts report.PDFOptions) string {
	t.Helper()

	if err := render(res, out, opts); err != nil {
		t.Fatalf("render: %v", err)
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

// pdfText extracts the text of a PDF with pdftotext, in reading order and in content-stream order
// (-raw, which keeps the lines of one table cell together), and requires it to be nonempty.
func pdfText(t *testing.T, path string) []byte {
	t.Helper()

	var all []byte

	for _, mode := range [][]string{nil, {"-raw"}} {
		args := append(append([]string{"-enc", "UTF-8"}, mode...), path, "-")

		text, err := exec.CommandContext(t.Context(), "pdftotext", args...).Output()
		if err != nil {
			t.Fatalf("pdftotext %v: %v", mode, err)
		}

		if len(strings.TrimSpace(string(text))) == 0 {
			t.Fatal("pdftotext extracted no text: the property would hold vacuously")
		}

		all = append(append(all, text...), "\n\f\n"...)
	}

	return all
}

// pdfAllText is the text of the PDF (pdfText) and the strings of its objects (pdfObjectText): the
// outline, the metadata, the tags' /Alt and /ActualText, annotations and attachments.
func pdfAllText(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return append(append(pdfText(t, path), "\n\f\n"...), pdfObjectText(b)...)
}

// TestPDFVerifyDeterminism is NFR-2.4: the multi-repository result of the corpus rendered twice,
// each time from a temporary directory of a different path and into a different file, gives PDFs
// with the same SHA-256. Negative control: a render with another title differs, so equal hashes are
// not those of two empty or constant files.
func TestPDFVerifyDeterminism(t *testing.T) {
	render := pdfCommand(t)
	merged, _ := mergedCorpus(t, pdfCorpus(t))
	if n := repositoryUnits(t, merged); n < 2 {
		t.Fatalf("the merged result has %d repository units, want 2 or more", n)
	}

	dir := t.TempDir()
	sums := make([]string, 2)

	// The two renders differ in every input of the process that could carry the time or the locale: a
	// PDF that took its date from the clock, the time zone or SOURCE_DATE_EPOCH of the caller differs.
	envs := []map[string]string{
		{"TZ": "UTC", "LC_ALL": "C", "LANG": "C", "SOURCE_DATE_EPOCH": "1"},
		{"TZ": "Pacific/Kiritimati", "LC_ALL": "de_DE.UTF-8", "LANG": "tr_TR.UTF-8", "SOURCE_DATE_EPOCH": "2000000000"},
	}

	for i, tmp := range []string{"t", "a-longer-temporary-directory"} {
		if err := os.Mkdir(filepath.Join(dir, tmp), 0o700); err != nil {
			t.Fatal(err)
		}

		for k, v := range envs[i] {
			t.Setenv(k, v)
		}

		t.Setenv("TMPDIR", filepath.Join(dir, tmp)) // the private directory of the render is created below it
		out := filepath.Join(dir, tmp+".pdf")
		sums[i] = renderSHA(t, render, merged, out, pdfOptions())

		// The date of the PDF is the end of the scan (0 for a deterministic result), never the clock.
		if got, want := pdfCreationDate(t, out), wantCreationDate(t, merged); got != want {
			t.Errorf("render %d: the PDF is dated %d, want %d (the end of the scan): the date is not pinned", i+1, got, want)
		}
	}

	t.Logf("SHA-256 of the two renders: %s %s", sums[0], sums[1])

	if sums[0] != sums[1] {
		t.Errorf("two renders of the same multi-repository result differ: %s, %s", sums[0], sums[1])
	}

	other := pdfOptions()
	other.Title = "Another title"

	if renderSHA(t, render, merged, filepath.Join(dir, "other.pdf"), other) == sums[0] {
		t.Error("negative control: a render with another title has the same SHA-256")
	}

	// Negative control of the date check: a result that ended at another time gives a PDF of that date,
	// so the check reads the date of the PDF and is not met by a constant.
	later := withFinishedAt(t, merged, "2031-05-06T07:08:09.000Z")
	out := filepath.Join(dir, "later.pdf")

	if renderSHA(t, render, later, out, pdfOptions()) == sums[0] {
		t.Error("negative control: a render of a result with another end date has the same SHA-256")
	}

	if got := pdfCreationDate(t, out); got != 1935817689 {
		t.Errorf("negative control: the PDF of a scan that ended at 2031-05-06T07:08:09Z is dated %d", got)
	}
}

// withFinishedAt returns res as a non-deterministic run that ended at ts.
func withFinishedAt(t *testing.T, res schema.Result, ts string) schema.Result {
	t.Helper()

	var run map[string]any
	if err := json.Unmarshal(res.Run, &run); err != nil {
		t.Fatal(err)
	}

	run["finished_at"], run["deterministic"] = ts, false

	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}

	res.Run = b

	return res
}

// wantCreationDate is the date that RenderPDF must give the PDF of res: the end of the scan in Unix
// seconds, or 0 for a deterministic result.
func wantCreationDate(t *testing.T, res schema.Result) int64 {
	t.Helper()

	var run struct {
		FinishedAt    string `json:"finished_at"`
		Deterministic bool   `json:"deterministic"`
	}
	if err := json.Unmarshal(res.Run, &run); err != nil {
		t.Fatal(err)
	}

	end, err := time.Parse(time.RFC3339Nano, run.FinishedAt)
	if run.Deterministic || err != nil {
		return 0
	}

	return end.Unix()
}

// pdfCreationDate reads the creation date of a PDF with pdfinfo, in Unix seconds. A PDF without a
// readable creation date fails the test.
func pdfCreationDate(t *testing.T, path string) int64 {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "pdfinfo", "-isodates", path).Output()
	if err != nil {
		t.Fatalf("pdfinfo: %v", err)
	}

	for line := range strings.SplitSeq(string(out), "\n") {
		v, ok := strings.CutPrefix(line, "CreationDate:")
		if !ok {
			continue
		}

		for _, layout := range []string{"2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05Z07"} {
			if d, err := time.Parse(layout, strings.TrimSpace(v)); err == nil {
				return d.Unix()
			}
		}

		t.Fatalf("pdfinfo: unreadable creation date %q", strings.TrimSpace(v))
	}

	t.Fatal("pdfinfo: the PDF has no creation date")

	return 0
}

// corpusPDFDir is where the PDFs of the corpus are written: the directory that SECRUNA_PDF_DIR names, so
// that the job pdf validates the same files with veraPDF after the test, or else a temporary one.
func corpusPDFDir(t *testing.T) string {
	t.Helper()

	dir := os.Getenv("SECRUNA_PDF_DIR") //nolint:forbidigo // the CI job passes the output directory of this test
	if dir == "" {
		return t.TempDir()
	}

	if err := os.MkdirAll(dir, 0o750); err != nil { //nolint:gosec // G703: the CI job that runs the test names the directory
		t.Fatal(err)
	}

	return dir
}

// TestPDFVerifyRedactionCorpus is FR-1.8 for the PDF (scan-engine §13.5 and §6.5 item 6): for every
// corpus fixture that plants a templated secret, and for the merged multi-repository result, the
// text of the PDF holds no planted secret and no run of 8 or more of its characters outside the
// public prefix of its template. The PDF shows the findings, so the text is not vacuous.
func TestPDFVerifyRedactionCorpus(t *testing.T) {
	render := pdfCommand(t)
	cases, spans := pdfCorpus(t), publicSpans(t)
	merged, all := mergedCorpus(t, cases)
	dir, planted := corpusPDFDir(t), 0

	for _, c := range append(cases, pdfCase{name: "merged", fx: uploadFixture{secrets: all}, res: merged}) {
		out := filepath.Join(dir, "corpus-"+strings.ReplaceAll(c.name, "/", "-")+".pdf")
		if err := render(c.res, out, pdfOptions()); err != nil {
			t.Fatalf("%s: render: %v", c.name, err)
		}

		text := pdfAllText(t, out)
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

		// The search of the PDF objects alone finds a secret that is only in the document title (Info,
		// XMP) and the outline: the visible text is glyph ids, so a hit there is not the pdftotext text.
		opts := pdfOptions()
		opts.Title = "Report " + c.fx.secrets[0]

		if data, err = report.PDFData(raw, opts); err != nil {
			t.Fatalf("%s: PDFData: %v", c.name, err)
		}

		compileScratch(t, data, out)

		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}

		if got := pdfLeaks(pdfObjectText(b), c.fx.secrets[:1], spans); len(got) != 1 {
			t.Errorf("%s: the search of the PDF objects misses a secret in the document title", c.name)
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

	// Compile the deliberately unredacted input directly, bypassing the report command.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "typst", "compile", "--root", dir,
		"--input", "data=data.json", "--ignore-system-fonts",
		"--package-path", filepath.Join(dir, "no-packages"),
		"--package-cache-path", filepath.Join(dir, "no-packages"),
		"--creation-timestamp", "0", "--pdf-standard", "ua-1", filepath.Join(dir, "main.typ"), out)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + filepath.Dir(cmd.Path), "HOME=" + dir, "SOURCE_DATE_EPOCH=0"}
	if err := cmd.Run(); err != nil {
		t.Fatalf("typst compile: %v", err)
	}
}
