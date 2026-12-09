// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

// The inputs and the text search of the PDF checks of scan-engine §13.5 and §6.5 (FR-1.8, FR-2.11,
// NFR-2.4). The checks that need Typst and pdftotext are in pdf_verify_test.go (build tag
// integration); what they rely on is tested here without them, so that a gate run without Typst
// still proves the corpus is not empty and the search finds a leak.

// pdfCase is one corpus fixture that plants templated secrets, with its scan result.
type pdfCase struct {
	name string
	fx   uploadFixture
	res  schema.Result
}

// pdfCorpus scans every fixture of the end-to-end corpus (the real-world directory aside) and
// returns those that plant at least one templated secret, in byte order of their names. It fails
// when the redaction or the multi-client fixture is missing, so that the property is never checked
// over an empty corpus.
func pdfCorpus(t *testing.T) []pdfCase {
	t.Helper()

	var cat rules.Catalogue

	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	var out []pdfCase

	err = filepath.WalkDir(uploadCorpusDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || d.Name() != "tree" || strings.Contains(filepath.ToSlash(p), "/realworld/") {
			return err
		}

		fx := materialise(t, filepath.Dir(p))
		if len(fx.secrets) == 0 {
			return fs.SkipDir
		}

		// The user unit is read from the fixture home only, never from the home of the test process.
		t.Setenv("HOME", fx.home)

		for _, v := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA"} {
			t.Setenv(v, "")
		}

		name, err := filepath.Rel(uploadCorpusDir, filepath.Dir(p))
		if err != nil {
			return err
		}

		out = append(out, pdfCase{name: filepath.ToSlash(name), fx: fx, res: corpusResult(t, fx, all)})

		return fs.SkipDir
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"multi-client", "redaction"} {
		if !slices.ContainsFunc(out, func(c pdfCase) bool { return c.name == want }) {
			t.Fatalf("the corpus fixture %s plants no secret or is missing", want)
		}
	}

	return out
}

// mergedCorpus is the multi-repository result of the corpus: the results of every case merged as
// secruna report merge does, with every secret of every case. Every fixture is materialised with the
// same origin and host, so each result is given its own repository id and host first, as results
// collected from different repositories and machines carry.
func mergedCorpus(t *testing.T, cases []pdfCase) (schema.Result, []string) {
	t.Helper()

	var (
		inputs  [][]byte
		secrets []string
	)

	for _, c := range cases {
		data, err := report.RenderJSON(c.res)
		if err != nil {
			t.Fatal(err)
		}

		slug := strings.ReplaceAll(c.name, "/", "-")
		data = bytes.ReplaceAll(data, []byte(`"github.com/acme/fixture"`), []byte(`"github.com/acme/`+slug+`"`))
		data = bytes.ReplaceAll(data, []byte(`"`+plantedHost+`"`), []byte(`"`+slug+"."+plantedHost+`"`))
		inputs, secrets = append(inputs, data), append(secrets, c.fx.secrets...)
	}

	res, err := report.Merge(inputs)
	if err != nil {
		t.Fatalf("merge the corpus results: %v", err)
	}

	return res, secrets
}

// pdfTextForms are the forms of extracted PDF text that the leak search reads: as extracted,
// with typographic ligatures spelt out, and then with every line-end hyphen and every space removed,
// so that a secret broken across lines or table cells is still found.
func pdfTextForms(text []byte) [][]byte {
	plain := strings.NewReplacer("\ufb00", "ff", "\ufb01", "fi", "\ufb02", "fl", "\ufb03", "ffi", "\ufb04", "ffl",
		"\ufb05", "ft", "\ufb06", "st", "\u00ad", "").Replace(string(text))

	var joined strings.Builder

	rs := []rune(plain)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if (r == '-' || r == '\u2010') && i+1 < len(rs) && unicode.IsSpace(rs[i+1]) {
			continue // a hyphen that ends a line
		}

		if !unicode.IsSpace(r) {
			joined.WriteRune(r)
		}
	}

	return [][]byte{text, []byte(plain), []byte(joined.String())}
}

// pdfLeaks returns the indexes of the secrets that the PDF text holds 8 or more characters of,
// outside the public prefix and suffix of their template (scan-engine §13.5).
func pdfLeaks(text []byte, secrets []string, spans [][2]string) []int {
	var out []int

	forms := pdfTextForms(text)
	for i, s := range secrets {
		if slices.ContainsFunc(forms, func(f []byte) bool { return leaked(f, s, spans) }) {
			out = append(out, i)
		}
	}

	return out
}

// lateOnly is the corpus fixture whose secret is the name of an MCP server, an object key that the
// engine does not detect as a value: only the secret scan of the writer of data.json (the last line of
// defence, scan-engine §5.4 step 5) removes it, so it is absent from the PDF but present in PDFData.
const lateOnly = "redaction/negative"

// unredacted is the scratch result of the negative control: the result of c with one finding per
// planted secret whose message is the secret itself, as a result would be if the engine did not
// redact. No production path builds such a result. A result without a finding to copy returns false.
func unredacted(c pdfCase) (schema.Result, bool) {
	if len(c.res.Findings) == 0 {
		return schema.Result{}, false
	}

	res := c.res
	res.Findings = nil

	for _, s := range c.fx.secrets {
		f := c.res.Findings[0]
		f.Message = "value " + s
		res.Findings = append(res.Findings, f)
	}

	return res, true
}

// TestPDFLeakSearch is the test of the leak search: a fragment of 8 characters, a secret broken
// across a line by a hyphen or by a cell boundary, and a secret spelt with a ligature are found;
// the 4-character prefix that the report shows by design, 7 characters and an unrelated text are not.
func TestPDFLeakSearch(t *testing.T) {
	t.Parallel()

	secret, err := ruletest.Synthetic("github_token", "pdf-leak-search", 1)
	if err != nil {
		t.Fatal(err)
	}

	secret = secret[:10] + "fi" + secret[12:] // a pair that a typeset text may show as one ligature
	spans := [][2]string{{"ghp_", ""}}

	cases := []struct {
		name string
		text string
		want []int
	}{
		{"whole", "Evidence: " + secret + "\n", []int{0}},
		{"middle fragment of 8", "x " + secret[14:22] + " y", []int{0}},
		{"hyphen at a line end", secret[:16] + "-\n" + secret[16:], []int{0}},
		{"cell boundary", secret[:13] + "   \n   " + secret[13:], []int{0}},
		{"ligature", strings.Replace(secret, "fi", "\ufb01", 1), []int{0}},
		{"prefix only", "Evidence: " + secret[:4] + "\u2026 (40 characters, sha256 0123abcd)", nil},
		{"seven characters", "x " + secret[14:21] + " y", nil},
		{"unrelated", "Agent configuration assessment", nil},
	}
	for _, tc := range cases {
		if got := pdfLeaks([]byte(tc.text), []string{secret}, spans); !slices.Equal(got, tc.want) {
			t.Errorf("%s: leaks %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestPDFDataCorpus: the data file that Typst renders the report from holds no 8-character
// fragment of any secret of any corpus fixture (lateOnly aside), nor of the merged multi-repository
// result, and is byte-identical when built twice (FR-1.8, NFR-2.4). Negative control: the data file of
// the scratch unredacted result holds every secret of its fixture, so the search finds a secret that
// reaches the data file.
func TestPDFDataCorpus(t *testing.T) {
	cases, spans := pdfCorpus(t), publicSpans(t)
	merged, _ := mergedCorpus(t, cases)

	var engineRedacted []string
	for _, c := range cases {
		if c.name != lateOnly {
			engineRedacted = append(engineRedacted, c.fx.secrets...)
		}
	}

	if n := repositoryUnits(t, merged); n < 2 {
		t.Fatalf("the merged result has %d distinct repository units, want 2 or more", n)
	}

	controls := 0

	for _, c := range append(cases, pdfCase{name: "merged", fx: uploadFixture{secrets: engineRedacted}, res: merged}) {
		first, err := report.PDFData(c.res, pdfOptions())
		if err != nil {
			t.Fatalf("%s: PDFData: %v", c.name, err)
		}

		second, err := report.PDFData(c.res, pdfOptions())
		if err != nil || !bytes.Equal(first, second) {
			t.Errorf("%s: two data files of the same result differ (%v)", c.name, err)
		}

		if got := pdfLeaks(first, c.fx.secrets, spans); len(got) > 0 && c.name != lateOnly {
			t.Errorf("%s: the data file holds %d of %d planted secrets", c.name, len(got), len(c.fx.secrets))
		}

		raw, ok := unredacted(c)
		if !ok || c.name == "merged" {
			continue
		}

		data, err := report.PDFData(raw, pdfOptions())
		if err != nil {
			t.Fatalf("%s: PDFData of the unredacted result: %v", c.name, err)
		}

		if got := pdfLeaks(data, c.fx.secrets, spans); len(got) != len(c.fx.secrets) {
			t.Errorf("negative control %s: the search finds %d of %d secrets in the unredacted data file", c.name, len(got), len(c.fx.secrets))
		}

		controls++
	}

	if controls == 0 {
		t.Fatal("negative control: no corpus result has a finding to carry the secrets")
	}
}

// repositoryUnits counts the distinct repository units of a result.
func repositoryUnits(t *testing.T, res schema.Result) int {
	t.Helper()

	var units []struct{ ID, Kind string }
	if err := json.Unmarshal(res.Units, &units); err != nil {
		t.Fatal(err)
	}

	ids := map[string]bool{}
	for _, u := range units {
		if u.Kind == "repository" {
			ids[u.ID] = true
		}
	}

	return len(ids)
}

// TestPDFVerifyJob: the tests that need Typst run only in the job pdf of ci.yml. The job exists, cannot
// be skipped or ignored, and runs the determinism and redaction tests of this package, the offline test
// of the egress gate inside a network namespace with only loopback up, and veraPDF with the PDF/UA-1
// profile on the report and on its copy without structure tree.
func TestPDFVerifyJob(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}

	start := regexp.MustCompile(`(?m)^  pdf:\s*$`).FindIndex(data)
	if start == nil {
		t.Fatal("ci.yml has no job pdf")
	}

	job := string(data[start[1]:])
	if next := regexp.MustCompile(`(?m)^  [A-Za-z0-9_-]+:\s*$`).FindStringIndex(job); next != nil {
		job = job[:next[0]]
	}

	for _, want := range []string{
		"sha256sum --check --strict",
		"go test -tags integration -count=1 -v -run '^(TestPDFVerify|TestRenderPDFTypst)' ./internal/scan/report",
		"sudo unshare --net -- sh -eu -c '",
		"ip link set lo up",
		`go test -tags integration -count=1 -v -run "^TestReportPDFOffline" ./tools/repo-checks/egress`,
		"--flavour ua1 --format mrr /data/report.pdf",
		`grep -Fq 'isCompliant="true"' "$out/report.xml"`,
		"pdfseparate -f 1 -l 1",
		`grep -Fq 'isCompliant="false"' "$out/untagged.xml"`,
	} {
		if !strings.Contains(job, want) {
			t.Errorf("job pdf does not run %q", want)
		}
	}

	if strings.Contains(job, "continue-on-error") || strings.Contains(job, "if:") {
		t.Error("job pdf can be skipped or ignored")
	}
}
