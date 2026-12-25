// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"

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

// scannedCorpus is the result of the first complete pdfCorpus call; a call that fails stores nothing.
var scannedCorpus []pdfCase //nolint:gochecknoglobals // test only: one corpus scan shared by the tests of a process

// pdfCorpus scans every fixture of the end-to-end corpus (the real-world directory aside) and
// returns those that plant at least one templated secret, in byte order of their names. It fails
// when the redaction or the multi-client fixture is missing, so that the property is never checked
// over an empty corpus. The scan takes most of the time of the tests that use it, so it runs once per
// test process; its callers set the environment, so they never run in parallel, and only read the cases.
func pdfCorpus(t *testing.T) []pdfCase {
	t.Helper()

	if scannedCorpus != nil {
		return slices.Clone(scannedCorpus)
	}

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

	scannedCorpus = out

	return slices.Clone(out)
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

// pdfObjectText returns the text of the objects of a PDF, which pdftotext does not show: the file
// outside its streams and every stream that inflates (object streams, XMP metadata), each followed by
// its literal and hex strings decoded (escapes, UTF-16BE). It covers the outline, the Info and XMP
// metadata, /Alt and /ActualText of the tags, annotations and Flate-encoded attachments.
func pdfObjectText(pdf []byte) []byte {
	var skeleton []byte

	bufs := [][]byte{nil}

	for rest := pdf; ; {
		i := bytes.Index(rest, []byte("stream"))
		if i < 0 {
			skeleton = append(skeleton, rest...)

			break
		}

		skeleton, rest = append(skeleton, rest[:i]...), rest[i+len("stream"):]
		body := bytes.TrimPrefix(bytes.TrimPrefix(rest, []byte("\r")), []byte("\n"))

		end := bytes.Index(body, []byte("endstream"))
		if end < 0 {
			break
		}

		if zr, err := zlib.NewReader(bytes.NewReader(body[:end])); err == nil {
			b, _ := io.ReadAll(io.LimitReader(zr, 64<<20)) // a truncated stream still gives its start
			bufs = append(bufs, b)
		}

		rest = body[end+len("endstream"):]
	}

	bufs[0] = skeleton

	var out []byte
	for _, b := range bufs {
		out = append(append(out, b...), '\n')
		for _, s := range pdfStrings(b) {
			out = append(append(out, s...), '\n')
		}
	}

	return out
}

// pdfStrings returns the literal and hex strings of PDF object text, decoded.
func pdfStrings(b []byte) [][]byte {
	var out [][]byte

	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '(':
			s, n := pdfLiteral(b[i+1:])
			out, i = append(out, pdfTextString(s)), i+n
		case b[i] == '<' && i+1 < len(b) && b[i+1] != '<':
			end := bytes.IndexByte(b[i+1:], '>')
			if end < 0 {
				continue
			}

			h := bytes.Join(bytes.Fields(b[i+1:i+1+end]), nil)
			if len(h)%2 == 1 {
				h = append(h, '0')
			}

			if s, err := hex.DecodeString(string(h)); err == nil {
				out, i = append(out, pdfTextString(s)), i+1+end
			}
		}
	}

	return out
}

// pdfLiteral decodes the literal string at the start of b (after its opening parenthesis) and
// returns it with the number of bytes it takes, closing parenthesis included.
func pdfLiteral(b []byte) ([]byte, int) {
	var s []byte

	depth := 0

	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '\\' && i+1 < len(b):
			i++
			switch e := b[i]; e {
			case 'n', 'r', 't', 'b', 'f':
				s = append(s, map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f'}[e])
			case '\r', '\n': // a line continuation
			default:
				if e < '0' || e > '7' {
					s = append(s, e)

					continue
				}

				v := 0
				for k := 0; k < 3 && i < len(b) && b[i] >= '0' && b[i] <= '7'; k++ {
					v, i = v*8+int(b[i]-'0'), i+1
				}

				s, i = append(s, byte(v)), i-1
			}
		case c == '(':
			depth++
			s = append(s, c)
		case c == ')' && depth == 0:
			return s, i + 1
		case c == ')':
			depth--
			s = append(s, c)
		default:
			s = append(s, c)
		}
	}

	return s, len(b)
}

// pdfTextString decodes a PDF text string: UTF-16BE or UTF-8 after their byte order mark, else as is.
func pdfTextString(s []byte) []byte {
	switch {
	case bytes.HasPrefix(s, []byte{0xfe, 0xff}):
		u := make([]uint16, 0, len(s)/2)
		for i := 2; i+1 < len(s); i += 2 {
			u = append(u, uint16(s[i])<<8|uint16(s[i+1]))
		}

		return []byte(string(utf16.Decode(u)))
	case bytes.HasPrefix(s, []byte{0xef, 0xbb, 0xbf}):
		return s[3:]
	}

	return s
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

// TestPDFObjectText: a secret in a UTF-16BE hex title, in an escaped literal string, or in a
// compressed object stream or XMP packet of a PDF is found by the search of the PDF objects; the
// raw file bytes alone would miss each of them, and the public prefix alone is not a leak.
func TestPDFObjectText(t *testing.T) {
	t.Parallel()

	secret, err := ruletest.Synthetic("github_token", "pdf-object-text", 1)
	if err != nil {
		t.Fatal(err)
	}

	utf16hex := "FEFF"
	for _, r := range secret {
		utf16hex += fmt.Sprintf("%04X", r)
	}

	escaped := ""
	for _, r := range secret {
		escaped += fmt.Sprintf(`\%03o`, r)
	}

	var z bytes.Buffer

	zw := zlib.NewWriter(&z)
	// enough repetition that deflate codes the stream instead of storing it as it is
	if _, err := zw.Write([]byte(strings.Repeat("q Q ", 512) + "3 0 obj << /Alt (" + secret + ") >> endobj")); err != nil {
		t.Fatal(err)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	head := "%PDF-1.7\n1 0 obj << /Producer (Typst) /Note (a \\(nested (pair)\\) b) >> endobj\n"
	cases := []struct {
		name string
		pdf  string
		want []int
	}{
		{"UTF-16BE hex title", head + "2 0 obj << /Title <" + utf16hex + "> >> endobj\n", []int{0}},
		{"octal-escaped literal", head + "2 0 obj << /ActualText (" + escaped + ") >> endobj\n", []int{0}},
		{"compressed object stream", head + "2 0 obj << /Filter /FlateDecode >>\nstream\n" + z.String() + "\nendstream\nendobj\n", []int{0}},
		{"prefix only", head + "2 0 obj << /Title (" + secret[:4] + "...) >> endobj\n", nil},
		{"no string", head, nil},
	}

	for _, tc := range cases {
		if got := pdfLeaks(pdfObjectText([]byte(tc.pdf)), []string{secret}, nil); !slices.Equal(got, tc.want) {
			t.Errorf("%s: leaks %v, want %v", tc.name, got, tc.want)
		}

		if tc.want != nil && pdfLeaks([]byte(tc.pdf), []string{secret}, nil) != nil {
			t.Errorf("%s: the raw bytes already show the secret, so the case does not test the decoding", tc.name)
		}
	}
}

// TestPDFDataCorpus: the data file that Typst renders the report from holds no 8-character
// fragment of any secret of any corpus fixture (lateOnly aside), nor of the merged multi-repository
// result, and is byte-identical when built twice (FR-1.8, NFR-2.4). Negative control: the data file of
// the scratch unredacted result holds every secret of its fixture, so the search finds a secret that
// reaches the data file. The data.json that is written for Typst from the merged result holds no
// secret of any fixture, lateOnly included: Typst reads nothing else that comes from the result.
func TestPDFDataCorpus(t *testing.T) {
	cases, spans := pdfCorpus(t), publicSpans(t)
	merged, all := mergedCorpus(t, cases)

	if got := pdfLeaks(writtenPDFData(t, merged), all, spans); len(got) > 0 {
		t.Errorf("merged: the written data.json holds %d of %d planted secrets", len(got), len(all))
	}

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

// writtenPDFData returns the data.json that the report command hands to Typst for res.
func writtenPDFData(t *testing.T, res schema.Result) []byte {
	t.Helper()

	in, err := report.PreparePDF(res, pdfOptions())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := in.WriteDir(t.Context(), dir); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}

	return data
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
// profile on the report, on every PDF of the corpus and on a copy without structure tree.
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
		`[ "$(printf '%s' "$TYPST_SHA256" | grep -Ec '^[0-9a-f]{64}$')" -eq 1 ]`,
		`[ "$VERAPDF_IMAGE" = docker.io/verapdf/cli ]`,
		`[ "$(printf '%s' "$VERAPDF_DIGEST" | grep -Ec '^sha256:[0-9a-f]{64}$')" -eq 1 ]`,
		`image="$VERAPDF_IMAGE@$VERAPDF_DIGEST"`,
		"sha256sum --check --strict",
		`go test -tags integration -count=1 -v -run "^(TestPDFVerify|TestRenderPDFTypst)" ./internal/scan/report`,
		"apt-get install -q -y --no-install-recommends poppler-utils strace",
		`test -z "$(ip -o link show up)"`,
		`"SECRUNA_PDF_DIR=$RUNNER_TEMP/ua1"`,
		"sudo unshare --net -- sh -eu -c '",
		"ip link set lo up",
		`go test -tags integration -count=1 -v -run "^TestReportPDFOffline" ./tools/repo-checks/egress`,
		`docker run --rm --network none "$image" --version`,
		`grep -F 'veraPDF' "$RUNNER_TEMP/verapdf-version.txt"`,
		// every PDF of the corpus test, the merged report included, and the report of the CLI
		`[ -s "$out/corpus-redaction.pdf" ]`,
		`[ -s "$out/corpus-merged.pdf" ]`,
		`-o "$out/report.pdf" internal/scan/report/testdata/multi-client-result.json`,
		`for pdf in "$out"/*.pdf; do`,
		`docker run --rm --network none -v "$out:/data:ro" "$image" --flavour ua1 --format mrr "/data/$name.pdf"`,
		`grep -Fq 'PDF/UA-1' "$out/$name.xml"`,
		`grep -Fq 'isCompliant="true"' "$out/$name.xml"`,
		`if grep -Fq 'isCompliant="false"' "$out/$name.xml"; then echo "veraPDF: $name is not PDF/UA-1"; exit 1; fi`,
		`if grep -A4 'status="failed"' "$out/$name.xml" | grep -Fq 'StructTreeRoot'; then`,
		// the copy without structure tree differs from the report in that key only
		`LC_ALL=C sed 's|/StructTreeRoot|/StructTreeNone|g' "$out/report.pdf" > "$out/untagged.pdf"`,
		`if cmp -s "$out/report.pdf" "$out/untagged.pdf"; then`,
		`docker run --rm --network none -v "$out:/data:ro" "$image" --flavour ua1 --format mrr /data/untagged.pdf`,
		`grep -Fq 'isCompliant="false"' "$out/untagged.xml"`,
		`grep -A4 'status="failed"' "$out/untagged.xml" | grep -Fq 'StructTreeRoot'`,
	} {
		if !strings.Contains(job, want) {
			t.Errorf("job pdf does not run %q", want)
		}
	}

	// The install and veraPDF steps stop at the first failed command and refuse an unset variable.
	if n := strings.Count(job, "set -eu"); n < 2 {
		t.Errorf("job pdf has %d steps with set -eu, want the install and the veraPDF step", n)
	}

	if strings.Contains(job, "set +e") || strings.Contains(job, "shell:") {
		t.Error("job pdf turns off stopping at the first failed command or changes the shell")
	}

	if strings.Contains(job, "continue-on-error") || strings.Contains(job, "if:") {
		t.Error("job pdf can be skipped or ignored")
	}
}
