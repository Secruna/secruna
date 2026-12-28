// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
// returns those that plant at least one templated secret, in byte order of their names, then the
// loose configuration fixtures (looseCases) and the rule cases (ruleCases) that plant one. It fails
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

	out = append(append(out, looseCases(t, all)...), ruleCases(t, all)...)
	scannedCorpus = out

	return slices.Clone(out)
}

const (
	moduleDir    = "../../.."
	templateOpen = "{{secret:"
)

// fixtureRoots are the directories below the module whose fixture files a scan can read. The rule cases
// have their own check (ruleCases).
var fixtureRoots = []string{"testdata/fixtures", "internal/scan/report/testdata", "integrations/ci/test/fixtures"} //nolint:gochecknoglobals // read-only test table

// templatedFixtures returns the files of fixtureRoots with a templated secret, relative to the module.
func templatedFixtures(t *testing.T) []string {
	t.Helper()

	var out []string

	for _, root := range fixtureRoots {
		files := templatedFiles(t, filepath.Join(moduleDir, filepath.FromSlash(root)))
		if len(files) == 0 {
			t.Fatalf("%s holds no file with a templated secret", root)
		}

		for _, f := range files {
			out = append(out, root+"/"+f)
		}
	}

	return out
}

// looseFixtures are the scan fixtures with a templated secret that are single files of other tests:
// the file below the module and the place where a client reads it, in the repository or the home.
var looseFixtures = []struct{ file, place string }{ //nolint:gochecknoglobals // read-only test table
	{"integrations/ci/test/fixtures/weakening/dot-claude/settings.json", "repo/.claude/settings.json"},
	{"internal/scan/report/testdata/emitpolicy/dot-claude.json", "home/.claude.json"},
	{"internal/scan/report/testdata/emitpolicy/dot-mcp.json", "repo/.mcp.json"},
	{"internal/scan/report/testdata/emitpolicy/scripts/deploy.sh", "repo/scripts/deploy.sh"},
	{"testdata/fixtures/clients-extra/gemini-project-settings.json", "repo/.gemini/settings.json"},
	{"testdata/fixtures/discovery/mcp-clients/claude-code/dot-claude.json", "home/.claude.json"},
	{"testdata/fixtures/discovery/mcp-clients/codex/user-config.toml", "home/.codex/config.toml"},
	{"testdata/fixtures/discovery/mcp-inventory/dot-mcp.json", "repo/.mcp.json"},
	{"testdata/fixtures/skeleton/mcp-claude/dot-mcp.json", "repo/.mcp.json"},
	{"testdata/fixtures/skeleton/repo/dot-mcp.json", "repo/.mcp.json"},
}

// notScanned reports whether a fixture file with the text of a template has no scan result of its
// own: the corpus (pdfCorpus scans it), hook payloads (input of Guard), documentation, and the Codex
// auth.json files, whose template is no pattern and which discovery lists by name without opening, and
// the Python test programs beside the CI fixtures.
func notScanned(rel string) bool {
	p := strings.TrimPrefix(rel, "testdata/fixtures/")

	return strings.HasPrefix(p, "corpus/") || strings.HasPrefix(p, "hook-payloads/") ||
		strings.HasSuffix(p, ".md") || strings.HasPrefix(p, "discovery/codex/") && strings.HasSuffix(p, "/auth.json") ||
		strings.HasPrefix(p, "integrations/ci/test/fixtures/") && strings.HasSuffix(p, ".py")
}

// unlistedFixtures returns the files with a templated secret that no part of the corpus covers.
func unlistedFixtures(files []string) []string {
	var out []string

	for _, p := range files {
		if !notScanned(p) && !slices.ContainsFunc(looseFixtures, func(l struct{ file, place string }) bool { return l.file == p }) {
			out = append(out, p)
		}
	}

	return out
}

// TestPDFCorpusCoversFixtures: every fixture file with a templated secret is in the corpus or in notScanned.
// Negative control: a new file is reported.
func TestPDFCorpusCoversFixtures(t *testing.T) {
	t.Parallel()

	files := templatedFixtures(t)
	if got := unlistedFixtures(files); len(files) == 0 || len(got) > 0 {
		t.Errorf("%d files with a templated secret, not covered: %v", len(files), got)
	}

	if got := unlistedFixtures(append(files, "testdata/fixtures/skeleton/new/dot-mcp.json")); !slices.Equal(got, []string{"testdata/fixtures/skeleton/new/dot-mcp.json"}) {
		t.Errorf("negative control: not covered: %v, want the new file", got)
	}
}

// looseCases scans each of looseFixtures at its place in an otherwise empty repository and home. It
// fails when a fixture file with a templated secret is neither in the table nor notScanned, so that
// a new fixture cannot stay outside the search.
func looseCases(t *testing.T, all []*rules.Rule) []pdfCase {
	t.Helper()

	if missing := unlistedFixtures(templatedFixtures(t)); len(missing) > 0 {
		t.Fatalf("fixtures with a templated secret that are not in looseFixtures: %v", missing)
	}

	var out []pdfCase

	for _, l := range looseFixtures {
		raw, err := os.ReadFile(filepath.Join(moduleDir, filepath.FromSlash(l.file)))
		if err != nil {
			t.Fatal(err)
		}

		data, values, err := ruletest.Expand(raw, l.file)
		if err != nil || len(values) == 0 {
			t.Fatalf("%s: %d planted secrets, error %v", l.file, len(values), err)
		}

		work := t.TempDir()
		fx := uploadFixture{work: work, repo: filepath.Join(work, "repo"), home: filepath.Join(work, "home"), secrets: values}

		for name, b := range map[string][]byte{
			"repo/.git/config": []byte("[remote \"origin\"]\n\turl = https://github.com/acme/fixture.git\n"),
			"home/.keep":       nil,
			l.place:            data,
		} {
			target := filepath.Join(work, filepath.FromSlash(name))
			if err := errors.Join(os.MkdirAll(filepath.Dir(target), 0o750), os.WriteFile(target, b, 0o600)); err != nil {
				t.Fatal(err)
			}
		}

		c := pdfCase{name: strings.TrimSuffix(l.file, filepath.Ext(l.file)), fx: fx, res: corpusResult(t, fx, all)}

		doc, err := report.RenderJSON(c.res)
		if _, path, _ := strings.Cut(l.place, "/"); err != nil || !bytes.Contains(doc, []byte(path)) {
			t.Fatalf("%s: the scan did not read the file at %s (%v)", l.file, l.place, err)
		}

		out = append(out, c)
	}

	return out
}

// templatedFiles returns the files below dir that hold the text of a secret template, relative to dir
// and with slashes.
func templatedFiles(t *testing.T, dir string) []string {
	t.Helper()

	var out []string

	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		b, err := fs.ReadFile(os.DirFS(dir), p)
		if bytes.Contains(b, []byte(templateOpen)) {
			out = append(out, p)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// ruleCases scans every co-located rule case that plants a templated secret, user, managed and
// Windows cases included. The cases of a rule that this build does not run are left out: the schema of
// a result refuses their findings. A file with a template that belongs to no rule case fails.
func ruleCases(t *testing.T, active []*rules.Rule) []pdfCase {
	t.Helper()

	var cat rules.Catalogue

	all, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}

	rulesDir := filepath.Join("..", "..", "..", "rules")
	infos := make([]report.RuleInfo, 0, len(active))
	runs := map[string]bool{}

	for _, r := range active {
		infos = append(infos, report.RuleInfo{ID: r.ID, ASI: r.ASI})
		runs[r.ID] = true
	}

	cases := map[string]ruletest.Case{}

	for _, r := range all {
		for _, tc := range r.Tests {
			c := ruletest.NewCase(rulesDir, r, tc)
			cases[c.Seed] = c
		}
	}

	var seeds []string

	for _, p := range templatedFiles(t, rulesDir) {
		parts := strings.SplitN(p, "/", 3)
		if len(parts) < 3 {
			t.Fatalf("%s holds a templated secret outside a rule case", p)
		}

		seeds = append(seeds, parts[0]+"/"+parts[1])
	}

	var out []pdfCase

	for _, seed := range slices.Compact(seeds) { // the walk is in lexical order
		c, ok := cases[seed]
		if !ok {
			t.Fatalf("%s holds a templated secret and is no case of the catalogue", seed)
		}

		if !runs[c.Rule.ID] {
			continue
		}

		work := t.TempDir()

		values, err := ruletest.Verify(t.Context(), active, c, work)
		if err != nil || len(values) == 0 {
			t.Fatalf("%s: %d planted secrets, error %v", seed, len(values), err)
		}

		finals, nodes, err := ruletest.ScanMaterialised(t.Context(), c, work)
		if err != nil {
			t.Fatalf("%s: %v", seed, err)
		}

		data, err := json.Marshal(finals)
		if err != nil {
			t.Fatal(err)
		}

		findings := []schema.Finding{}
		if err := json.Unmarshal(data, &findings); err != nil {
			t.Fatal(err)
		}

		out = append(out, pdfCase{name: "rules/" + seed, fx: uploadFixture{secrets: values}, res: assembleCase(t, findings, nodes, infos)})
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
		data = bytes.ReplaceAll(data, []byte(`"local/acme-app"`), []byte(`"local/`+slug+`"`)) // a rule case

		// The id of a finding follows its unit (scan-engine §5.1): the same problem in two cases stays two.
		var res schema.Result
		if err := json.Unmarshal(data, &res); err != nil {
			t.Fatal(err)
		}

		for i, f := range res.Findings {
			sum := sha256.Sum256([]byte(f.Unit + "\n" + f.Fingerprint))
			res.Findings[i].ID = "f_" + hex.EncodeToString(sum[:6])
		}

		if data, err = report.RenderJSON(res); err != nil {
			t.Fatal(err)
		}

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

// pdfLeaks returns the indexes of the secrets that the PDF text holds 8 or more characters of
// (scan-engine §13.5). The fixed text of a template counts too: the 4-character prefix that a report
// shows by design never fills a run of 8. Only the scheme of a secret URL is no leak, as every
// report links to pages.
func pdfLeaks(text []byte, secrets []string) []int {
	var out []int

	forms := pdfTextForms(text)
	for _, f := range forms {
		forms = append(forms, bytes.ReplaceAll(f, []byte(`\`), nil)) // JSON and PDF escapes
	}

	for i, s := range secrets {
		for j := 0; j+uploadMinLeak <= len(s); j++ {
			run := []byte(s[j : j+uploadMinLeak])
			if string(run) != "https://" && slices.ContainsFunc(forms, func(f []byte) bool { return bytes.Contains(f, run) }) {
				out = append(out, i)

				break
			}
		}
	}

	return out
}

// pdfObjectText returns the text of the objects of a PDF, which pdftotext does not show: the file
// outside its streams and every stream, inflated where it inflates and as it is otherwise, each followed
// by its literal and hex strings decoded (escapes, UTF-16BE). It covers the outline, the Info and XMP
// metadata, /Alt and /ActualText of the tags, annotations and attachments, Flate-encoded or not. A
// stream coded with another filter (ASCII85, LZW) is searched in its coded form only.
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
			end = len(body) // a stream without an end is searched to the end of the file
		}

		if zr, err := zlib.NewReader(bytes.NewReader(body[:end])); err == nil {
			b, _ := io.ReadAll(io.LimitReader(zr, 64<<20)) // a truncated stream still gives its start
			bufs = append(bufs, b)
		} else {
			bufs = append(bufs, body[:end]) // not compressed, or coded with a filter that is not undone
		}

		rest = bytes.TrimPrefix(body[end:], []byte("endstream"))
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
// The fixed text of a template (a long token prefix, a webhook host) is part of the secret: more than
// its first 4 characters is a leak, the URL scheme aside.
func TestPDFLeakSearch(t *testing.T) {
	t.Parallel()

	secret, err := ruletest.Synthetic("github_token", "pdf-leak-search", 1)
	if err != nil {
		t.Fatal(err)
	}

	secret = secret[:10] + "fi" + secret[12:] // a pair that a typeset text may show as one ligature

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
		if got := pdfLeaks([]byte(tc.text), []string{secret}); !slices.Equal(got, tc.want) {
			t.Errorf("%s: leaks %v, want %v", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		template, text string
		want           []int
	}{
		{"github_pat", "Evidence: gith\u2026 (93 characters)", nil},
		{"github_pat", "Evidence: github_pat_\u2026", []int{0}},
		{"jwt", "Evidence: eyJhbGciOiJIUzI1NiJ9.\u2026", []int{0}},
		{"private_key_pem", "Evidence: -----BEGIN\u2026", []int{0}},
		{"private_key_pem", "Evidence: \u2026-----END", []int{0}},
		{"slack_webhook", "see https://docs.example.com/", nil},
		{"slack_webhook", "see https://hooks.slack.com/", []int{0}},
	} {
		value, err := ruletest.Synthetic(tc.template, "pdf-leak-search", 1)
		if err != nil {
			t.Fatal(err)
		}

		if got := pdfLeaks([]byte(tc.text), []string{value}); !slices.Equal(got, tc.want) {
			t.Errorf("%s in %q: leaks %v, want %v", tc.template, tc.text, got, tc.want)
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
		{"uncompressed attachment", head + "2 0 obj << /Type /EmbeddedFile >>\nstream\n<" + utf16hex + ">\nendstream\nendobj\n", []int{0}},
		{"stream without an end", head + "2 0 obj << /Type /Metadata >>\nstream\n<" + utf16hex + ">\n", []int{0}},
		{"prefix only", head + "2 0 obj << /Title (" + secret[:4] + "...) >> endobj\n", nil},
		{"no string", head, nil},
	}

	for _, tc := range cases {
		if got := pdfLeaks(pdfObjectText([]byte(tc.pdf)), []string{secret}); !slices.Equal(got, tc.want) {
			t.Errorf("%s: leaks %v, want %v", tc.name, got, tc.want)
		}

		if tc.want != nil && pdfLeaks([]byte(tc.pdf), []string{secret}) != nil {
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
	cases := pdfCorpus(t)
	merged, all := mergedCorpus(t, cases)

	if got := pdfLeaks(writtenPDFData(t, merged), all); len(got) > 0 {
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

		if got := pdfLeaks(first, c.fx.secrets); len(got) > 0 && c.name != lateOnly {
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

		if got := pdfLeaks(data, c.fx.secrets); len(got) != len(c.fx.secrets) {
			t.Errorf("negative control %s: the search finds %d of %d secrets in the unredacted data file", c.name, len(got), len(c.fx.secrets))
		}

		controls++
	}

	if controls == 0 {
		t.Fatal("negative control: no corpus result has a finding to carry the secrets")
	}
}

// TestPDFLateRedactionWarns: when the secret scan of the writer of data.json removes a secret, the
// render warns with secret_redacted_late on the standard error stream, without the secret, although
// WriteDir returns no diagnostics. Negative control: a result without a late redaction gives no warning.
func TestPDFLateRedactionWarns(t *testing.T) {
	seen := map[bool]int{}

	for _, c := range pdfCorpus(t) {
		if c.name != lateOnly && c.name != "redaction" {
			continue
		}

		file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
		if err != nil {
			t.Fatal(err)
		}

		stderr := os.Stderr
		os.Stderr = file

		func() {
			defer func() { os.Stderr = stderr }()

			writtenPDFData(t, c.res)
		}()

		if err := file.Close(); err != nil {
			t.Fatal(err)
		}

		got, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}

		late := c.name == lateOnly
		if warned := bytes.Contains(got, []byte("warning: "+report.CodeSecretRedactedLate+": ")); warned != late {
			t.Errorf("%s: late redaction warned %t, want %t", c.name, warned, late)
		}

		if len(pdfLeaks(got, c.fx.secrets)) > 0 {
			t.Errorf("%s: the warning holds a planted secret", c.name)
		}

		seen[late]++
	}

	if seen[true] != 1 || seen[false] != 1 {
		t.Fatalf("cases with and without a late redaction: %v, want one of each", seen)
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
		// the one member of the archive that is unpacked: tar fails, and with it the step, when it is absent
		`--strip-components=1 typst-x86_64-unknown-linux-musl/typst`,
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

	// The pins are values in the workflow file, so that a pin changes only by a reviewed commit.
	for _, pin := range []string{`TYPST_VERSION: [0-9]+\.[0-9]+\.[0-9]+`, `TYPST_SHA256: "[0-9a-f]{64}"`, `VERAPDF_DIGEST: "sha256:[0-9a-f]{64}"`} {
		if !regexp.MustCompile(`(?m)^      ` + pin + `(\s|$)`).MatchString(job) {
			t.Errorf("job pdf has no literal pin %s", pin)
		}
	}

	if strings.Contains(job, "vars.") {
		t.Error("job pdf reads a repository variable")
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
