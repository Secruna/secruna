// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"math/rand/v2"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// The HTML report (FR-2.11, FR-1.8, NFR-2.4): one self-contained file, every string from the
// result escaped, deterministic, with the sections of the assessment outline.

const (
	htmlSample = "testdata/markdown/sample-result.json"
	htmlGolden = "testdata/html/hostile.golden.html"
	htmlCSP    = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
	hostile    = "<script>alert(1)</script>"
)

// sampleResult is the Markdown sample result: one repository unit, seven findings, a partially
// assessed category with an unparsed file, and three categories without rules.
func sampleResult(t *testing.T) schema.Result {
	t.Helper()

	raw, err := os.ReadFile(htmlSample)
	if err != nil {
		t.Fatal(err)
	}

	var res schema.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode %s: %v", htmlSample, err)
	}

	return res
}

// hostileResult is the sample result with attacker-chosen text in a finding title, message,
// remediation, evidence and file name, in an MCP server name and in the path of an unparsed file.
func hostileResult(t *testing.T) schema.Result {
	t.Helper()

	res := sampleResult(t)
	res.Findings[0].Title = hostile + " checked out before the agent runs"
	res.Findings[0].Message = `job review" onmouseover="alert(1)" x="`
	res.Findings[0].Remediation = "open javascript:alert(1) and check out the base ref."
	res.Findings[1].Location.Path = `"><script>alert(1)</script>.mcp.json`
	res.Findings[1].Evidence = json.RawMessage(`{"server":"\" onmouseover=alert(1) javascript:alert(1)"}`)
	res.NotAssessed[0].Path = ".codex/" + hostile + ".toml"

	var inv map[string]any
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}

	servers, _ := inv["mcp_servers"].([]any)
	if len(servers) == 0 {
		t.Fatal("the sample has no MCP server")
	}

	servers[0].(map[string]any)["name"] = hostile + `" onmouseover="alert(1)`

	var err error
	if res.Inventory, err = json.Marshal(inv); err != nil {
		t.Fatal(err)
	}

	return res
}

func renderHTML(t *testing.T, res schema.Result) string {
	t.Helper()

	out, err := report.RenderHTML(res)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}

	return string(out)
}

// htmlElement is one start tag of a parsed document.
type htmlElement struct {
	name  string
	attrs []xml.Attr
}

// parseHTML reads every start tag of doc with the HTML mode of encoding/xml (auto-closed void
// elements, HTML entities) and fails on a document it cannot read.
func parseHTML(t *testing.T, doc string) []htmlElement {
	t.Helper()

	d := xml.NewDecoder(strings.NewReader(doc))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity

	var out []htmlElement

	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out
		}

		if err != nil {
			t.Fatalf("the HTML does not parse: %v", err)
		}

		if se, ok := tok.(xml.StartElement); ok {
			out = append(out, htmlElement{name: strings.ToLower(se.Name.Local), attrs: se.Attr})
		}
	}
}

var externalURL = regexp.MustCompile(`(?i)^\s*(https?:|//|javascript:)`)

// TestHTMLSelfContained: the report has no script, no event handler attribute, no src or href to
// a remote or javascript: URL, and carries the Content-Security-Policy meta tag.
func TestHTMLSelfContained(t *testing.T) {
	t.Parallel()

	for name, res := range map[string]schema.Result{"sample": sampleResult(t), "hostile": hostileResult(t)} {
		doc := renderHTML(t, res)
		if regexp.MustCompile(`(?i)<script|@import|url\(`).MatchString(doc) {
			t.Errorf("%s: the report holds a script, an import or a url()", name)
		}

		if regexp.MustCompile(`(?i)(src|href)\s*=\s*["']?\s*(https?:|//)`).MatchString(doc) {
			t.Errorf("%s: the report references a remote URL", name)
		}

		csp := 0

		for _, e := range parseHTML(t, doc) {
			if e.name == "script" || e.name == "link" || e.name == "iframe" || e.name == "object" {
				t.Errorf("%s: element <%s>", name, e.name)
			}

			attr := map[string]string{}
			for _, a := range e.attrs {
				attr[strings.ToLower(a.Name.Local)] = a.Value
				if strings.HasPrefix(strings.ToLower(a.Name.Local), "on") {
					t.Errorf("%s: event handler attribute %s on <%s>", name, a.Name.Local, e.name)
				}

				if k := strings.ToLower(a.Name.Local); (k == "src" || k == "href" || k == "action") && externalURL.MatchString(a.Value) {
					t.Errorf("%s: %s=%q on <%s>", name, k, a.Value, e.name)
				}
			}

			if e.name == "meta" && strings.EqualFold(attr["http-equiv"], "Content-Security-Policy") {
				csp++
				if attr["content"] != htmlCSP {
					t.Errorf("%s: CSP %q, want %q", name, attr["content"], htmlCSP)
				}
			}
		}

		if csp != 1 {
			t.Errorf("%s: %d CSP meta tags, want 1", name, csp)
		}
	}
}

// TestHTMLGolden: the hostile result renders as the golden file, with every attacker-chosen string
// escaped as text and none of them in an attribute.
func TestHTMLGolden(t *testing.T) {
	t.Parallel()

	got := renderHTML(t, hostileResult(t))

	want, err := os.ReadFile(htmlGolden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("HTML differs from %s (-want +got):\n%s", htmlGolden, diff)
	}

	for _, raw := range []string{hostile, `onmouseover="alert`, `"><script`} {
		if strings.Contains(got, raw) {
			t.Errorf("the report holds %q unescaped", raw)
		}
	}

	for _, escaped := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt; checked out",       // finding title
		"job review&#34; onmouseover=&#34;alert(1)",               // message
		"&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;.mcp.json", // file name
		"&lt;script&gt;alert(1)&lt;/script&gt;&#34; onmouseover",  // MCP server name
		"open javascript:alert(1) and check out",                  // remediation, as text
	} {
		if !strings.Contains(got, escaped) {
			t.Errorf("the report lacks the escaped text %q", escaped)
		}
	}

	for _, e := range parseHTML(t, got) {
		for _, a := range e.attrs {
			if strings.Contains(a.Value, "alert") || strings.Contains(a.Value, "javascript") {
				t.Errorf("attribute %s of <%s> carries scanned text %q", a.Name.Local, e.name, a.Value)
			}
		}
	}
}

// TestHTMLDeterministic: two renders of the same result are byte-identical, and the report holds
// no time but the result's own.
func TestHTMLDeterministic(t *testing.T) {
	t.Parallel()

	res := hostileResult(t)

	first, second := renderHTML(t, res), renderHTML(t, res)
	if first != second {
		t.Fatal("two renders of the same result differ")
	}

	if regexp.MustCompile(`20\d\d-\d\d-\d\d`).MatchString(first) {
		t.Error("the report of a deterministic result holds a date")
	}
}

// TestHTMLSections: the sections follow the assessment outline, findings of a unit are sorted by
// severity, the summary has the SVG chart and the exit-code threshold.
func TestHTMLSections(t *testing.T) {
	t.Parallel()

	doc := renderHTML(t, sampleResult(t))

	var headings []string
	for _, m := range regexp.MustCompile(`<h2[^>]*>([^<]*)</h2>`).FindAllStringSubmatch(doc, -1) {
		headings = append(headings, html.UnescapeString(m[1]))
	}

	want := []string{"Summary", "Unit github.com/acme/app", "OWASP Agentic Top 10", "Not assessed", "Limits of this assessment"}
	if diff := cmp.Diff(want, headings); diff != "" {
		t.Errorf("headings (-want +got):\n%s", diff)
	}

	if !strings.Contains(doc, "<svg") || !strings.Contains(doc, "Exit 1 (findings at or above: high)") {
		t.Error("the summary lacks the SVG chart or the exit-code threshold")
	}

	var sev []string
	for _, m := range regexp.MustCompile(`<span class="sev sev-([a-z]+)">`).FindAllStringSubmatch(doc, -1) {
		sev = append(sev, m[1])
	}

	if diff := cmp.Diff([]string{"critical", "critical", "high", "high", "medium", "low", "info"}, sev); diff != "" {
		t.Errorf("finding order (-want +got):\n%s", diff)
	}
}

// asiRow returns the text of the row of the OWASP grid for id.
func asiRow(t *testing.T, doc, id string) string {
	t.Helper()

	m := regexp.MustCompile(`(?s)<tr id="` + id + `">(.*?)</tr>`).FindStringSubmatch(doc)
	if m == nil {
		t.Fatalf("no grid row for %s", id)
	}

	return html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[1], " "))
}

// TestHTMLOWASPGrid: a category with rules and an unparsed input is partial and names the file; a
// category without rules is "no rule in this version"; a missing, unknown or not-assessed entry
// is never shown as assessed.
func TestHTMLOWASPGrid(t *testing.T) {
	t.Parallel()

	res := sampleResult(t)

	var cov map[string]report.CoverageEntry
	if err := json.Unmarshal(res.Coverage, &cov); err != nil {
		t.Fatal(err)
	}

	delete(cov, "ASI03")

	unknown := cov["ASI06"]
	unknown.Status = "mostly"
	cov["ASI06"] = unknown

	skipped := cov["ASI09"]
	skipped.Status = "not_assessed"
	cov["ASI09"] = skipped

	var err error
	if res.Coverage, err = json.Marshal(cov); err != nil {
		t.Fatal(err)
	}

	doc := renderHTML(t, res)

	for _, tc := range []struct {
		id, want, not string
	}{
		{"ASI05", "partially assessed", ""},
		{"ASI05", ".codex/config.toml", ""},
		{"ASI07", "no rule in this version", "assessed,"},
		{"ASI01", "assessed", "partially"},
		{"ASI03", "not assessed", "no rule"},
		{"ASI06", "not assessed", "no rule"},
		{"ASI09", "not assessed (rules present)", "no rule"},
	} {
		row := asiRow(t, doc, tc.id)
		if !strings.Contains(row, tc.want) || tc.not != "" && strings.Contains(row, tc.not) {
			t.Errorf("%s: row %q, want %q and not %q", tc.id, row, tc.want, tc.not)
		}
	}

	if row := asiRow(t, doc, "ASI01"); strings.Contains(row, "not assessed") {
		t.Errorf("ASI01: row %q, want assessed", row)
	}

	// The sentence of "Not assessed" agrees with the grid: a missing or unknown entry is not
	// counted as a category without rules.
	sentence := "<li>ASI categories without rules in Scan 0.1.0: ASI07, ASI08, ASI10. " +
		"ASI categories whose rules were not assessed: ASI09. " +
		"ASI categories whose coverage is missing or not known: ASI03, ASI06.</li>"
	if !strings.Contains(doc, sentence) {
		t.Errorf("the section \"Not assessed\" lacks %q", sentence)
	}
}

// TestHTMLUnlistedServerUnit: an MCP server whose unit is not in units is shown, in a section that
// says so; a unit that a finding and a server both name gets one section.
func TestHTMLUnlistedServerUnit(t *testing.T) {
	t.Parallel()

	for name, finding := range map[string]bool{"server only": false, "server and finding": true} {
		res := sampleResult(t)

		var inv map[string]any
		if err := json.Unmarshal(res.Inventory, &inv); err != nil {
			t.Fatal(err)
		}

		server := inv["mcp_servers"].([]any)[0].(map[string]any)
		server["unit"], server["name"] = "github.com/acme/other", "stray-server"

		var err error
		if res.Inventory, err = json.Marshal(inv); err != nil {
			t.Fatal(err)
		}

		if finding {
			res.Findings[0].Unit = "github.com/acme/other"
		}

		doc := renderHTML(t, res)

		_, section, ok := strings.Cut(doc, "<h2>Unit github.com/acme/other</h2>")
		if !ok {
			t.Errorf("%s: the report has no section for the unit of the server", name)

			continue
		}

		section, _, _ = strings.Cut(section, "<h2")
		if !strings.Contains(section, "unit not listed in the result") || !strings.Contains(section, "<td>stray-server</td>") {
			t.Errorf("%s: section %q, want the server and the note on the unit", name, section)
		}

		if strings.Contains(section, "No finding was reported") == finding {
			t.Errorf("%s: section %q disagrees with the findings of the unit", name, section)
		}

		if n := strings.Count(doc, "<h2>Unit github.com/acme/other</h2>"); n != 1 {
			t.Errorf("%s: %d sections for the unit, want 1", name, n)
		}
	}
}

// htmlTags returns every tag of doc with its attributes, in order. The template engine escapes < in
// text, so text that is no markup adds none.
func htmlTags(doc string) []string { return regexp.MustCompile(`<[^>]*>`).FindAllString(doc, -1) }

// markupResult is the sample result with a text of next as every free text of a finding, as the name
// of an MCP server, as the path and detail of an unparsed file and in the id of a unit.
func markupResult(t *testing.T, next func() string) schema.Result {
	t.Helper()

	res := sampleResult(t)

	var inv map[string]any
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}

	inv["mcp_servers"].([]any)[0].(map[string]any)["name"] = next()

	var err error
	if res.Inventory, err = json.Marshal(inv); err != nil {
		t.Fatal(err)
	}

	f := &res.Findings[0]
	f.RuleID, f.Title, f.Message, f.Remediation, f.Location.Path = next(), next(), next(), next(), next()

	if f.Evidence, err = json.Marshal(map[string]string{"value": next()}); err != nil {
		t.Fatal(err)
	}

	res.Findings[1].Unit = "unlisted " + next() // a section of its own
	res.NotAssessed[0].Path, res.NotAssessed[0].Detail = next(), next()

	return res
}

// TestHTMLMarkupFixed: whatever a scanned file puts in a name, a path or a text, the page has exactly
// the tags and attributes that harmless text gives. The texts are pieces of markup, of a template, of
// a character reference and of invalid UTF-8, joined at random with a fixed seed, another text per
// field: a render under the race detector is slow, so one render tries ten texts.
func TestHTMLMarkupFixed(t *testing.T) {
	t.Parallel()

	pieces := []string{
		hostile, `" onmouseover="alert(1)`, "'><img src=//example.com>", "javascript:alert(1)", "</style>", "</title>",
		"<!--", "-->", "]]>", "{{.Limits}}", "&lt;", "&#60;", "&", "<", ">", "`", "=", `\`, "\x00", "\xff", "\n", "\u202e", "\u2028", "a", " ",
	}
	r := rand.New(rand.NewPCG(1, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	want := htmlTags(renderHTML(t, markupResult(t, func() string { return "harmless" })))

	for range 20 {
		var texts []string

		res := markupResult(t, func() string {
			var s strings.Builder
			for range r.IntN(7) {
				s.WriteString(pieces[r.IntN(len(pieces))])
			}

			texts = append(texts, s.String())

			return s.String()
		})

		if diff := cmp.Diff(want, htmlTags(renderHTML(t, res))); diff != "" {
			t.Fatalf("one of the texts %q changes the markup (-harmless +got):\n%s", texts, diff)
		}
	}
}

// TestHTMLUploadRefused: an upload projection is refused as the PDF refuses it.
func TestHTMLUploadRefused(t *testing.T) {
	t.Parallel()

	res := sampleResult(t)
	res.Run = json.RawMessage(strings.Replace(string(res.Run), `"complete":`, `"projection": "upload", "complete":`, 1))

	if out, err := report.RenderHTML(res); !errors.Is(err, report.ErrUploadProjection) || out != nil {
		t.Fatalf("RenderHTML of an upload projection: %d bytes, %v; want ErrUploadProjection", len(out), err)
	}
}

// htmlText is the text a browser shows for doc: tags removed and entities decoded.
func htmlText(doc []byte) []byte {
	return []byte(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(doc), "")))
}

// TestHTMLCorpus: the HTML text of every corpus result, as written through the SafeWriter, holds no
// 8-character fragment of any planted secret (FR-1.8). Negative control: the HTML text of the
// scratch unredacted result holds every secret of its fixture.
func TestHTMLCorpus(t *testing.T) {
	cases := pdfCorpus(t)
	merged, secrets := mergedCorpus(t, cases)
	controls := 0

	for _, c := range append(cases, pdfCase{name: "merged", fx: uploadFixture{secrets: secrets}, res: merged}) {
		doc, err := report.RenderHTML(c.res)
		if err != nil {
			t.Fatalf("%s: RenderHTML: %v", c.name, err)
		}

		var out bytes.Buffer
		if _, err := (report.SafeWriter{Stdout: &out, Stderr: io.Discard}).ToStdout(t.Context(), report.Output{Format: "html", Data: doc, Findings: c.res.Findings}); err != nil {
			t.Fatalf("%s: write: %v", c.name, err)
		}

		for _, form := range [][]byte{out.Bytes(), htmlText(out.Bytes())} {
			if got := pdfLeaks(form, c.fx.secrets); len(got) > 0 {
				t.Errorf("%s: the HTML holds %d of %d planted secrets", c.name, len(got), len(c.fx.secrets))
			}
		}

		raw, ok := unredacted(c)
		if !ok || c.name == "merged" {
			continue
		}

		leaky, err := report.RenderHTML(raw)
		if err != nil {
			t.Fatalf("%s: RenderHTML of the unredacted result: %v", c.name, err)
		}

		if got := pdfLeaks(htmlText(leaky), c.fx.secrets); len(got) != len(c.fx.secrets) {
			t.Errorf("negative control %s: the search finds %d of %d secrets in the unredacted HTML", c.name, len(got), len(c.fx.secrets))
		}

		controls++
	}

	if controls == 0 {
		t.Fatal("negative control: no corpus result has a finding to carry the secrets")
	}
}
