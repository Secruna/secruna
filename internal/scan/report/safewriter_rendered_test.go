// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// renderedPatterns are the patterns of synthetic whose text secrets.Detect
// finds without key context.
func renderedPatterns() []string {
	return []string{
		"private_key_pem", "anthropic_key", "openai_key", "github_token", "gitlab_token", "npm_token",
		"slack_token", "slack_webhook", "aws_access_key_id", "google_api_key", "azure_client_secret",
		"secruna_token", "jwt", "basic_auth_url", "bearer_literal", "password_pair",
	}
}

// renderedOutputs renders res with the real Markdown and table renderers,
// the table at several widths and with colour, so that Markdown escapes and
// table wrapping both reach the late writer. The key names the case.
func renderedOutputs(t *testing.T, res schema.Result) map[string]Output {
	t.Helper()

	outs := map[string]Output{"md": {Format: "md", Data: []byte(renderMarkdown(t, res, MarkdownOptions{}))}}

	for _, opts := range []TableOptions{{Width: 40}, {Width: 57}, {Width: 100}, {Width: 100, Color: true, ShowInfo: true}, {Width: 40, Color: true, ShowInfo: true}} {
		name := fmt.Sprintf("table width %d colour %t", opts.Width, opts.Color)
		outs[name] = Output{Format: "table", Data: []byte(renderTable(t, res, opts))}
	}

	for k, o := range outs {
		o.Findings = res.Findings
		outs[k] = o
	}

	return outs
}

// TestLateRedactionRenderedFormats: a
// secret that a renderer writes unredacted is caught by the late writer
// although the Markdown renderer escapes it (\_, \~, &#58;, &#64;) and the
// table renderer wraps it across lines (a PEM block, a long token cut hard
// at the width). No 8-character fragment of its random part is left, the
// redaction is reported as secret_redacted_late, and strict-late refuses.
func TestLateRedactionRenderedFormats(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 1)) //nolint:gosec // G404: deterministic test input, not a secret

	for _, pattern := range renderedPatterns() {
		text, core := synthetic(r, pattern)
		if len(secrets.Detect(text, "")) == 0 {
			t.Fatalf("%s: the synthetic text is not detected: the case would prove nothing", pattern)
		}

		res := loadResult(t, sampleMarkdownResult)
		res.Findings[0].Message = "token " + text + " in the server arguments"

		for name, out := range renderedOutputs(t, res) {
			t.Run(pattern+"/"+name, func(t *testing.T) {
				t.Parallel()

				if !shows(out.Data, core) {
					t.Fatal("the renderer does not show the secret: the case would prove nothing")
				}

				var stdout bytes.Buffer

				diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), out)
				if err != nil {
					t.Fatalf("write: %v", err)
				}

				if shows(stdout.Bytes(), core) {
					t.Error("the written output still shows 8 or more characters of the secret")
				}

				if !lateReported(diags, out.Format, res.Findings[0].RuleID) {
					t.Errorf("no %s for format %s and rule %s: %+v", CodeSecretRedactedLate, out.Format, res.Findings[0].RuleID, diags)
				}

				var strict bytes.Buffer
				if _, err := (SafeWriter{Stdout: &strict, StrictLate: true}).ToStdout(t.Context(), out); !errors.Is(err, ErrLateRedaction) || strict.Len() != 0 {
					t.Errorf("strict-late: error %v, %d bytes written; want ErrLateRedaction and 0", err, strict.Len())
				}
			})
		}
	}
}

// TestRenderHTMLRefusesEntitySplitSecret: html/template writes +, ' and " as entities, so a secret
// next to or with one of them is not in the bytes that the late writer scans. RenderHTML then gives
// ErrLateRedaction and no output; a secret that the late writer finds in the bytes is left to it.
func TestRenderHTMLRefusesEntitySplitSecret(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(542, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	_, value := synthetic(r, "github_token")
	value = value[len(value)-16:]

	key := "pass" + "word"
	for name, message := range map[string]string{
		"double quotes": key + `="` + value + `"`,
		"single quotes": key + `='` + value + `'`,
		"JSON":          `{"` + key + `":"` + value + `"}`,
		"plus sign":     key + "=" + value[:4] + "+" + value[4:],
	} {
		if len(secrets.Detect(message, "")) == 0 {
			t.Fatalf("%s: the text is not detected: the case would prove nothing", name)
		}

		res := loadResult(t, sampleMarkdownResult)
		res.Findings[0].Message = message

		out, err := RenderHTML(res)
		if !errors.Is(err, ErrLateRedaction) || out != nil || strings.Contains(fmt.Sprint(err), value[4:]) {
			t.Errorf("%s: %d bytes, error %v; want none and ErrLateRedaction without the text", name, len(out), err)
		}
	}

	for _, pattern := range renderedPatterns() {
		text, core := synthetic(r, pattern)
		res := loadResult(t, sampleMarkdownResult)
		res.Findings[0].Message = "token " + text + " in the server arguments"

		data, err := RenderHTML(res)
		if errors.Is(err, ErrLateRedaction) {
			continue // refused: nothing is shown
		}

		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}

		var stdout bytes.Buffer

		diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), Output{Format: "html", Data: data, Findings: res.Findings})
		if err != nil || shows(stdout.Bytes(), core) || !lateReported(diags, "html", res.Findings[0].RuleID) {
			t.Errorf("%s: error %v, shown %t, diagnostics %+v; want the secret redacted and reported", pattern, err, shows(stdout.Bytes(), core), diags)
		}
	}
}

// lateReported reports whether diags hold a secret_redacted_late that names
// the format, and every secret_redacted_late names the rule.
func lateReported(diags []schema.Diagnostic, format, rule string) bool {
	found := false

	for _, d := range diags {
		if d.Code != CodeSecretRedactedLate {
			continue
		}

		if d.RuleID != rule {
			return false
		}

		found = found || strings.Contains(d.Message, "output format "+format+":")
	}

	return found
}

// TestLateRedactionRenderedCleanUnchanged checks clean input with the real
// renderers and the labels they print: the renderings of the samples, and of
// one result that every renderer accepts, hold no secret and pass the strict
// late writer unchanged byte for byte. As a control, each of them with a
// secret appended is refused, so a writer that checks nothing does not pass.
func TestLateRedactionRenderedCleanUnchanged(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 12)) //nolint:gosec // G404: deterministic test input, not a secret
	secret, _ := synthetic(r, "github_token")

	full, selected := ciFixture(t)
	outs := map[string]Output{}

	for i := range full.Findings {
		full.Findings[i].Target = skeletonInput().Findings[0].Target // RenderJSON checks the schema
	}

	for source, res := range map[string]schema.Result{
		"markdown sample": loadResult(t, sampleMarkdownResult), "table sample": loadResult(t, sampleTableResult),
		"hostile names": loadResult(t, hostileResult), "full": full,
	} {
		for name, out := range renderedOutputs(t, res) {
			outs[source+", "+name] = out
		}
	}

	for format, render := range map[string]func() ([]byte, error){
		"json":        func() ([]byte, error) { return RenderJSON(full) },
		"sarif":       func() ([]byte, error) { return sarif.Render(&full, sarif.Options{}) },
		"html":        func() ([]byte, error) { return RenderHTML(full) },
		"junit":       func() ([]byte, error) { return RenderJUnit(full, selected) },
		"codequality": func() ([]byte, error) { return RenderCodeQuality(full) },
	} {
		data, err := render()
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}

		outs["full, "+format] = Output{Format: format, Data: data}
	}

	for name, out := range outs {
		var stdout bytes.Buffer

		w := SafeWriter{Stdout: &stdout, StrictLate: true}

		diags, err := w.ToStdout(t.Context(), out)
		if err != nil || len(diags) != 0 || len(out.Data) == 0 || !bytes.Equal(stdout.Bytes(), out.Data) {
			t.Errorf("%s: error %v, %d diagnostics, %d bytes, unchanged %t; want none, 0, some, true",
				name, err, len(diags), len(out.Data), bytes.Equal(stdout.Bytes(), out.Data))
		}

		out.Data = append(bytes.Clone(out.Data), "\n"+secret+"\n"...)
		if _, err := w.ToStdout(t.Context(), out); !errors.Is(err, ErrLateRedaction) {
			t.Errorf("%s with a secret appended: error %v, want ErrLateRedaction", name, err)
		}
	}
}

// TestLateRedactionTableColouredHardCut: the line that wrap cut hard inside a
// token is the coloured one, so it is longer in bytes and runes than every
// other line, and no line without an escape sequence reaches the width. The
// width is still read from the visible characters, the cut is joined, and
// the token is redacted with secret_redacted_late.
func TestLateRedactionTableColouredHardCut(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 2)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")
	width := 40
	head := fmt.Sprintf("%-8s  SCN-101  ", "HIGH")
	cut := width - len(head)

	data := []byte("Scanned  repo  (1 file)\n" +
		sgrHigh + "HIGH" + sgrReset + head[len("HIGH"):] + text[:cut] + "\n" +
		findingIndent + text[cut:] + "\n" +
		"Found    1 finding\n")

	var stdout bytes.Buffer

	diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), Output{Format: "table", Data: data})
	if err != nil {
		t.Fatalf("write: %v", err)
	}

	if shows(stdout.Bytes(), core) {
		t.Error("the written output still shows 8 or more characters of the secret")
	}

	if !lateReported(diags, "table", "") {
		t.Errorf("no %s for format table: %+v", CodeSecretRedactedLate, diags)
	}
}

// TestLateRedactionTableBreakAfterKeyword: the table breaks a line of
// exactly the full width at the space after the word that makes the next
// token a secret, and then cuts the token hard. Every alignment of the text
// with the width is tried, so that each kind of break falls at each place.
func TestLateRedactionTableBreakAfterKeyword(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 4)) //nolint:gosec // G404: deterministic test input, not a secret
	_, core := synthetic(r, "bearer_literal")
	_, more := synthetic(r, "bearer_literal")
	core += more

	for name, text := range map[string]string{
		"bearer":   "Bearer " + core,
		"password": "pass" + "word: " + core,
	} {
		if len(secrets.Detect(text, "")) == 0 {
			t.Fatalf("%s: the text is not detected: the case would prove nothing", name)
		}

		for pad := range minTableWidth {
			res := loadResult(t, sampleMarkdownResult)
			res.Findings[0].Message = strings.Repeat("a", pad) + " " + text
			out := Output{Format: "table", Data: []byte(renderTable(t, res, TableOptions{Width: minTableWidth})), Findings: res.Findings}

			if !shows(out.Data, core) {
				t.Fatalf("%s, pad %d: the renderer does not show the secret: the case would prove nothing", name, pad)
			}

			var stdout bytes.Buffer

			diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), out)
			if err != nil {
				t.Fatalf("%s, pad %d: write: %v", name, pad, err)
			}

			if shows(stdout.Bytes(), core) {
				t.Errorf("%s, pad %d: the written output still shows 8 or more characters of the secret", name, pad)
			}

			if !lateReported(diags, "table", res.Findings[0].RuleID) {
				t.Errorf("%s, pad %d: no %s for format table: %+v", name, pad, CodeSecretRedactedLate, diags)
			}
		}
	}
}

// TestLateRedactionJUnitCharacterReferences: the XML encoder writes quotes
// and line breaks as character references, so a secret behind a quote is not
// in the bytes as its pattern expects it. The late writer still finds it.
func TestLateRedactionJUnitCharacterReferences(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 5)) //nolint:gosec // G404: deterministic test input, not a secret
	_, core := synthetic(r, "password_pair")
	key := "pass" + "word"
	pem, pemCore := synthetic(r, "private_key_pem")

	for name, c := range map[string]struct{ text, core string }{
		"double quotes": {key + `="` + core + `"`, core},
		"single quotes": {key + `='` + core + `'`, core},
		"JSON":          {`{"` + key + `":"` + core + `"}`, core},
		"ampersand":     {`https://alice:` + core + `&x@db.example.com/app`, core},
		"line break":    {"Bearer\n" + core, core},
		"PEM block":     {pem, pemCore},
	} {
		if len(secrets.Detect(c.text, "")) == 0 {
			t.Fatalf("%s: the text is not detected: the case would prove nothing", name)
		}

		var enc bytes.Buffer
		if err := xml.EscapeText(&enc, []byte(c.text)); err != nil {
			t.Fatal(err)
		}

		out := Output{Format: "junit", Data: []byte(`<failure message="` + enc.String() + `"></failure>` + "\n")}

		var stdout bytes.Buffer

		diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), out)
		if err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}

		if shows(stdout.Bytes(), c.core) || !lateReported(diags, "junit", "") {
			t.Errorf("%s: shown %t, diagnostics %+v; want the secret redacted and reported", name, shows(stdout.Bytes(), c.core), diags)
		}

		if _, err := (SafeWriter{Stdout: &stdout, StrictLate: true}).ToStdout(t.Context(), out); !errors.Is(err, ErrLateRedaction) {
			t.Errorf("%s: strict-late: error %v, want ErrLateRedaction", name, err)
		}
	}
}

// TestRenderTableLinesWithinWidth checks what the late writer relies on to
// find the width of a table: every line the renderer writes, with the
// colours removed, is at most the width, so a line cut hard is a longest
// line.
func TestRenderTableLinesWithinWidth(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 3)) //nolint:gosec // G404: deterministic test input, not a secret
	text, _ := synthetic(r, "private_key_pem")

	res := loadResult(t, sampleMarkdownResult)
	res.Findings[0].Message = "token " + text + " in the server arguments"
	res.Findings[0].Title = strings.Repeat("x", 120)

	for _, path := range []string{sampleTableResult, hostileResult} {
		for _, in := range []schema.Result{res, loadResult(t, path)} {
			for _, opts := range []TableOptions{{Width: 40, Color: true, ShowInfo: true}, {Width: 57}, {Width: 100, Color: true}} {
				for line := range strings.SplitSeq(renderTable(t, in, opts), "\n") {
					if n := visibleWidth([]byte(line)); n > opts.Width {
						t.Errorf("%s, width %d: a line of %d visible characters", path, opts.Width, n)
					}
				}
			}
		}
	}
}
