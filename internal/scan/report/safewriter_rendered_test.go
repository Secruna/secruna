// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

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

	for _, opts := range []TableOptions{{Width: 40}, {Width: 57}, {Width: 100}, {Width: 100, Color: true, ShowInfo: true}} {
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

				diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), out)
				if err != nil {
					t.Fatalf("write: %v", err)
				}

				if shows(stdout.Bytes(), core) {
					t.Error("the written output still shows 8 or more characters of the secret")
				}

				if !lateReported(diags, out.Format) {
					t.Errorf("no %s for format %s: %+v", CodeSecretRedactedLate, out.Format, diags)
				}

				var strict bytes.Buffer
				if _, err := (SafeWriter{Stdout: &strict, StrictLate: true}).ToStdout(t.Context(), out); !errors.Is(err, ErrLateRedaction) || strict.Len() != 0 {
					t.Errorf("strict-late: error %v, %d bytes written; want ErrLateRedaction and 0", err, strict.Len())
				}
			})
		}
	}
}

// lateReported reports whether diags hold a secret_redacted_late that names
// the format.
func lateReported(diags []schema.Diagnostic, format string) bool {
	for _, d := range diags {
		if d.Code == CodeSecretRedactedLate && strings.Contains(d.Message, "output format "+format+":") {
			return true
		}
	}

	return false
}

// TestLateRedactionRenderedCleanUnchanged checks clean input for the
// normalised views: the Markdown and table renderings of the samples, which
// hold no secret, pass the strict late writer unchanged byte for byte.
func TestLateRedactionRenderedCleanUnchanged(t *testing.T) {
	t.Parallel()

	for _, path := range []string{sampleMarkdownResult, sampleTableResult, hostileResult} {
		for name, out := range renderedOutputs(t, loadResult(t, path)) {
			var stdout bytes.Buffer

			diags, err := (SafeWriter{Stdout: &stdout, StrictLate: true}).ToStdout(t.Context(), out)
			if err != nil || len(diags) != 0 || !bytes.Equal(stdout.Bytes(), out.Data) {
				t.Errorf("%s, %s: error %v, %d diagnostics, unchanged %t; want none, 0, true",
					path, name, err, len(diags), bytes.Equal(stdout.Bytes(), out.Data))
			}
		}
	}
}
