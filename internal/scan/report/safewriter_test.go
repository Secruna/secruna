// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// synthetic returns a text that holds a synthetic secret of the pattern and
// core, the random part of it that no output may show. Every value is drawn
// from the seeded generator at test time and every public prefix is split, so
// this file holds no credential-shaped literal. An unknown pattern gives "".
func synthetic(r *rand.Rand, pattern string) (text, core string) {
	draw := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}

		return string(b)
	}
	upper := func(n int) string { return draw("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", n) }
	mixed := func(n int) string {
		return draw("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", n)
	}
	c := mixed(40)

	switch pattern {
	case "private_key_pem":
		return "-----BEGIN " + "PRIVATE KEY-----\n" + c + "\n-----END " + "PRIVATE KEY-----", c
	case "anthropic_key":
		return "sk-" + "ant-" + c, c
	case "openai_key":
		return "sk-" + "proj-" + c, c
	case "github_token":
		return "gh" + "p_" + c, c
	case "gitlab_token":
		return "gl" + "pat-" + c, c
	case "npm_token":
		c = mixed(36)

		return "np" + "m_" + c, c
	case "slack_token":
		return "xo" + "xb-" + c, c
	case "slack_webhook":
		return "https://hooks.slack" + ".com/services/T" + upper(8) + "/B" + upper(8) + "/" + c, c
	case "aws_access_key_id":
		c = upper(16)

		return "AK" + "IA" + c, c
	case "google_api_key":
		c = mixed(35)

		return "AI" + "za" + c, c
	case "azure_client_secret":
		c = mixed(32)

		return mixed(3) + "7Q" + "~" + c, c
	case "secruna_token":
		return "sc" + "t_" + c, c
	case "jwt":
		return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + c + "." + mixed(20), c
	case "basic_auth_url":
		return "https://alice:" + c + "@db.example.com/app", c
	case "bearer_literal":
		return "Bearer " + c, c
	case "password_pair":
		return "password=" + c, c
	case "high_entropy":
		return "signature=" + c, c
	}

	return "", ""
}

// shows reports whether out shows 8 or more consecutive characters of core
// (scan-engine §13.5).
func shows(out []byte, core string) bool {
	for i := 0; i+8 <= len(core); i++ {
		if bytes.Contains(out, []byte(core[i:i+8])) {
			return true
		}
	}

	return false
}

// tree decodes a result into maps and slices, the form the stand-in
// renderers and the injection hook work on.
func tree(t *testing.T, in Input) any {
	t.Helper()

	return decoded(t, render(t, in))
}

// decoded decodes a rendered result into maps and slices. A test with many
// cases renders once and decodes per case: render compiles the schema every
// time, which would dominate the run time.
func decoded(t *testing.T, raw []byte) any {
	t.Helper()

	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

// leaves returns a setter for every string value of v, in a fixed order.
func leaves(v any) []func(string) {
	var out []func(string)

	var walk func(v any, set func(any))

	walk = func(v any, set func(any)) {
		switch x := v.(type) {
		case string:
			out = append(out, func(s string) { set(s) })
		case []any:
			for i := range x {
				walk(x[i], func(n any) { x[i] = n })
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				walk(x[k], func(n any) { x[k] = n })
			}
		}
	}
	walk(v, func(any) {})

	return out
}

// values lists every string value of v, one per line, between the marks.
func values(v any, before, after string) []byte {
	var b bytes.Buffer

	var walk func(v any)

	walk = func(v any) {
		switch x := v.(type) {
		case string:
			b.WriteString(before + x + after + "\n")
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				walk(x[k])
			}
		}
	}
	walk(v)

	return b.Bytes()
}

// outputFormats are stand-ins that serialise every string of any tree in the
// encoding of a format. The real renderers refuse a result with a secret in a
// field such as severity, or redact or leave out the field, so they cannot
// carry a secret from every field to the wrapper; lateOutputs has their bytes.
// TestStandInMatchesRenderJSON compares the json entry with RenderJSON.
func outputFormats() map[string]func(t *testing.T, v any) []byte {
	return map[string]func(t *testing.T, v any) []byte{
		"json": func(t *testing.T, v any) []byte {
			t.Helper()

			var b bytes.Buffer

			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")

			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}

			return b.Bytes()
		},
		"sarif": func(t *testing.T, v any) []byte {
			t.Helper()

			b, err := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"results": v}}})
			if err != nil {
				t.Fatal(err)
			}

			return b
		},
		"md":          func(_ *testing.T, v any) []byte { return values(v, "- `", "`") },
		"table":       func(_ *testing.T, v any) []byte { return values(v, "", "\t|") },
		"diagnostics": func(_ *testing.T, v any) []byte { return values(v, "warning: ", "") },
	}
}

// write hands out to the write path of its format: a diagnostic sink writes
// to the standard error stream, every renderer to the standard output.
func write(ctx context.Context, w SafeWriter, out Output) ([]schema.Diagnostic, error) {
	if out.Format == "diagnostics" {
		return w.ToStderr(ctx, out)
	}

	return w.ToStdout(ctx, out)
}

// findingsOf reads the findings back from a decoded result.
func findingsOf(t *testing.T, v any) []schema.Finding {
	t.Helper()

	raw, err := json.Marshal(v.(map[string]any)["findings"])
	if err != nil {
		t.Fatal(err)
	}

	var fs []schema.Finding
	if err := json.Unmarshal(raw, &fs); err != nil {
		t.Fatal(err)
	}

	return fs
}

// lateInput is the skeleton result with every message passed through the
// normal redaction of scan-engine §5.4 step 3.
func lateInput() Input {
	in := skeletonInput()
	for i := range in.Findings {
		in.Findings[i].Message = secrets.Redact(in.Findings[i].Message)
	}

	return in
}

// injectAfterRedaction is the test hook of criterion 1: it puts text into the
// evidence of the finding of rule SCN-501, after the normal redaction ran.
func injectAfterRedaction(t *testing.T, v any, text string) {
	t.Helper()

	for _, f := range v.(map[string]any)["findings"].([]any) {
		if m := f.(map[string]any); m["rule_id"] == "SCN-501" {
			m["evidence"].(map[string]any)["command_redacted"] = "curl -H " + text + " https://api.example.com"

			return
		}
	}

	t.Fatal("the skeleton has no finding of rule SCN-501")
}

// lateOutputs returns the bytes of the real renderers for a result into which
// text was injected after the normal redaction, in the message of the finding
// of rule SCN-501. The SARIF and Code Quality renderers redact by themselves,
// so there the text takes the place of a marker in the rendered bytes, as if
// the renderer had missed it. diagnostics is one line of a diagnostic sink.
func lateOutputs(t *testing.T, text string) map[string]Output {
	t.Helper()

	const marker = "late-marker"

	marked, res := lateResult(t, marker), lateResult(t, text)
	outs := map[string]Output{"diagnostics": {Data: []byte("warning: " + lateMessage(text) + "\n")}}

	for format, r := range map[string]struct {
		res    schema.Result
		render func(schema.Result) ([]byte, error)
	}{
		"json":  {res, RenderJSON},
		"md":    {res, func(res schema.Result) ([]byte, error) { return RenderMarkdown(res, MarkdownOptions{}) }},
		"table": {res, func(res schema.Result) ([]byte, error) { return RenderTable(res, TableOptions{Width: 100}) }},
		"sarif": {marked, func(res schema.Result) ([]byte, error) {
			return sarif.Render(&res, sarif.Options{IncludeUser: true})
		}},
		"codequality": {marked, func(res schema.Result) ([]byte, error) { // shows the title, not the message
			for i := range res.Findings {
				if res.Findings[i].RuleID == "SCN-501" {
					res.Findings[i].Title = marker
				}
			}

			return RenderCodeQuality(res)
		}},
	} {
		data, err := r.render(r.res)
		if err != nil {
			t.Fatalf("render %s: %v", format, err)
		}

		outs[format] = Output{Data: bytes.Replace(data, []byte(marker), []byte(text), 1)}
	}

	for format, out := range outs {
		out.Format, out.Findings = format, res.Findings
		outs[format] = out
	}

	return outs
}

// lateMessage holds characters that an encoder may escape, next to text.
func lateMessage(text string) string { return "a <b> && \"c\" " + text + " d" }

// lateResult is the skeleton result with text injected into the message of
// the finding of rule SCN-501 after the result was assembled. The finding at
// the repository root gets a file path, because SARIF refuses the path ".".
func lateResult(t *testing.T, text string) schema.Result {
	t.Helper()

	res, err := Assemble(lateInput())
	if err != nil {
		t.Fatal(err)
	}

	i := slices.IndexFunc(res.Findings, func(f schema.Finding) bool { return f.RuleID == "SCN-501" })
	if i < 0 {
		t.Fatal("the skeleton has no finding of rule SCN-501")
	}

	res.Findings[i].Message = lateMessage(text)

	for i := range res.Findings {
		if res.Findings[i].Location.Path == "." {
			res.Findings[i].Location.Path = "AGENTS.md"
		}
	}

	return res
}

// TestStandInMatchesRenderJSON: the json entry of outputFormats writes the
// bytes of RenderJSON, also for characters that an encoder may escape.
func TestStandInMatchesRenderJSON(t *testing.T) {
	t.Parallel()

	want, err := RenderJSON(lateResult(t, "\u2028 \t \\ é '"))
	if err != nil {
		t.Fatal(err)
	}

	if diff := firstDiff(string(want), string(outputFormats()["json"](t, decoded(t, want)))); diff != "" {
		t.Errorf("the stand-in differs from RenderJSON: %s", diff)
	}
}

// TestLateRedaction: criterion 1. A synthetic token injected after the normal
// redaction is replaced in the bytes of every renderer, on both write paths,
// and secret_redacted_late names the rule, the format and the location of the
// finding. The format diagnostics is the diagnostic sink, which writes to the
// standard error stream.
func TestLateRedaction(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")

	for format, out := range lateOutputs(t, text) {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			if !shows(out.Data, core) {
				t.Fatal("the hook did not inject the token: the test would prove nothing")
			}

			var (
				stdout, stderr bytes.Buffer
				emitted        []schema.Diagnostic
			)

			warn := func(d schema.Diagnostic) { emitted = append(emitted, d) }

			diags, err := write(t.Context(), SafeWriter{Stdout: &stdout, Stderr: &stderr, Warn: warn}, out)
			if err != nil {
				t.Fatalf("write: %v", err)
			}

			if fmt.Sprint(emitted) != fmt.Sprint(diags) {
				t.Errorf("emitted %+v, returned %+v: want the same diagnostics", emitted, diags)
			}

			if format == "diagnostics" {
				stdout, stderr = stderr, stdout
			}

			if stderr.Len() != 0 {
				t.Errorf("format %s: %d bytes on the stream of the other write path", format, stderr.Len())
			}

			path := filepath.Join(t.TempDir(), "result."+format)

			fileDiags, err := SafeWriter{Warn: func(schema.Diagnostic) {}}.ToFile(t.Context(), path, out)
			if err != nil {
				t.Fatalf("ToFile: %v", err)
			}

			file, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(file, stdout.Bytes()) || fmt.Sprint(fileDiags) != fmt.Sprint(diags) {
				t.Error("the file and the stream differ in bytes or diagnostics")
			}

			if shows(stdout.Bytes(), core) || !bytes.Contains(stdout.Bytes(), []byte("<redacted:github_token>")) {
				t.Errorf("the token is not replaced by <redacted:github_token>")
			}

			if len(diags) != 1 {
				t.Fatalf("%d diagnostics, want 1: %+v", len(diags), diags)
			}

			d := diags[0]
			t.Logf("format %s: token replaced by <redacted:github_token>; emitted %+v", format, d)

			if d.Code != "secret_redacted_late" || d.Class != "warning" || d.RuleID != "SCN-501" {
				t.Errorf("diagnostic %+v, want code secret_redacted_late, class warning, rule SCN-501", d)
			}

			if d.Unit != "github.com/acme/app" || d.Path != ".mcp.json" || d.Line != 7 || d.Column != 28 {
				t.Errorf("diagnostic %+v, want the location of the finding: github.com/acme/app .mcp.json 7:28", d)
			}

			if format == "json" {
				want, err := RenderJSON(lateResult(t, "<redacted:github_token>"))
				if err != nil {
					t.Fatal(err)
				}

				if diff := firstDiff(string(want), stdout.String()); diff != "" {
					t.Errorf("the written result changed outside the token: %s", diff)
				}
			}

			if !strings.Contains(d.Message, format) || !strings.Contains(d.Message, "looks like") ||
				!strings.Contains(d.Message, "github_token") || strings.Contains(d.Message, "valid") || shows([]byte(d.Message), core) {
				t.Errorf("message %q: want the format, the pattern and \"looks like\", never \"valid\" and never the token", d.Message)
			}
		})
	}
}

// writePaths returns the three write paths of w, by method name; ToFile writes
// to path.
func writePaths(w SafeWriter, path string) map[string]func(context.Context, Output) ([]schema.Diagnostic, error) {
	return map[string]func(context.Context, Output) ([]schema.Diagnostic, error){
		"ToStdout": w.ToStdout,
		"ToStderr": w.ToStderr,
		"ToFile": func(ctx context.Context, out Output) ([]schema.Diagnostic, error) {
			return w.ToFile(ctx, path, out)
		},
	}
}

// TestLateRedactionStrict: with the flag strict-late a late redaction is an
// error on every write path and in every format, and nothing is written, so
// the test that writes the output fails. The error counts the spans, and one
// diagnostic per span is returned.
func TestLateRedactionStrict(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 3)) //nolint:gosec // G404: deterministic test input, not a secret
	first, core1 := synthetic(r, "github_token")
	second, core2 := synthetic(r, "github_token")
	v := tree(t, lateInput())
	injectAfterRedaction(t, v, first+" "+second)

	for format, serialise := range outputFormats() {
		var stdout, stderr bytes.Buffer

		out := Output{Format: format, Data: serialise(t, v), Findings: findingsOf(t, v)}
		path := filepath.Join(t.TempDir(), "result."+format)
		w := SafeWriter{Stdout: &stdout, Stderr: &stderr, StrictLate: true}

		for name, write := range writePaths(w, path) {
			diags, err := write(t.Context(), out)

			want := "report: secret redacted late: 2 spans in the " + format + " output"
			if !errors.Is(err, ErrLateRedaction) || err.Error() != want || ExitCode(err) != ExitInternal {
				t.Errorf("%s %s: error %v, want %q and exit code %d", name, format, err, want, ExitInternal)
			}

			if len(diags) != 2 {
				t.Errorf("%s %s: %d diagnostics, want one per span: 2", name, format, len(diags))
			}

			for _, d := range diags {
				if d.Code != CodeSecretRedactedLate || d.Class != "warning" || d.RuleID != "SCN-501" || shows([]byte(d.Message), core1) || shows([]byte(d.Message), core2) {
					t.Errorf("%s %s: diagnostic %+v, want %s, class warning, rule SCN-501 and no secret", name, format, d, CodeSecretRedactedLate)
				}
			}
		}

		if names := dirNames(t, filepath.Dir(path)); stdout.Len() != 0 || stderr.Len() != 0 || len(names) != 0 {
			t.Errorf("%s: strict-late wrote %d and %d bytes and left the files %q", format, stdout.Len(), stderr.Len(), names)
		}
	}
}

// TestLateRedactionOutputFields: an output without a format is refused on
// every write path, also when it is clean, and nothing is written. Findings
// are optional: without them the secret is replaced all the same and the
// diagnostic names no rule.
func TestLateRedactionOutputFields(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 10)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")

	for _, name := range []string{"ToStdout", "ToStderr", "ToFile"} {
		var stream bytes.Buffer

		path := filepath.Join(t.TempDir(), "out.txt")
		write := writePaths(SafeWriter{Stdout: &stream, Stderr: &stream, Warn: func(schema.Diagnostic) {}}, path)[name]

		diags, err := write(t.Context(), Output{Data: []byte("x y\n")})
		if names := dirNames(t, filepath.Dir(path)); !errors.Is(err, ErrWrite) || len(diags) != 0 || stream.Len() != 0 || len(names) != 0 {
			t.Errorf("%s without a format: error %v, %d diagnostics, %d bytes, files %q; want ErrWrite and nothing written", name, err, len(diags), stream.Len(), names)
		}

		diags, err = write(t.Context(), Output{Format: "table", Data: []byte("x " + text + " y\n")})
		if err != nil || len(diags) != 1 || diags[0].Code != CodeSecretRedactedLate || diags[0].RuleID != "" {
			t.Errorf("%s without findings: error %v, diagnostics %+v; want one %s without a rule", name, err, diags, CodeSecretRedactedLate)
		}

		got := stream.Bytes()
		if name == "ToFile" {
			if got, err = os.ReadFile(path); err != nil {
				t.Fatal(err)
			}
		}

		if shows(got, core) || string(got) != "x <redacted:github_token> y\n" {
			t.Errorf("%s without findings: the secret is not replaced", name)
		}
	}
}

// TestLateRedactionLeavesCleanOutputUnchanged: criterion 4. The golden result
// of the skeleton holds no secret; the wrapper, even with strict-late, writes
// its bytes unchanged and emits nothing.
func TestLateRedactionLeavesCleanOutputUnchanged(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}

	out := Output{Format: "json", Data: want}
	path := filepath.Join(t.TempDir(), "result.json")

	var stdout, stderr bytes.Buffer

	w := SafeWriter{Stdout: &stdout, Stderr: &stderr, StrictLate: true}

	for name, write := range map[string]func() ([]schema.Diagnostic, error){
		"ToStdout": func() ([]schema.Diagnostic, error) { return w.ToStdout(t.Context(), out) },
		"ToStderr": func() ([]schema.Diagnostic, error) { return w.ToStderr(t.Context(), out) },
		"ToFile":   func() ([]schema.Diagnostic, error) { return w.ToFile(t.Context(), path, out) },
	} {
		if diags, err := write(); err != nil || len(diags) != 0 {
			t.Errorf("%s: error %v, diagnostics %+v; want none", name, err, diags)
		}
	}

	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for name, got := range map[string][]byte{"stdout": stdout.Bytes(), "stderr": stderr.Bytes(), "file": file} {
		if !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes differ from the %d bytes of the clean result", name, len(got), len(want))
		}
	}

	t.Logf("clean result: %d bytes in, %d bytes out, identical, 0 diagnostics", len(want), len(file))

	// Every format, not JSON alone: the stand-ins serialise the strings of the
	// clean result, and the text formats are scanned as one text.
	var v any
	if err := json.Unmarshal(want, &v); err != nil {
		t.Fatal(err)
	}

	for format, serialise := range outputFormats() {
		data := serialise(t, v)

		var b bytes.Buffer

		diags, err := write(t.Context(), SafeWriter{Stdout: &b, Stderr: &b, StrictLate: true}, Output{Format: format, Data: data})
		if err != nil || len(diags) != 0 || !bytes.Equal(b.Bytes(), data) {
			t.Errorf("format %s: error %v, %d diagnostics, unchanged %t; want none, 0, true", format, err, len(diags), bytes.Equal(b.Bytes(), data))
		}
	}
}

// TestLateRedactionProperty is the security test of late redaction: for a secret of
// any pattern injected into any string field of a generated result, no output
// format shows it, and the redaction is reported.
func TestLateRedactionProperty(t *testing.T) {
	t.Parallel()

	in := lateInput()
	in.Findings, in.Diagnostics, in.NotAssessed = in.Findings[2:], in.Diagnostics[:1], in.NotAssessed[:1]
	raw := render(t, in)
	fields := len(leaves(decoded(t, raw)))
	// SafeWriter finds a late secret with secrets.Detect, which reports the
	// patterns of the detect profile only; a pattern of the redact profile is
	// never a finding (guard-classification §8.1 step 4).
	patterns := slices.DeleteFunc(secrets.Patterns(), func(p secrets.Pattern) bool { return p.Profile == secrets.ProfileRedact })

	if fields == 0 || len(patterns) == 0 {
		t.Fatalf("%d fields and %d patterns: the test would prove nothing", fields, len(patterns))
	}

	const rounds = 2 // every field takes this many patterns; every pattern reaches fields*rounds/len(patterns) fields

	// The fields run in parallel, each with its own seed, so that the input
	// does not depend on the order in which they run.
	for field := range fields {
		t.Run(fmt.Sprintf("field %d", field), func(t *testing.T) {
			t.Parallel()

			r := rand.New(rand.NewPCG(61, 2026+uint64(field))) //nolint:gosec // G404, G115: deterministic test input, not a secret; field is not negative

			for round := range rounds {
				p := patterns[(field+round*7)%len(patterns)].ID

				text, core := synthetic(r, p)
				if core == "" {
					t.Fatalf("pattern %s: no synthetic secret, so the pattern is not covered", p)
				}

				v := decoded(t, raw)
				leaves(v)[field]("x " + text + " y")

				for format, serialise := range outputFormats() {
					data := serialise(t, v)
					if !shows(data, core) {
						t.Fatalf("pattern %s format %s: the secret is not in the input", p, format)
					}

					var stdout bytes.Buffer

					diags, err := write(t.Context(), SafeWriter{Stdout: &stdout, Stderr: &stdout}, Output{Format: format, Data: data})
					if err != nil {
						t.Fatalf("pattern %s format %s: %v", p, format, err)
					}

					if shows(stdout.Bytes(), core) || stdout.Len() == 0 {
						t.Fatalf("pattern %s format %s: the output shows the secret, or is empty", p, format)
					}

					if len(diags) == 0 || diags[0].Code != CodeSecretRedactedLate {
						t.Fatalf("pattern %s format %s: no secret_redacted_late", p, format)
					}
				}
			}
		})
	}

	r := rand.New(rand.NewPCG(61, 2026)) //nolint:gosec // G404: deterministic test input, not a secret
	for _, p := range patterns {
		if _, core := synthetic(r, p.ID); core == "" {
			t.Errorf("pattern %s: no synthetic secret", p.ID)
		}
	}

	t.Logf("%d patterns, %d fields, %d outputs", len(patterns), fields, fields*rounds*len(outputFormats()))
}

// objects returns every JSON object of v, in a fixed order.
func objects(v any) []map[string]any {
	var out []map[string]any

	switch x := v.(type) {
	case []any:
		for _, e := range x {
			out = append(out, objects(e)...)
		}
	case map[string]any:
		out = append(out, x)
		for _, k := range slices.Sorted(maps.Keys(x)) {
			out = append(out, objects(x[k])...)
		}
	}

	return out
}

// TestLateRedactionKeyContext: in the JSON formats a value that looks like a
// secret only because of the member name that holds it is redacted late as
// well: for any object of a generated result, a member with a credential-like
// name and a bare random value, alone or in an array, shows the value in no
// JSON output.
func TestLateRedactionKeyContext(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 4)) //nolint:gosec // G404: deterministic test input, not a secret
	raw := render(t, lateInput())
	count, writes := len(objects(decoded(t, raw))), 0

	for obj := range count {
		for _, name := range []string{"password", "API_TOKEN", "client_secret", "hmac"} {
			_, core := synthetic(r, "high_entropy")
			v := decoded(t, raw)

			if obj%2 == 0 {
				objects(v)[obj][name] = core
			} else {
				objects(v)[obj][name] = []any{"x", core}
			}

			for _, format := range []string{"json", "sarif"} {
				data := outputFormats()[format](t, v)

				var stdout bytes.Buffer

				diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), Output{Format: format, Data: data})
				if err != nil {
					t.Fatalf("object %d member %s format %s: %v", obj, name, format, err)
				}

				if shows(stdout.Bytes(), core) || !json.Valid(stdout.Bytes()) {
					t.Fatalf("object %d member %s format %s: the output shows the value, or is no JSON document", obj, name, format)
				}

				if len(diags) == 0 || diags[0].Code != CodeSecretRedactedLate {
					t.Fatalf("object %d member %s format %s: no secret_redacted_late", obj, name, format)
				}

				writes++
			}
		}
	}

	t.Logf("%d objects, %d outputs written, none shows a value held by a credential-like member name", count, writes)
}

// TestLateRedactionDefaultStreams: a SafeWriter without writers writes to
// the standard streams of the process, and redacts there too. It replaces
// os.Stdout and os.Stderr, so it does not run in parallel.
func TestLateRedactionDefaultStreams(t *testing.T) {
	r := rand.New(rand.NewPCG(61, 5)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")
	data := []byte("x " + text + " y\n")
	path := filepath.Join(t.TempDir(), "out.txt")

	const (
		clean = "x <redacted:github_token> y\n"
		line  = "warning: secret_redacted_late: output format table: text that looks like a secret of pattern github_token was redacted when the output was written\n"
	)

	for name, want := range map[string]struct{ stdout, stderr string }{
		"ToStdout": {clean, line},
		"ToStderr": {"", clean + line},
		"ToFile":   {"", line},
	} {
		var (
			diags []schema.Diagnostic
			err   error
		)

		stdout, stderr := captureStreams(t, func() {
			diags, err = writePaths(SafeWriter{}, path)[name](t.Context(), Output{Format: "table", Data: data})
		})

		if err != nil || len(diags) != 1 {
			t.Fatalf("%s: error %v, %d diagnostics; want none, 1", name, err, len(diags))
		}

		if stdout != want.stdout || stderr != want.stderr || shows([]byte(stdout+stderr), core) {
			t.Errorf("%s: standard output %q, standard error %q; want %q and %q", name, stdout, stderr, want.stdout, want.stderr)
		}
	}
}

// TestLateRedactionLocation: the location of a late redaction is text of the
// scanned repository. A secret in it is redacted in the diagnostic, the
// warning line shows it without control characters, and a redaction that no
// finding explains has no location. It replaces os.Stderr, so it does not run
// in parallel.
func TestLateRedactionLocation(t *testing.T) {
	r := rand.New(rand.NewPCG(61, 12)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")
	other, _ := synthetic(r, "github_token")
	finding := schema.Finding{
		RuleID: "SCN-501", Unit: "unit-" + text, Evidence: json.RawMessage(`{}`),
		Location: schema.Location{Path: "dir/\x1b[31m" + text + "/a.json", StartLine: 4},
	}

	for name, tc := range map[string]struct {
		text, line string
		located    bool
	}{
		"finding":    {text, " (rule SCN-501, " + SanitiseTerminal(secrets.Redact(finding.Location.Path)) + ":4)\n", true},
		"no finding": {other, " was written\n", false},
	} {
		var diags []schema.Diagnostic

		_, stderr := captureStreams(t, func() {
			var err error

			out := Output{Format: "table", Data: []byte("x " + tc.text + " y\n"), Findings: []schema.Finding{finding}}
			if diags, err = (SafeWriter{Stdout: io.Discard}).ToStdout(t.Context(), out); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})

		if len(diags) != 1 {
			t.Fatalf("%s: %d diagnostics, want 1", name, len(diags))
		}

		d := diags[0]
		if located := d.Unit != "" && d.Path != "" && d.Line == 4; located != tc.located || !tc.located && (d.Unit != "" || d.Path != "" || d.Line != 0) {
			t.Errorf("%s: unit %t, path %t, line %d; want a location %t", name, d.Unit != "", d.Path != "", d.Line, tc.located)
		}

		if shows([]byte(fmt.Sprintf("%+v", d)+stderr), core) {
			t.Errorf("%s: the diagnostic or the warning shows the secret", name)
		}

		if !strings.HasSuffix(stderr, tc.line) || strings.Contains(stderr, "\x1b") {
			t.Errorf("%s: warning %q, want the end %q and no escape character", name, stderr, tc.line)
		}
	}
}

// captureStreams returns what f writes to os.Stdout and os.Stderr, which must
// fit the buffer of a pipe.
func captureStreams(t *testing.T, f func()) (stdout, stderr string) {
	t.Helper()

	savedOut, savedErr := os.Stdout, os.Stderr

	defer func() { os.Stdout, os.Stderr = savedOut, savedErr }()

	readOut, writeOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	readErr, writeErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	os.Stdout, os.Stderr = writeOut, writeErr

	f()

	_ = writeOut.Close()
	_ = writeErr.Close()

	gotOut, err1 := io.ReadAll(readOut)
	gotErr, err2 := io.ReadAll(readErr)

	_ = readOut.Close()
	_ = readErr.Close()

	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}

	return string(gotOut), string(gotErr)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestLateRedactionFailsClosed: an output that cannot be checked or written
// is an error and writes nothing.
func TestLateRedactionFailsClosed(t *testing.T) {
	t.Parallel()

	clean := []byte("{\"a\":\"b\"}\n")
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()

	// The span of password_pair ends on the backslash of an escaped quote, so
	// replacing it would end the JSON string early.
	broken := []byte(`{"m":"pass` + `word=` + `abcdefgh\"rest"}`)

	for name, tc := range map[string]struct {
		ctx  context.Context //nolint:containedctx // table of test cases
		w    io.Writer
		out  Output
		want error
	}{
		"no format":         {t.Context(), nil, Output{Data: clean}, ErrWrite},
		"cancelled":         {cancelled, nil, Output{Format: "json", Data: clean}, ErrWrite},
		"write error":       {t.Context(), failingWriter{}, Output{Format: "json", Data: clean}, ErrWrite},
		"redaction breaks":  {t.Context(), nil, Output{Format: "json", Data: broken}, ErrWrite},
		"unterminated JSON": {t.Context(), nil, Output{Format: "json", Data: []byte(`{"a":"b`)}, nil},
	} {
		var stdout bytes.Buffer

		w := SafeWriter{Stdout: &stdout, Stderr: io.Discard}
		if tc.w != nil {
			w.Stdout = tc.w
		}

		_, err := w.ToStdout(tc.ctx, tc.out)
		if !errors.Is(err, tc.want) || (tc.want != nil && stdout.Len() != 0) || strings.Contains(fmt.Sprint(err), "abcdefgh") {
			t.Errorf("%s: error %v with %d bytes written; want %v, and no byte and no content on an error", name, err, stdout.Len(), tc.want)
		}
	}
}

// FuzzSafeWriter: for any bytes the wrapper does not panic, writes nothing on
// an error, changes nothing without a diagnostic and never turns a JSON
// document into something else.
func FuzzSafeWriter(f *testing.F) {
	f.Add([]byte(`{"a":"b\"c","d":["e\\"],"f":{"g":""}}`))
	f.Add([]byte("plain text, pass" + "word=" + "abcdefgh12"))
	f.Add([]byte(`{"m":"pass` + `word=` + `abcdefgh\"rest"}`))
	f.Add([]byte(`"`))

	f.Add([]byte("x \\_ &#58; &#64;\n          ab" + "c\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// md and table add the normalised views (see normalisedViews).
		for _, format := range []string{"json", "md", "table"} {
			var out bytes.Buffer

			diags, err := SafeWriter{Stdout: &out, Stderr: io.Discard}.ToStdout(t.Context(), Output{Format: format, Data: data})

			switch {
			case err != nil && out.Len() != 0:
				t.Fatal("bytes were written although the call failed")
			case err == nil && len(diags) == 0 && !bytes.Equal(out.Bytes(), data):
				t.Fatal("the bytes changed without a diagnostic")
			case err == nil && json.Valid(data) && !json.Valid(out.Bytes()):
				t.Fatal("a JSON document is no JSON document after the wrapper")
			case !disjoint(lateMatches(data, json.Valid(data), format)):
				t.Fatal("the late spans are not sorted and disjoint")
			}
		}
	})
}

// TestLateRedactionEmitsWarning: a late redaction that is not strict is
// emitted once. With Warn it is handed to Warn. A caller that sets Stderr but
// not Warn prints the returned diagnostics itself, so nothing is added to its
// stream; for a SafeWriter with neither, see TestLateRedactionDefaultStreams.
// With strict-late the error is the signal, and a clean output emits nothing.
func TestLateRedactionEmitsWarning(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 9)) //nolint:gosec // G404: deterministic test input, not a secret
	text, _ := synthetic(r, "github_token")
	out := Output{Format: "table", Data: []byte("x " + text + " y\n")}

	var stderr bytes.Buffer

	diags, err := SafeWriter{Stdout: io.Discard, Stderr: &stderr}.ToStdout(t.Context(), out)
	if err != nil || len(diags) != 1 || stderr.Len() != 0 {
		t.Errorf("with Stderr alone: error %v, %d diagnostics, standard error %q; want none, 1, nothing", err, len(diags), stderr.String())
	}

	var emitted []schema.Diagnostic

	warn := func(d schema.Diagnostic) { emitted = append(emitted, d) }

	stderr.Reset()

	diags, err = SafeWriter{Stderr: &stderr, Warn: warn}.ToFile(t.Context(), filepath.Join(t.TempDir(), "out.txt"), out)
	if err != nil || len(diags) != 1 || fmt.Sprint(emitted) != fmt.Sprint(diags) || stderr.Len() != 0 {
		t.Errorf("with Warn: error %v, emitted %+v, returned %+v, %d bytes on standard error; want the returned diagnostics emitted, none written",
			err, emitted, diags, stderr.Len())
	}

	for name, tc := range map[string]struct {
		w   SafeWriter
		out Output
	}{
		"strict": {SafeWriter{Stdout: io.Discard, Stderr: &stderr, Warn: warn, StrictLate: true}, out},
		"clean":  {SafeWriter{Stdout: io.Discard, Stderr: &stderr, Warn: warn}, Output{Format: "table", Data: []byte("x y\n")}},
	} {
		emitted = nil

		stderr.Reset()

		if _, err := tc.w.ToStdout(t.Context(), tc.out); len(emitted) != 0 || stderr.Len() != 0 || (name == "strict") != errors.Is(err, ErrLateRedaction) {
			t.Errorf("%s: error %v, %d emitted, %d bytes on standard error; want nothing emitted", name, err, len(emitted), stderr.Len())
		}
	}
}

// TestLateRedactionRuleWithHTMLEscapes checks attribution when a detected
// value contains characters that json.Marshal would HTML-escape.
func TestLateRedactionRuleWithHTMLEscapes(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 5)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "basic_auth_url")
	text = strings.Replace(text, core, core[:20]+"<>&"+core[20:], 1)
	res := loadResult(t, sampleMarkdownResult)
	res.Findings[0].Message = text

	for name, out := range renderedOutputs(t, res) {
		var stdout bytes.Buffer

		diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), out)
		if err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}

		if shows(stdout.Bytes(), core) || !lateReported(diags, out.Format, res.Findings[0].RuleID) {
			t.Errorf("%s: want no secret and late redaction naming rule %s; diagnostics %+v", name, res.Findings[0].RuleID, diags)
		}
	}
}

// TestLateRedactionRuleWithPunctuation checks attribution when the renderer
// writes punctuation straight after a value and the detected span takes it in:
// the finding holds the value without it.
func TestLateRedactionRuleWithPunctuation(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 6)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "password_pair")
	res := loadResult(t, sampleMarkdownResult)
	res.Findings[0].Title = text

	for _, data := range []string{text + ". Then a sentence.", "(field " + text + ")", `{"text":"` + text + `. Then a sentence."}`} {
		var stdout bytes.Buffer

		diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), Output{Format: "sarif", Data: []byte(data), Findings: res.Findings})
		if err != nil {
			t.Fatalf("write: %v", err)
		}

		if shows(stdout.Bytes(), core) || !lateReported(diags, "sarif", res.Findings[0].RuleID) {
			t.Errorf("want no secret and late redaction naming rule %s; diagnostics %+v", res.Findings[0].RuleID, diags)
		}
	}
}

// TestLateRedactionLimit: an output over the limit is not scanned and not
// written (fail closed); the default limit is MaxOutputBytes.
func TestLateRedactionLimit(t *testing.T) {
	t.Parallel()

	data := []byte(`{"a":"b"}`)

	for limit, wantErr := range map[int]bool{len(data) - 1: true, len(data): false} {
		var stdout bytes.Buffer

		_, err := SafeWriter{Stdout: &stdout, Limit: limit}.ToStdout(t.Context(), Output{Format: "json", Data: data})
		if wantErr != errors.Is(err, ErrWrite) || wantErr == (stdout.Len() != 0) {
			t.Errorf("limit %d: error %v, %d bytes written", limit, err, stdout.Len())
		}
	}

	if got := (SafeWriter{}).limit(); got != MaxOutputBytes {
		t.Errorf("default limit %d, want %d", got, MaxOutputBytes)
	}
}

// disjoint reports whether spans are sorted, non-empty and do not overlap.
func disjoint(ms []lateMatch) bool {
	for i, m := range ms {
		if m.End <= m.Start || i > 0 && m.Start < ms[i-1].End {
			return false
		}
	}

	return true
}

// TestLateSpansSortedAndDisjoint pins what the splice loop of checked relies
// on: the spans it replaces are sorted and disjoint in every mode, whatever
// order and overlap the detector reports. secrets.Detect merges its own spans
// per call, and a value that holds many patterns at once is checked here
// directly as well, so that a change of that contract fails this test before
// it can panic the writer.
func TestLateSpansSortedAndDisjoint(t *testing.T) {
	t.Parallel()

	got := mergeSpans([]lateMatch{
		{Pattern: "b", Start: 10, End: 20}, {Pattern: "a", Start: 0, End: 5}, {Pattern: "c", Start: 15, End: 30}, {Pattern: "d", Start: 4, End: 6},
	})
	if want := "[{a 0 6 []} {b 10 30 []}]"; fmt.Sprint(got) != want {
		t.Errorf("mergeSpans: %v, want %s", got, want)
	}

	r := rand.New(rand.NewPCG(61, 11)) //nolint:gosec // G404: deterministic test input, not a secret

	var parts []string

	for _, p := range renderedPatterns() {
		text, _ := synthetic(r, p)
		parts = append(parts, text, text+text)
	}

	value := strings.Join(parts, " ")

	var spans []lateMatch
	for _, m := range secrets.Detect(value, "token") {
		spans = append(spans, lateMatch{Pattern: m.Pattern, Start: m.Start, End: m.End})
	}

	if len(spans) == 0 || !disjoint(spans) {
		t.Errorf("secrets.Detect: %d spans, sorted and disjoint %t; want some, true", len(spans), disjoint(spans))
	}

	doc, err := json.Marshal(map[string]any{"token": []string{value, value}, "message": value})
	if err != nil {
		t.Fatal(err)
	}

	for format, data := range map[string][]byte{"json": doc, "md": []byte(value), "table": []byte(value), "diagnostics": []byte(value)} {
		if ms := lateMatches(data, json.Valid(data), format); len(ms) == 0 || !disjoint(ms) {
			t.Errorf("format %s: %d spans, sorted and disjoint %t; want some, true", format, len(ms), disjoint(ms))
		}
	}
}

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

// TestLateRedactionRenderedFormats: a secret that a renderer writes
// unredacted is caught by the late writer although the Markdown renderer escapes it (\_, \~, &#58;, &#64;) and the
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

// TestLateRedactionLongLines: the table of a finding whose path, like that of
// an unreadable file, is longer than the width. wrap cuts these lines hard as
// well, so none is wider than the width and a token cut hard on any line is
// still redacted late. Three widths, because each case scans a whole table and
// the race detector makes that slow.
func TestLateRedactionLongLines(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 4)) //nolint:gosec // G404: deterministic test input, not a secret
	long := strings.Repeat("services/", 14) + "mcp.json"

	for _, pattern := range renderedPatterns() {
		text, core := synthetic(r, pattern)

		res := loadResult(t, sampleMarkdownResult)
		res.Findings[0].Message = "token " + text
		res.Findings[0].Location.Path = long
		res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{Class: "error", Path: long, Message: "cannot be read"})

		for _, opts := range []TableOptions{{Width: 40, Color: true}, {Width: 57}, {Width: 100, Color: true}} {
			width := opts.Width
			data := []byte(renderTable(t, res, opts))

			var stdout bytes.Buffer

			diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), Output{Format: "table", Data: data, Findings: res.Findings})
			if err != nil {
				t.Fatalf("%s, width %d: write: %v", pattern, width, err)
			}

			if !shows(data, core) || shows(stdout.Bytes(), core) || !lateReported(diags, "table", res.Findings[0].RuleID) {
				t.Errorf("%s, width %d: secret in the input %t, in the output %t, diagnostics %+v; want true, false and %s",
					pattern, width, shows(data, core), shows(stdout.Bytes(), core), diags, CodeSecretRedactedLate)
			}
		}
	}
}

// TestLateRedactionComparisonTable: the block that a --compare run adds to
// the table is written at the width of the table, long values included, so
// the longest line of the whole output is still the width that wrap cut at,
// and a token cut hard in the block is redacted late.
func TestLateRedactionComparisonTable(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(114, 6)) //nolint:gosec // G404: deterministic test input, not a secret

	for _, pattern := range []string{"github_token", "anthropic_key", "jwt"} {
		for _, opts := range []TableOptions{{Width: 40, Color: true}, {Width: 57}, {Width: 100}} {
			text, core := synthetic(r, pattern)

			res := loadResult(t, sampleMarkdownResult)

			previous, err := json.Marshal(strings.Repeat("x", 130) + " token " + text)
			if err != nil {
				t.Fatal(err)
			}

			res.Comparison = json.RawMessage(`{"previous":` + string(previous) + `,"new":[],"fixed":[],"unchanged":0,"changed":[]}`)

			data, err := AddComparisonTable([]byte(renderTable(t, res, opts)), res, CompareDetail{}, opts)
			if err != nil {
				t.Fatalf("%s, width %d: AddComparisonTable: %v", pattern, opts.Width, err)
			}

			if got := fullWidth(data); got != opts.Width {
				t.Errorf("%s, width %d: the longest line has %d visible characters", pattern, opts.Width, got)
			}

			var stdout bytes.Buffer

			diags, err := SafeWriter{Stdout: &stdout, Stderr: io.Discard}.ToStdout(t.Context(), Output{Format: "table", Data: data})
			if err != nil {
				t.Fatalf("%s, width %d: write: %v", pattern, opts.Width, err)
			}

			if !shows(data, core) || shows(stdout.Bytes(), core) || !lateReported(diags, "table", "") {
				t.Errorf("%s, width %d: secret in the input %t, in the output %t, %d diagnostics; want true, false and %s",
					pattern, opts.Width, shows(data, core), shows(stdout.Bytes(), core), len(diags), CodeSecretRedactedLate)
			}
		}
	}
}

// TestLateViewsMemory: a normalised view of a large output takes about the
// size of the output, not a multiple of it. It measures the allocations of
// the process, so it does not run in parallel. An output whose format writes
// its text as it is, or that holds no escape, is scanned without a view.
func TestLateViewsMemory(t *testing.T) {
	for _, format := range []string{"diagnostics", "html", "sarif", "md", "junit"} {
		if n := len(normalisedViews([]byte("a plain line\n"), format)); n != 0 {
			t.Errorf("%s: %d views of an output without an escape, want none", format, n)
		}
	}

	line := findingIndent + strings.Repeat("word ", 17) + "\n"

	for format, data := range map[string][]byte{
		"table": []byte(strings.Repeat(line, 20000)),
		"md":    []byte(strings.Repeat("| a\\_b | "+line, 20000)),
		"junit": []byte(strings.Repeat("a&#34;b "+line, 20000)),
	} {
		views := normalisedViews(data, format)
		if len(views) == 0 {
			t.Fatalf("%s: no view: the case would prove nothing", format)
		}

		for i, build := range views {
			var before, after runtime.MemStats

			runtime.ReadMemStats(&before)

			v := build(data)

			runtime.ReadMemStats(&after)

			if got := after.TotalAlloc - before.TotalAlloc; len(v.text) == 0 || got > 3*uint64(len(data)) {
				t.Errorf("%s, view %d: %d bytes allocated for an output of %d bytes, want at most 3 times its size", format, i, got, len(data))
			}
		}
	}
}

// TestLateViewsOrigin: every byte of a view maps to the original byte it was
// read from, or to the first byte of the escape or the line break it stands
// for, and the positions rise strictly.
func TestLateViewsOrigin(t *testing.T) {
	t.Parallel()

	res := loadResult(t, hostileResult)

	for name, out := range renderedOutputs(t, res) {
		views := normalisedViews(out.Data, out.Format)
		if len(views) == 0 {
			t.Errorf("%s: no view", name)
		}

		for n, build := range views {
			v, last := build(out.Data), -1

			for i := range len(v.text) {
				at := v.origin(i)
				if at <= last || v.text[i] != out.Data[at] && !bytes.ContainsRune([]byte("\\&\n"), rune(out.Data[at])) {
					t.Fatalf("%s, view %d: byte %d maps to %d after %d", name, n, i, at, last)
				}

				last = at
			}

			if got := v.endOf(len(v.text), len(out.Data)); got != len(out.Data) {
				t.Errorf("%s, view %d: the end maps to %d of %d", name, n, got, len(out.Data))
			}
		}
	}
}
