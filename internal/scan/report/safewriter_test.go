// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	var v any
	if err := json.Unmarshal(render(t, in), &v); err != nil {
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

// outputFormats are the formats the tests write. json is serialised as
// RenderJSON does it. The SARIF, Markdown and table renderers do not exist
// yet (scan-engine §6.1 to §6.3 come later): their entries are
// stand-ins that serialise every string of the result in the encoding of the
// format, which is all the wrapper sees of a format.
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

// TestLateRedaction: criterion 1. A synthetic token injected after the normal
// redaction is replaced in every output format, on both write paths, and
// secret_redacted_late names the rule and the format. The format diagnostics
// is the diagnostic sink, which writes to the standard error stream.
func TestLateRedaction(t *testing.T) {
	t.Parallel()

	for format, serialise := range outputFormats() {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			r := rand.New(rand.NewPCG(61, 1)) //nolint:gosec // G404: deterministic test input, not a secret
			text, core := synthetic(r, "github_token")
			v := tree(t, lateInput())
			injectAfterRedaction(t, v, text)

			data := serialise(t, v)
			if !shows(data, core) {
				t.Fatal("the hook did not inject the token: the test would prove nothing")
			}

			out := Output{Format: format, Data: data, Findings: findingsOf(t, v)}

			var stdout, stderr bytes.Buffer

			diags, err := write(t.Context(), SafeWriter{Stdout: &stdout, Stderr: &stderr}, out)
			if err != nil {
				t.Fatalf("write: %v", err)
			}

			if format == "diagnostics" {
				stdout, stderr = stderr, stdout
			}

			if stderr.Len() != 0 {
				t.Errorf("format %s: %d bytes on the stream of the other write path", format, stderr.Len())
			}

			path := filepath.Join(t.TempDir(), "result."+format)

			fileDiags, err := SafeWriter{}.ToFile(t.Context(), path, out)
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

			if !strings.Contains(d.Message, format) || !strings.Contains(d.Message, "looks like") ||
				!strings.Contains(d.Message, "github_token") || strings.Contains(d.Message, "valid") || shows([]byte(d.Message), core) {
				t.Errorf("message %q: want the format, the pattern and \"looks like\", never \"valid\" and never the token", d.Message)
			}
		})
	}
}

// TestLateRedactionStrict: criterion 3. With the flag strict-late a late
// redaction is an error and nothing is written, so the test that writes the
// output fails.
func TestLateRedactionStrict(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(61, 3)) //nolint:gosec // G404: deterministic test input, not a secret
	text, _ := synthetic(r, "github_token")
	v := tree(t, lateInput())
	injectAfterRedaction(t, v, text)

	out := Output{Format: "json", Data: outputFormats()["json"](t, v), Findings: findingsOf(t, v)}
	path := filepath.Join(t.TempDir(), "result.json")

	var stdout bytes.Buffer

	w := SafeWriter{Stdout: &stdout, StrictLate: true}

	diags, err := w.ToStdout(t.Context(), out)
	if !errors.Is(err, ErrLateRedaction) || len(diags) != 1 || stdout.Len() != 0 {
		t.Errorf("ToStdout: error %v, %d diagnostics, %d bytes written; want ErrLateRedaction, 1 and 0", err, len(diags), stdout.Len())
	}

	if _, err := w.ToFile(t.Context(), path, out); !errors.Is(err, ErrLateRedaction) || ExitCode(err) != ExitInternal {
		t.Errorf("ToFile: error %v, want ErrLateRedaction and exit code %d", err, ExitInternal)
	}

	if names := dirNames(t, filepath.Dir(path)); len(names) != 0 {
		t.Errorf("strict-late left files behind: %q", names)
	}

	t.Logf("strict-late: %v", err)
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
}

// TestLateRedactionProperty is the security test of late redaction: for a secret of
// any pattern injected into any string field of a generated result, no output
// format shows it, and the redaction is reported.
func TestLateRedactionProperty(t *testing.T) {
	t.Parallel()

	in := lateInput()
	in.Findings, in.Diagnostics, in.NotAssessed = in.Findings[2:], in.Diagnostics[:1], in.NotAssessed[:1]
	fields := len(leaves(tree(t, in)))
	// SafeWriter finds a late secret with secrets.Detect, which reports the
	// patterns of the detect profile only; a pattern of the redact profile is
	// never a finding (guard-classification §8.1 step 4).
	patterns := slices.DeleteFunc(secrets.Patterns(), func(p secrets.Pattern) bool { return p.Profile == secrets.ProfileRedact })
	r := rand.New(rand.NewPCG(61, 2026)) //nolint:gosec // G404: deterministic test input, not a secret
	writes := 0

	const rounds = 2 // every field takes this many patterns; every pattern reaches fields*rounds/len(patterns) fields

	for field := range fields {
		for round := range rounds {
			p := patterns[(field+round*7)%len(patterns)].ID

			text, core := synthetic(r, p)
			if core == "" {
				t.Fatalf("pattern %s: no synthetic secret, so the pattern is not covered", p)
			}

			v := tree(t, in)
			leaves(v)[field]("x " + text + " y")

			for format, serialise := range outputFormats() {
				data := serialise(t, v)
				if !shows(data, core) {
					t.Fatalf("pattern %s field %d format %s: the secret is not in the input", p, field, format)
				}

				var stdout bytes.Buffer

				diags, err := write(t.Context(), SafeWriter{Stdout: &stdout, Stderr: &stdout}, Output{Format: format, Data: data})
				if err != nil {
					t.Fatalf("pattern %s field %d format %s: %v", p, field, format, err)
				}

				if shows(stdout.Bytes(), core) || stdout.Len() == 0 {
					t.Fatalf("pattern %s field %d format %s: the output shows the secret, or is empty", p, field, format)
				}

				if len(diags) == 0 || diags[0].Code != CodeSecretRedactedLate {
					t.Fatalf("pattern %s field %d format %s: no secret_redacted_late", p, field, format)
				}

				writes++
			}
		}
	}

	for _, p := range patterns {
		if _, core := synthetic(r, p.ID); core == "" {
			t.Errorf("pattern %s: no synthetic secret", p.ID)
		}
	}

	t.Logf("%d patterns, %d fields, %d outputs written, none shows a secret", len(patterns), fields, writes)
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
	in := lateInput()
	count, writes := len(objects(tree(t, in))), 0

	for obj := range count {
		for _, name := range []string{"password", "API_TOKEN", "client_secret", "hmac"} {
			_, core := synthetic(r, "high_entropy")
			v := tree(t, in)

			if obj%2 == 0 {
				objects(v)[obj][name] = core
			} else {
				objects(v)[obj][name] = []any{"x", core}
			}

			for _, format := range []string{"json", "sarif"} {
				data := outputFormats()[format](t, v)

				var stdout bytes.Buffer

				diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), Output{Format: format, Data: data})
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

	for name, stream := range map[string]**os.File{"stdout": &os.Stdout, "stderr": &os.Stderr} {
		read, written, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}

		saved := *stream
		*stream = written

		var diags []schema.Diagnostic
		if name == "stdout" {
			diags, err = SafeWriter{}.ToStdout(t.Context(), Output{Format: "table", Data: data})
		} else {
			diags, err = SafeWriter{}.ToStderr(t.Context(), Output{Format: "diagnostics", Data: data})
		}

		*stream = saved
		_ = written.Close()

		got, readErr := io.ReadAll(read)
		_ = read.Close()

		if err != nil || readErr != nil || len(diags) != 1 {
			t.Fatalf("%s: error %v, read error %v, %d diagnostics; want none, none, 1", name, err, readErr, len(diags))
		}

		if shows(got, core) || !bytes.Contains(got, []byte("<redacted:github_token>")) {
			t.Errorf("%s: the token is not replaced on the standard stream", name)
		}
	}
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

		w := SafeWriter{Stdout: &stdout}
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

			diags, err := SafeWriter{Stdout: &out}.ToStdout(t.Context(), Output{Format: format, Data: data})

			switch {
			case err != nil && out.Len() != 0:
				t.Fatal("bytes were written although the call failed")
			case err == nil && len(diags) == 0 && !bytes.Equal(out.Bytes(), data):
				t.Fatal("the bytes changed without a diagnostic")
			case err == nil && json.Valid(data) && !json.Valid(out.Bytes()):
				t.Fatal("a JSON document is no JSON document after the wrapper")
			}
		}
	})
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

		diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), Output{Format: "html", Data: data, Findings: res.Findings})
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

	diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), Output{Format: "table", Data: data})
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

			diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), out)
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

		diags, err := SafeWriter{Stdout: &stdout}.ToStdout(t.Context(), out)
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
