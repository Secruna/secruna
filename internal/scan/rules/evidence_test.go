// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// evidenceFns is every fn of scan-engine §4.4; "" is the default, none.
func evidenceFns() []string {
	return []string{"", "none", "redact", "sha256", "secret_summary", "count", "keys", "host", "basename", "bool", "dotted"}
}

// reportPlan is a plan that has only what Fields, UploadFields and Message
// read: the report of its rule.
func reportPlan(aggregate, message string, evidence map[string]Evidence) *Plan {
	return &Plan{Rule: &Rule{Report: Report{Message: message, Aggregate: aggregate, Evidence: evidence}}}
}

// compact renders an output value as JSON without HTML escaping.
func compact(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("output does not render: %v", err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// leak returns a substring of 8 characters of secret that out holds, or "".
func leak(out, secret string) string {
	for i := 0; i+8 <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+8]) {
			return secret[i : i+8]
		}
	}
	return ""
}

// longest returns the length in characters of the longest string in an
// output value, map keys included. The <secret:pattern> marker of a probe of
// a built-in pattern is not counted: max_length does not cut it.
func longest(v any) int {
	n := 0
	switch x := v.(type) {
	case string:
		if !isPatternName(strings.TrimSuffix(strings.TrimPrefix(x, "<secret:"), ">")) {
			n = utf8.RuneCountInString(x)
		}
	case []any:
		for _, it := range x {
			n = max(n, longest(it))
		}
	case map[string]any:
		for k, it := range x {
			n = max(n, utf8.RuneCountInString(k), longest(it))
		}
	}
	return n
}

// apply1 computes one evidence field from one source value.
func apply1(fn string, maxLength int, v model.Value) any {
	p := reportPlan("", "message", map[string]Evidence{"f": {From: "value", Fn: fn, MaxLength: maxLength}})
	return p.Fields(Group{Evidence: map[string]model.Value{"f": v}}, nil)["f"]
}

// prefixedTokens returns one synthetic token per name, of families that
// pkg/secrets detects by their form. Most are too short for the pattern of
// long random text, which would find them without their prefix.
func prefixedTokens() map[string]string {
	join := func(parts ...string) string { return strings.Join(parts, "") }
	return map[string]string{
		"github_token":        token()[:24],
		"gitlab_token":        join("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q"),
		"openai_key":          join("s", "k-", "Ab3dEf6hIj9kLm2nOp5q"),
		"slack_token":         join("xo", "xb-", "7304918265-Kq3v"),
		"aws_access_key_id":   join("AK", "IA", "Q7RT2VXZ4BND6FHJ"),
		"azure_client_secret": join("a.b", "8Q", "~c.d~e.f~g.h~i.j~k.l~m.n~o.p~q.r~s"),
		"jwt":                 join("ey", "JhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxIn0", ".c2lnbmF0dXJl"),
	}
}

// glue returns texts in which a token follows a character that the table of
// pkg/secrets does not accept before it.
func glue(tok string) []string {
	return []string{"x" + tok, "9" + tok, "a-" + tok, "https://example.com/?next=%2F" + tok, "https://x" + tok + ".example.com/"}
}

// TestEvidenceNeverLeaks (FR-1.8, scan-engine §5.4): every source, with
// every function and several max_length values, over values that hold a
// synthetic secret in every position a model value has: no evidence value and
// no message holds 8 or more consecutive characters of the secret, also when
// max_length cuts through it, and no string is longer than its max_length.
// The secrets are a token, secrets that only their context shows, and tokens
// glued to other characters.
func TestEvidenceNeverLeaks(t *testing.T) {
	t.Parallel()
	tok, password := token(), strings.Join([]string{"Kq3v", "Z8rT", "2mWx"}, "")
	cases := map[string][]string{
		tok: {tok, "see " + tok + " now", "https://example.com/dl/" + tok, "/env/" + tok},
		password: {
			"password=" + password, "https://alice:" + password + "@example.com/x",
			strings.Join([]string{"-----BEGIN", " PRIVATE KEY-----\n", password, "\n-----END", " PRIVATE KEY-----"}, ""),
		},
	}
	for secret, texts := range cases {
		for _, text := range texts {
			if strings.Contains(secrets.Redact(text), secret) {
				t.Fatalf("premise: pkg/secrets does not detect the synthetic secret in %d characters of text", len(text))
			}
		}
	}
	// TestRedactGluedToken has every family in every position; here one text
	// for three of them keeps the number of combinations small.
	for _, name := range []string{"github_token", "aws_access_key_id", "jwt"} {
		tok := prefixedTokens()[name]
		cases[tok] = []string{"https://x" + tok + ".example.com/?next=%2F" + tok}
	}
	pairs, combos := map[string]bool{}, 0
	for _, secret := range slices.Sorted(maps.Keys(cases)) {
		combos += checkNeverLeaks(t, secret, cases[secret], pairs)
	}
	if want := 10 * len(evidenceFns()); len(pairs) != want {
		t.Errorf("%d pairs of source and function checked, want %d", len(pairs), want)
	}
	t.Logf("%d pairs of source and function in %d combinations with values and max_length: no 8 characters of the secret in any evidence value or message", len(pairs), combos)
}

// checkNeverLeaks makes the checks of TestEvidenceNeverLeaks for the texts
// that hold secret tok. It adds the pairs of source and function it checked
// to pairs and returns the number of combinations.
func checkNeverLeaks(t *testing.T, tok string, texts []string, pairs map[string]bool) int {
	t.Helper()
	limits := []int{0, 8, 20}
	combos := 0
	for _, text := range texts {
		shapes := []model.Value{
			val(text),
			val([]any{"a", text}),
			val(fields("k", text)),
			val(fields(text, "v")), // a map key is not a model string: no probe stands in for it
			val(fields("outer", []any{fields("k "+text, text)})),
		}
		for si, shape := range shapes {
			// One hit in which every source resolves to the secret: as the
			// shape where the source can hold any value, as text otherwise.
			n := node("mcp_server", "f", shape)
			hit := PlanHit{
				Hit:    Hit{Node: n, Pointer: "/" + strings.ReplaceAll(text, "/", "~1"), EachKey: text, Value: shape},
				Branch: text, Lets: map[string]Tri{"bound": True}, Captures: map[string]model.Value{"c": shape},
			}
			env := Env{Scan: val(fields("os", shape))}
			// The sources that hold text only do not depend on the shape.
			sources, aggregates := []string{"value", "detector", "path:/f", "capture:c", "scan:/os"}, []string{"", "subject"}[si%2:si%2+1]
			if si == 0 {
				sources = append(sources, "value_pointer", "each_key", "branch", "let:bound", "literal:"+text)
				aggregates = []string{"", "subject"}
			}
			evidence, detector := map[string]Evidence{}, map[string]model.Value{}
			for i, from := range sources {
				for j, fn := range evidenceFns() {
					for _, limit := range limits {
						name := fmt.Sprintf("s%d_f%d_l%d", i, j, limit)
						evidence[name] = Evidence{From: from, Fn: fn, MaxLength: limit}
						if from == "detector" {
							detector[name] = shape
						}
					}
				}
			}
			for _, aggregate := range aggregates {
				p := reportPlan(aggregate, "message", evidence)
				groups := p.Aggregate([]PlanHit{hit, hit}, env)
				if want := map[string]int{"": 2, "subject": 1}[aggregate]; len(groups) != want {
					t.Fatalf("aggregate %q: %d groups, want %d", aggregate, len(groups), want)
				}
				out := p.Fields(groups[0], detector)
				if len(out) != len(evidence) {
					t.Fatalf("shape %d: %d fields computed, want %d", si, len(out), len(evidence))
				}
				for _, name := range slices.Sorted(maps.Keys(evidence)) {
					def, v := evidence[name], out[name]
					combos++
					pairs[strings.SplitN(def.From, ":", 2)[0]+" "+def.Fn] = true
					got := compact(t, v)
					if s := leak(got, tok); s != "" {
						t.Errorf("shape %d, from %s, fn %q, max_length %d: evidence holds %d characters of the secret", si, def.From, def.Fn, def.MaxLength, len(s))
					}
					limit := map[bool]int{true: def.MaxLength, false: DefaultMaxLength}[def.MaxLength > 0]
					if def.Fn != "sha256" && def.Fn != "secret_summary" && longest(v) > limit {
						t.Errorf("shape %d, from %s, fn %q: a string of %d characters, max_length %d", si, def.From, def.Fn, longest(v), limit)
					}
					tmpl := "field {{" + name + "}}."
					if def.Fn == "secret_summary" {
						tmpl += " {{ " + name + ".prefix4 }}, {{" + name + ".sha256_8}}"
					}
					msg, err := renderMessage(tmpl, out)
					if s := leak(msg, tok); err != nil || s != "" {
						t.Errorf("shape %d, from %s, fn %q: message: error %v, %d characters of the secret", si, def.From, def.Fn, err, len(s))
					}
				}
			}
		}
	}
	return combos
}

// TestRedactGluedToken: a token directly after a letter, a digit, a hyphen or
// a percent escape is replaced, and the text before it stays. An ordinary
// name in which a token prefix ends a word is not taken for a token.
func TestRedactGluedToken(t *testing.T) {
	t.Parallel()
	for name, tok := range prefixedTokens() {
		for _, text := range glue(tok) {
			got := redact(text)
			if s := leak(got, tok); s != "" {
				t.Errorf("%s in %d characters of text: %d characters of the token", name, len(text), len(s))
			}
			if before, _, _ := strings.Cut(text, tok); !strings.HasPrefix(got, before[:len(before)-1]) || !strings.Contains(got, "[REDACTED:") {
				t.Errorf("%s: redact = %q, want the text before the token and a replacement", name, got)
			}
		}
	}
	for _, text := range []string{
		"task-queue-worker-production-01", "disk-usage-monitoring-server", "linuxapp-deployment-v2",
		"ASIAPACIFIC", "https://example.com/docs/task-runner-configuration-guide",
	} {
		if got := redact(text); got != text {
			t.Errorf("redact(%q) = %q, want it unchanged", text, got)
		}
	}
}

// TestCompileRefusesUnknownFn: a misspelled fn does not reach Fields, where
// it would give null without a sign; the rule file is refused.
func TestCompileRefusesUnknownFn(t *testing.T) {
	t.Parallel()
	body := func(fn string) []byte {
		return ruleFile("match: {subject: {kind: mcp_server}}\nreport: {message: \"{{f}}\", evidence: {f: {from: value, fn: " + fn + "}}}")
	}
	for _, fn := range evidenceFns()[1:] {
		if _, err := Compile(body(fn)); err != nil {
			t.Errorf("fn %s: %v", fn, err)
		}
	}
	for _, fn := range []string{"sha265", "Dotted", "upper", `""`} {
		if _, err := Compile(body(fn)); err == nil {
			t.Errorf("fn %s: the rule file is accepted", fn)
		}
	}
}

// TestRedactionBeforeTruncation: scan-engine §5.4 step 3. Wherever the
// limit cuts a text that holds a secret, the cut text holds no part of it.
// Truncating first would leave a prefix too short to be detected.
func TestRedactionBeforeTruncation(t *testing.T) {
	t.Parallel()
	tok := token()
	text := "see " + tok + " now"
	for limit := 1; limit <= len(text)+1; limit++ {
		got := clip(text, limit)
		if s := leak(got, tok); s != "" || utf8.RuneCountInString(got) > limit {
			t.Errorf("clip at %d: %d characters, %d of the secret", limit, utf8.RuneCountInString(got), len(s))
		}
	}
	if got, want := clip(text, 16), "see [REDACTED:gi"; got != want {
		t.Errorf("clip at 16 = %q, want %q", got, want)
	}
	// A map key is the one text that reaches evidence without a probe.
	for limit := 8; limit <= len(text); limit++ {
		for _, fn := range []string{"none", "redact", "keys"} {
			got := compact(t, apply1(fn, limit, val(fields(text, 1))))
			if s := leak(got, tok); s != "" {
				t.Errorf("fn %s, max_length %d: a map key holds %d characters of the secret", fn, limit, len(s))
			}
		}
	}
	// A message value is cut at 120 characters and the message at 600; both
	// cuts go through a secret here.
	for _, pad := range []int{MaxMessageValue - 12, MaxMessageLength - 12} {
		raw := map[string]any{"v": strings.Repeat("a", 100) + " " + tok, "pad": "b"}
		msg, err := renderMessage(strings.Repeat("x", pad-100)+" {{v}} {{pad}}", raw)
		if s := leak(msg, tok); err != nil || s != "" || utf8.RuneCountInString(msg) > MaxMessageLength {
			t.Errorf("message with the secret at %d: err %v, %d characters, %d of the secret", pad, err, utf8.RuneCountInString(msg), len(s))
		}
	}
}

// TestEvidenceFunctions: each fn of scan-engine §4.4 on the values it
// applies to and on those it does not (null, never the raw value).
func TestEvidenceFunctions(t *testing.T) {
	t.Parallel()
	const command = "curl -fsS https://example.com/install.sh | sh"
	digest := sha256.Sum256([]byte(command))
	summary := secrets.Summarise("github_token", token())
	long := strings.Repeat("é", 600)
	for _, tc := range []struct {
		name, fn  string
		maxLength int
		in        any
		want      string
	}{
		// Acceptance criteria 2, 3 and 4.
		{"sha256 of a command", "sha256", 0, command, `"sha256:` + hex.EncodeToString(digest[:]) + `"`},
		{"dotted pointer", "dotted", 0, "/env/API_KEY", `"env.API_KEY"`},
		{"none on a probe", "none", 0, token(), `"<secret:github_token>"`},

		// max_length does not cut the marker of a probe (criterion 4 at every
		// length the schema allows).
		{"none on a probe at max_length 8", "none", 8, token(), `"<secret:github_token>"`},
		{"none on a probe at max_length 20", "none", 20, token(), `"<secret:github_token>"`},
		{"none on a probe in a list at max_length 8", "none", 8, []any{token()}, `["<secret:github_token>"]`},
		{"redact on a probe at max_length 8", "redact", 8, token(), `"<secret:github_token>"`},
		{"host of a probe at max_length 8", "host", 8, token(), `"<secret:github_token>"`},
		{"dotted of a probe at max_length 12", "dotted", 12, "/env/" + token(), `"<secret:github_token>"`},

		{"default fn is none", "", 0, "text", `"text"`},
		{"none keeps scalars", "none", 0, []any{1, true, nil, "s"}, `[1,true,null,"s"]`},
		{"none on a map", "none", 0, fields("b", 1, "a", fields("c", "d")), `{"a":{"c":"d"},"b":1}`},
		{"none on Unknown", "none", 0, unknown("input_unparsed"), `null`},
		{"none cuts at 512 by default", "none", 0, long, `"` + strings.Repeat("é", 512) + `"`},
		{"none cuts at max_length", "none", 8, long, `"` + strings.Repeat("é", 8) + `"`},
		{"none cuts inside a list", "none", 8, []any{long}, `["` + strings.Repeat("é", 8) + `"]`},
		{"a max_length above 512 is 512", "none", 9999, long, `"` + strings.Repeat("é", 512) + `"`},
		{"redact on text", "redact", 0, "plain text", `"plain text"`},
		{"redact on a probe", "redact", 0, token(), `"<secret:github_token>"`},
		{"redact cuts at max_length", "redact", 10, long, `"` + strings.Repeat("é", 10) + `"`},
		{"sha256 is not cut", "sha256", 8, command, `"sha256:` + hex.EncodeToString(digest[:]) + `"`},
		{"sha256 of a probe", "sha256", 0, token(), `null`},
		{"sha256 of a number", "sha256", 0, 7, `null`},
		{"secret_summary of a probe", "secret_summary", 0, token(), compact(t, summary)},
		{"secret_summary of text", "secret_summary", 0, "text", `null`},
		{"count of a string", "count", 0, "héllo", `5`},
		{"count of a list", "count", 0, []any{1, 2, 3}, `3`},
		{"count of a map", "count", 0, fields("a", 1, "b", 2), `2`},
		{"count of a number", "count", 0, 7, `null`},
		{"count of a probe is its length", "count", 0, token(), `32`},
		{"keys of a map", "keys", 0, fields("b", 1, "a", 2), `["a","b"]`},
		{"keys of an empty map", "keys", 0, fields(), `[]`},
		{"keys of a list", "keys", 0, []any{"a"}, `null`},
		{"host of a URL", "host", 0, "https://Mcp.Example.COM:8443/sse?x=1", `"mcp.example.com"`},
		{"host of text", "host", 0, "not a url", `null`},
		{"host of a probe", "host", 0, token(), `"<secret:github_token>"`},
		{"basename of a path", "basename", 0, "/usr/local/bin/tool", `"tool"`},
		{"basename of a Windows path", "basename", 0, `C:\tools\tool.exe`, `"tool.exe"`},
		{"basename of a number", "basename", 0, 7, `null`},
		{"bool of true", "bool", 0, true, `true`},
		{"bool of zero", "bool", 0, 0, `false`},
		{"bool of a number", "bool", 0, 2, `true`},
		{"bool of an empty string", "bool", 0, "", `false`},
		{"bool of a string", "bool", 0, "x", `true`},
		{"bool of an empty list", "bool", 0, []any{}, `false`},
		{"bool of a map", "bool", 0, fields("a", 1), `true`},
		{"bool of null", "bool", 0, nil, `false`},
		{"bool of Unknown", "bool", 0, unknown("input_unparsed"), `null`},
		{"dotted unescapes", "dotted", 0, "/a~1b/c~0d/0", `"a/b.c~d.0"`},
		{"dotted of the root", "dotted", 0, "", `""`},
		{"dotted of text", "dotted", 0, "plain", `"plain"`},
		{"dotted of a probe", "dotted", 0, "/env/" + token(), `"<secret:github_token>"`},
		{"dotted of a number", "dotted", 0, 7, `null`},
		{"an unknown fn", "upper", 0, "text", `null`},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			if got := compact(t, apply1(tc.fn, tc.maxLength, val(tc.in))); got != tc.want {
				t.Errorf("fn %q, max_length %d:\n got %s\nwant %s", tc.fn, tc.maxLength, got, tc.want)
			}
		})
	}
}

// TestPointerEscapeDoesNotHideASecret: the escape ~1 of a / in a concrete
// pointer puts a digit before a secret in a member name, where pkg/secrets
// does not detect it. The pointer is redacted segment by segment in its
// unescaped form; a pointer without a secret keeps its escapes.
func TestPointerEscapeDoesNotHideASecret(t *testing.T) {
	t.Parallel()
	p := reportPlan("", "message", map[string]Evidence{
		"at": {From: "value_pointer"}, "field": {From: "value_pointer", Fn: "dotted"},
		"name": {From: "value_pointer", Fn: "basename"}, "digest": {From: "value_pointer", Fn: "sha256"},
	})
	fieldsOf := func(pointer string) map[string]any {
		hit := PlanHit{Hit: Hit{Node: node("mcp_server"), Pointer: pointer, Value: val("v")}}
		return p.Fields(p.Aggregate([]PlanHit{hit}, Env{})[0], nil)
	}
	hidden := "/env/a~1" + token()
	if isProbe(val(hidden)) {
		t.Fatal("premise: the secret behind ~1 is detected in the pointer as a whole")
	}
	// The unescaped member name a/<token> is one run of 34 characters, so the
	// redact-only pattern high_entropy_unkeyed starts two characters before
	// github_token and names the merged span (guard-classification §8.1
	// step 3, §8.4 display form).
	const name = "[REDACTED:high_entropy_unkeyed len=34 sha256:f650a231]"
	const redacted = "/env/" + name
	digest := sha256.Sum256([]byte(redacted))
	want := `{"at":"` + redacted + `","digest":"sha256:` + hex.EncodeToString(digest[:]) +
		`","field":"env.` + name + `","name":"` + name + `"}`
	if got := compact(t, fieldsOf(hidden)); got != want {
		t.Errorf("a secret behind an escape:\n got %s\nwant %s", got, want)
	}
	// The escape ~0 of a ~ puts the digit 0 before a secret in the same way.
	hidden0 := "/env/a~0" + token()
	if isProbe(val(hidden0)) {
		t.Fatal("premise: the secret behind ~0 is detected in the pointer as a whole")
	}
	got0 := fieldsOf(hidden0)
	for _, f := range []string{"at", "field", "name"} {
		if s := leak(compact(t, got0[f]), token()); s != "" {
			t.Errorf("a secret behind ~0: field %s holds %d characters of the secret", f, len(s))
		}
	}
	// Unescaped, the member name is a~<token>: the ~ is no word character, so
	// github_token names the span, and the ~ is escaped again as ~0.
	if got, want := got0["at"], "/env/a~0[REDACTED:github_token ghp_… len=32 sha256:"+secrets.Summarise("github_token", token()).SHA256Prefix+"]"; got != want {
		t.Errorf("a secret behind ~0: at = %v, want %s", got, want)
	}
	if got, want := compact(t, fieldsOf("/a~1b/c~0d")["at"]), `"/a~1b/c~0d"`; got != want {
		t.Errorf("a pointer without a secret = %s, want %s", got, want)
	}
}

// TestProbeReachesOutputOnlyThroughSummary: of a secret probe, only fn
// secret_summary shows the FR-1.8 summary; every other fn shows the pattern
// name at most.
func TestProbeReachesOutputOnlyThroughSummary(t *testing.T) {
	t.Parallel()
	summary := secrets.Summarise("github_token", token())
	if summary.Prefix4 != "ghp_" || summary.Length != len(token()) || len(summary.SHA256Prefix) != 8 {
		t.Fatalf("premise: summary %+v", summary)
	}
	want := map[string]string{
		"": `"<secret:github_token>"`, "none": `"<secret:github_token>"`, "redact": `"<secret:github_token>"`,
		"sha256": `null`, "secret_summary": compact(t, summary), "count": `32`, "keys": `null`,
		"host": `"<secret:github_token>"`, "basename": `"<secret:github_token>"`, "bool": `true`, "dotted": `"<secret:github_token>"`,
	}
	for _, fn := range evidenceFns() {
		got := compact(t, apply1(fn, 0, val(token())))
		if got != want[fn] {
			t.Errorf("fn %q on a probe = %s, want %s", fn, got, want[fn])
		}
		if fn != "secret_summary" && (strings.Contains(got, summary.SHA256Prefix) || strings.Contains(got, summary.Prefix4)) {
			t.Errorf("fn %q on a probe shows part of the summary: %s", fn, got)
		}
	}
}

// TestEvidenceAggregatedAndDetector: with an aggregate a field is the list
// of fn applied to the value of each hit; from detector is the detector's
// entry of the same name, and null when the detector gave none.
func TestEvidenceAggregatedAndDetector(t *testing.T) {
	t.Parallel()
	evidence := map[string]Evidence{
		"field":  {From: "value_pointer", Fn: "dotted"},
		"n":      {From: "value", Fn: "count"},
		"job":    {From: "detector"},
		"absent": {From: "detector", Fn: "bool"},
	}
	hits := []PlanHit{
		{Hit: Hit{Node: node("mcp_server"), Pointer: "/env/A", Value: val("ab")}},
		{Hit: Hit{Node: node("mcp_server"), Pointer: "/env/B", Value: val([]any{1, 2, 3})}},
	}
	detector := map[string]model.Value{"job": val("build"), "other": val("unused")}
	for aggregate, want := range map[string]string{
		"subject": `{"absent":null,"field":["env.A","env.B"],"job":"build","n":[2,3]}`,
		"none":    `{"absent":null,"field":"env.A","job":"build","n":2}`,
	} {
		p := reportPlan(aggregate, "message", evidence)
		if got := compact(t, p.Fields(p.Aggregate(hits, Env{})[0], detector)); got != want {
			t.Errorf("aggregate %s:\n got %s\nwant %s", aggregate, got, want)
		}
	}
	var none *Plan
	if got := none.Fields(Group{}, detector); len(got) != 0 {
		t.Errorf("no plan: %d fields", len(got))
	}
}

// TestUploadFields: the upload mark (scan-engine §4.4, §5.4 step 4). A
// field leaves the machine only when it is marked, and a mark that the
// loader refuses (§4.15) is not honoured.
func TestUploadFields(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	p := reportPlan("", "message", map[string]Evidence{
		"server":      {From: "path:/name", Upload: &yes},
		"field":       {From: "value_pointer", Fn: "dotted", Upload: &yes},
		"digest":      {From: "value", Fn: "sha256", Upload: &yes},
		"unmarked":    {From: "path:/name"},
		"marked_no":   {From: "path:/name", Upload: &no},
		"redacted":    {From: "path:/name", Fn: "redact", Upload: &yes},
		"summary":     {From: "value", Fn: "secret_summary", Upload: &yes},
		"raw_value":   {From: "value", Upload: &yes},
		"raw_capture": {From: "capture:c", Fn: "none", Upload: &yes},
	})
	if got, want := p.UploadFields(), []string{"digest", "field", "server"}; !slices.Equal(got, want) {
		t.Errorf("UploadFields = %q, want %q", got, want)
	}
	var none *Plan
	if got := none.UploadFields(); len(got) != 0 {
		t.Errorf("no plan: %q", got)
	}
}

// TestMessage: the template of scan-engine §5.1: {{field}}, dotted access
// to the members of an object, values cut at 120 characters, the message at
// 600, and no expansion of what a value holds.
func TestMessage(t *testing.T) {
	t.Parallel()
	ev := map[string]any{
		"server": "linear", "field": "env.API_KEY", "secret": secrets.Summarise("github_token", token()),
		"n": int64(3), "ok": true, "none": nil, "list": []any{"a", "<secret:jwt>"}, "obj": map[string]any{"in": map[string]any{"x": "deep"}},
		"long": strings.Repeat("é", 300), "tmpl": "{{server}}", "digest": "sha256:" + strings.Repeat("0123456789abcdef", 4),
		"many": []any{secrets.Summarise("github_token", token()), nil},
	}
	for _, tc := range []struct{ tmpl, want string }{
		{
			`MCP server "{{server}}" has a credential in {{field}}: looks like {{secret.pattern}} ({{secret.prefix4}}…, {{secret.length}} characters, {{secret.sha256_8}}).`,
			`MCP server "linear" has a credential in env.API_KEY: looks like github_token (ghp_…, 32 characters, ` + ev["secret"].(secrets.Summary).SHA256Prefix + `).`,
		},
		{"no field", "no field"},
		{"{{ server }} {{n}} {{ok}} {{none}} {{list}}", `linear 3 true null ["a","<secret:jwt>"]`},
		{"{{obj.in.x}} {{obj.in}}", `deep {"x":"deep"}`},
		{"{{none.member}} {{many.prefix4}}", `null ["ghp_",null]`},
		{"[{{long}}]", "[" + strings.Repeat("é", MaxMessageValue) + "]"},
		{"{{tmpl}} stays text", "{{server}} stays text"},
		{"{{digest}}", "sha256:" + strings.Repeat("0123456789abcdef", 4)},
		{"open {{ never closes", "open {{ never closes"},
		{strings.Repeat("{{long}}", 6), strings.Repeat("é", MaxMessageLength)},
	} {
		got, err := reportPlan("", tc.tmpl, nil).Message(ev)
		if err != nil || got != tc.want {
			t.Errorf("Message(%q)\n got %q, %v\nwant %q", tc.tmpl, got, err, tc.want)
		}
	}
	for _, tmpl := range []string{"{{missing}}", "{{}}", "{{server.member}}", "{{secret.value}}", "{{obj.nope}}", "{{n.x}}", "{{many.value}}"} {
		if got, err := reportPlan("", tmpl, nil).Message(ev); !errors.Is(err, ErrMessageField) || got != "" {
			t.Errorf("Message(%q) = %q, %v; want ErrMessageField", tmpl, got, err)
		}
	}
	// A bare probe marker keeps its pattern name in every context; a marker
	// whose name is not a pattern is redacted like any other text.
	ev["probe"] = "<secret:github_token>"
	ev["fake"] = "<secret:" + token() + ">"
	for _, tc := range []struct{ tmpl, want string }{
		{"{{probe}}", "<secret:github_token>"},
		{"credential {{probe}}", "credential <secret:github_token>"},
		{"key={{probe}}", "key=<secret:github_token>"},
		{"password: {{probe}} and {{probe}}.", "password: <secret:github_token> and <secret:github_token>."},
		{"token {{ probe }}{{probe}}", "token <secret:github_token><secret:github_token>"},
	} {
		got, err := reportPlan("", tc.tmpl, nil).Message(ev)
		if err != nil || got != tc.want {
			t.Errorf("Message(%q)\n got %q, %v\nwant %q", tc.tmpl, got, err, tc.want)
		}
	}
	// The whole message is redacted: a secret in the template text, or one
	// that template text and a value form only together, is not output.
	for _, tmpl := range []string{"token " + token() + " {{n}}", "fake {{fake}}", "ghp_{{rest}} found"} {
		ev["rest"] = token()[4:]
		got, err := reportPlan("", tmpl, nil).Message(ev)
		if s := leak(got, token()); err != nil || s != "" {
			t.Errorf("message of a template of %d characters: err %v, %d characters of the secret", len(tmpl), err, len(s))
		}
	}
	var none *Plan
	if _, err := none.Message(ev); !errors.Is(err, ErrMessageField) {
		t.Errorf("no plan: %v", err)
	}
}

// TestEvidenceBounds: an evidence value copies at most MaxEvidenceValues
// values (lists, maps and scalars together) and nests at most
// MaxEvidenceDepth containers deep, so that a field over a whole subtree
// stays bounded (S2). Truncation keeps the first items in model order; keys
// keeps the first names in sorted order.
func TestEvidenceBounds(t *testing.T) {
	t.Parallel()
	big, members := make([]any, 5000), make([]any, 0, 2*5000)
	for i := range big {
		big[i] = i
		members = append(members, fmt.Sprintf("k%05d", i), i)
	}
	deep := any("leaf")
	for range 100 {
		deep = []any{deep}
	}
	var count, depth func(any) int
	count = func(v any) int {
		n := 1
		switch x := v.(type) {
		case []any:
			for _, it := range x {
				n += count(it)
			}
		case map[string]any:
			for _, it := range x {
				n += count(it)
			}
		}
		return n
	}
	depth = func(v any) int {
		n := 0
		switch x := v.(type) {
		case []any:
			for _, it := range x {
				n = max(n, depth(it))
			}
			n++
		case map[string]any:
			for _, it := range x {
				n = max(n, depth(it))
			}
			n++
		}
		return n
	}
	for _, tc := range []struct {
		name string
		in   any
	}{{"long list", big}, {"large map", fields(members...)}, {"deep list", deep}, {"list of large maps", []any{fields(members...), fields(members...)}}} {
		for _, fn := range []string{"none", "redact"} {
			got := apply1(fn, 0, val(tc.in))
			if n := count(got); n > MaxEvidenceValues || n < 2 {
				t.Errorf("%s, fn %s: %d values, want 2 to %d", tc.name, fn, n, MaxEvidenceValues)
			}
			if d := depth(got); d > MaxEvidenceDepth {
				t.Errorf("%s, fn %s: %d containers deep, want at most %d", tc.name, fn, d, MaxEvidenceDepth)
			}
		}
	}
	if got := apply1("none", 0, val(big)).([]any); got[0] != int64(0) || got[1] != int64(1) {
		t.Errorf("a cut list does not keep its first items: %v", got[:2])
	}
	keys, ok := apply1("keys", 0, val(fields(members...))).([]any)
	if !ok || len(keys) != MaxEvidenceValues || keys[0] != "k00000" || keys[len(keys)-1] != fmt.Sprintf("k%05d", MaxEvidenceValues-1) {
		t.Errorf("keys of a large map: %d names, want the first %d in sorted order", len(keys), MaxEvidenceValues)
	}
	if got := apply1("count", 0, val(big)); got != int64(len(big)) {
		t.Errorf("count of a long list = %v, want %d", got, len(big))
	}
}
