// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// keyless returns the positive cases of family id that need no key name, so
// that their secret is detected in the text alone.
func keyless(id string) []positive {
	var out []positive
	for _, c := range families()[id].pos {
		if c.key == "" {
			out = append(out, c)
		}
	}
	return out
}

// TestDetectedNeverSurvives iterates every pattern of the table: each span
// that Redact replaces in a positive case (Detect's spans and those of the
// redact profile) is absent from the Redact output in both forms (rule S-R1:
// one table drives detection and redaction).
func TestDetectedNeverSurvives(t *testing.T) {
	t.Parallel()

	for _, p := range Patterns() {
		cases := keyless(p.ID)
		if len(cases) == 0 {
			t.Errorf("pattern %s: no positive case without a key name", p.ID)
			continue
		}
		for i, c := range cases {
			value := c.pre + c.span + c.post
			ms := redactSpans(value)
			if len(ms) == 0 {
				t.Errorf("pattern %s case %d: nothing to redact found", p.ID, i)
				continue
			}
			survived := 0
			for _, form := range []Form{FormLog, FormDisplay} {
				out := Default().Redact(value, form)
				for k, m := range ms {
					if strings.Contains(out, value[m.Start:m.End]) {
						survived++
						t.Errorf("pattern %s case %d form %d: span %d (%s) survives Redact", p.ID, i, form, k, m.Pattern)
					}
				}
			}
			if survived == 0 {
				t.Logf("pattern %s case %d: %d span(s) detected, none in the output", p.ID, i, len(ms))
			}
		}
	}
}

// TestRedactForms checks the log form of §8.4: a span becomes
// [REDACTED:pattern], an assignment keeps its key, a PEM block is replaced
// from its BEGIN line to its END line, URL userinfo keeps the user name. The
// display cases are the reference examples of §8.4.
func TestRedactForms(t *testing.T) {
	t.Parallel()

	pemBody := j("-----BEGIN", " RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD9\nZq7mWp2xLk9vRt5s\n-----END RSA PRIVATE KEY-----")
	jwt := j("ey", "J", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".eyJzdWIiOiIxMjM0In0", ".c2lnbmF0dXJlc2lnbmF0dXJl")
	ant := j("sk-", "ant-", "Ab3dEf6hIj9kLm2nOp5qRs8t")
	pw := j("Zq7m", "Wp2xLk9v")
	antKey := j("ANTHROPIC_API_", "KEY=")
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"plain text", "nothing to see here\n", "nothing to see here\n"},
		{"S1 password assignment", j("pass", "word=Zq7mWp2xLk9v"), j("pass", "word=[REDACTED:password_pair]")},
		{"env assignment", j("DB_PASS", "WORD=Zq7mWp2xLk"), j("DB_PASS", "WORD=[REDACTED:password_pair]")},
		{"json member", j(`{"client_`, `secret": "`, pw, `"}`), j(`{"client_`, `secret": "[REDACTED:password_pair]"}`)},
		{"yaml colon", j("api_", "key: ", pw, "\nnext: 1"), j("api_", "key: [REDACTED:password_pair]\nnext: 1")},
		{"default of a reference", j("pass", "word=${DB_PASSWORD:-Zq7mWp2xLk9v}"), j("pass", "word=${DB_PASSWORD:-[REDACTED:password_pair]}")},
		{"reference unchanged", j("pass", "word=${DB_PASSWORD}"), j("pass", "word=${DB_PASSWORD}")},
		{"S1 PEM block", "before\n" + pemBody + "\nafter", "before\n[REDACTED:private_key_pem]\nafter"},
		{"PEM without END", "key: " + j("-----BEGIN", " PRIVATE KEY-----\nMIIBOgIBAAJBAKj34"), "key: [REDACTED:private_key_pem]"},
		{
			"URL userinfo", "git clone https://deploy:Zq7mWp2xLk9v@git.example.com/x.git",
			"git clone https://deploy:[REDACTED:basic_auth_url]@git.example.com/x.git",
		},
		{
			"bearer header", j("curl -H 'Authorization: Bea", "rer Zq7mWp2xLk9vRt5sYu3oNb1c' https://api.example.com"),
			j("curl -H 'Authorization: Bea", "rer [REDACTED:bearer_literal]' https://api.example.com"),
		},
		{"bearer lower case", j("authorization: bea", "rer Zq7mWp2xLk9vRt5sYu3oNb1c"), j("authorization: bea", "rer [REDACTED:bearer_literal]")},
		{"bearer jwt", j("Authorization: Bea", "rer ", jwt), j("Authorization: Bea", "rer [REDACTED:jwt]")},
		{"bearer reference", j("Authorization: Bea", "rer $TOKEN"), j("Authorization: Bea", "rer $TOKEN")},
		{"prefixed token keeps its family", antKey + ant, antKey + "[REDACTED:anthropic_key]"},
		{
			"two secrets", j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q") + " and " + j("AK", "IA", "Q3EGW7RTXZK4P2MN") + ".",
			"[REDACTED:gitlab_token] and [REDACTED:aws_access_key_id].",
		},
		{"unkeyed random run", "echo Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc > out", "echo [REDACTED:high_entropy_unkeyed] > out"},
		// A keyed span without = or : is not an assignment: it keeps its
		// pattern name.
		{"bare high entropy", "hmac Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc", "hmac [REDACTED:high_entropy]"},
		{"high entropy in a sentence", "the hmac Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc is old", "the hmac [REDACTED:high_entropy] is old"},
		// bearer_literal and github_token cover the same span; Detect merges
		// them and the earlier table row names it.
		{
			"overlapping families", j("Authorization: Bea", "rer ", "gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8t"),
			j("Authorization: Bea", "rer [REDACTED:github_token]"),
		},
		// The keyed span starts first and ends first: the merged span keeps its
		// name and reaches the end of the other family's span.
		{
			"keyed span merges with a longer PEM block", j("pass", "word=Zq7mWp2x") + pemBody + "\nafter",
			j("pass", "word=[REDACTED:password_pair]\nafter"),
		},
		{
			"keyed span contains another family", j("pass", "word=Zq7mWp2x.", "gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q", " tail"),
			j("pass", "word=[REDACTED:password_pair] tail"),
		},
	}
	for _, c := range cases {
		if got := Default().Redact(c.in, FormLog); got != c.want {
			t.Errorf("%s: Redact = %q, want %q", c.name, got, c.want)
		}
	}
	display := []struct{ in, want string }{
		{
			j("ANTHROPIC_API_KEY=", "sk-", "ant-", "api", "03-", "Ab3dEf6hIj9kLm2nOp5qRs8t"),
			"ANTHROPIC_API_KEY=[REDACTED:anthropic_key sk-a… len=37 sha256:882cf4ec]",
		},
		{j("DB_PASS", "WORD=", "Zq7mWp2xLk"), "DB_PASSWORD=[REDACTED:password_pair len=10 sha256:ef09ea2a]"},
	}
	for _, c := range display {
		if got := Default().Redact(c.in, FormDisplay); got != c.want {
			t.Errorf("display form = %q, want %q", got, c.want)
		}
	}
	if got := Default().Redact(j("DB_PASS", "WORD=", "Zq7mWp2xLk"), Form(99)); got != "DB_PASSWORD=[REDACTED:password_pair]" {
		t.Errorf("an unknown form must give the log form, got %q", got)
	}
}

// TestPackageRedactForm pins the form of the package function Redact, which
// takes no form argument: it is the display form, and the zero value of Form is
// the log form, so a writer that names no form through a Set gets the token
// without a prefix, a length or a hash of the value.
func TestPackageRedactForm(t *testing.T) {
	t.Parallel()

	in := j("DB_PASS", "WORD=", "Zq7mWp2xLk")
	if got, want := Redact(in), "DB_PASSWORD=[REDACTED:password_pair len=10 sha256:ef09ea2a]"; got != want {
		t.Errorf("Redact = %q, want the display form %q", got, want)
	}
	var zero Form
	if got, want := Default().Redact(in, zero), "DB_PASSWORD=[REDACTED:password_pair]"; got != want {
		t.Errorf("the zero Form gives %q, want the log form %q", got, want)
	}
}

// TestRedactCommitIDUnchanged checks S-R3: a 40-character commit id after
// "commit" is a digest, not a secret.
func TestRedactCommitIDUnchanged(t *testing.T) {
	t.Parallel()

	for _, in := range []string{
		"commit " + j("0123456789abcdef0123", "456789abcdef01234567"),
		"commit " + j("0123456789abcdef0123", "456789abcdef01234567") + "\nAuthor: Alice <alice@example.com>",
	} {
		for _, form := range []Form{FormLog, FormDisplay} {
			if got := Default().Redact(in, form); got != in {
				t.Errorf("form %d: Redact changed a commit id: %q", form, got)
			}
		}
	}
}

// TestRedactPlaceholderWordPrefix checks that a value which only starts with
// the word of a replacement token is still replaced: the rule that keeps a
// token stable on a second pass must not let such a value through.
func TestRedactPlaceholderWordPrefix(t *testing.T) {
	t.Parallel()

	const tail = "Zq7mWp2xLk9v"
	contexts := []struct{ pre, post, pattern string }{
		{j("pass", "word="), "", "password_pair"},
		{j(`{"client_`, `secret": "`), `"}`, "password_pair"},
		{j("pass", "word=${DB_PASSWORD:-"), "}", "password_pair"},
		{"https://deploy:", "@git.example.com/x.git", "basic_auth_url"},
	}
	for _, word := range []string{"redacted", "Redacted", "REDACTED", "redacted-", "Redacted_", "[redacted]", "[Redacted:"} {
		for _, c := range contexts {
			in := c.pre + word + tail + c.post
			for _, form := range []Form{FormLog, FormDisplay} {
				want := c.pre + replacement(form, c.pattern, word+tail) + c.post
				if got := Default().Redact(in, form); got != want {
					t.Errorf("form %d: Redact(%q) = %q, want %q", form, in, got, want)
				}
			}
		}
	}
}

// corpus returns every line the package tests use: the positive and
// negative cases of every family, the vectors of secrets.jsonl and
// secrets/vectors.jsonl, and every string member of every row of
// testdata/corpus/*.jsonl.
func corpus(t *testing.T) []string {
	t.Helper()
	var lines []string
	for _, f := range families() {
		for _, c := range f.pos {
			lines = append(lines, c.pre+c.span+c.post)
		}
		for _, c := range f.neg {
			lines = append(lines, c.value)
		}
	}
	for _, v := range loadSecVectors(t) {
		lines = append(lines, j(v.Parts...))
	}
	for _, v := range loadVectors(t, "vectors.jsonl") {
		lines = append(lines, v.value())
	}
	return append(lines, corpusFiles(t)...)
}

// corpusFiles returns, in file, row and key order, every string member of
// every row of testdata/corpus/*.jsonl. No row is a failure: the corpus must
// not be silently empty.
func corpusFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "..", "testdata", "corpus", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for row := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			var r map[string]any
			if err := json.Unmarshal([]byte(row), &r); err != nil {
				t.Fatalf("%s: %v", filepath.Base(p), err)
			}
			keys := slices.Sorted(maps.Keys(r))
			for _, k := range keys {
				if v, ok := r[k].(string); ok {
					lines = append(lines, v)
				}
			}
		}
	}
	if len(lines) == 0 {
		t.Fatal("testdata/corpus has no rows; the corpus part of the idempotence check would be vacuous")
	}
	return lines
}

// TestRedactIdempotent checks Redact(Redact(x)) == Redact(x) in both forms for
// every corpus line. The display token holds spaces, so the case of a token
// inside ${VAR:-…} is the one a second pass must still read as a reference.
func TestRedactIdempotent(t *testing.T) {
	t.Parallel()

	lines := corpus(t)
	redacted := 0 // lines, not line and form pairs
	for i, x := range lines {
		changed := false
		for _, form := range []Form{FormLog, FormDisplay} {
			once := Default().Redact(x, form)
			changed = changed || once != x
			if twice := Default().Redact(once, form); twice != once {
				t.Errorf("line %d form %d: Redact is not idempotent: %q then %q", i, form, once, twice)
			}
		}
		if changed {
			redacted++
		}
	}
	if redacted == 0 {
		t.Error("no corpus line was redacted; the idempotence check would be vacuous")
	}
	t.Logf("%d corpus lines, %d redacted, all idempotent in both forms", len(lines), redacted)
}

// longKeyName starts a key name that looks like a random run; only the
// replacement token after its "=" tells the redact profile that it is a key.
const longKeyName = "svc7Kq2_Prod9Xw4_eu1Zt8_Nb5_DB_"

// TestRedactSettles checks idempotence where a replacement can change what the
// text before it matches: the key name of a replaced value, which is kept, and
// a configured pattern that matches only before a token or the end of the text,
// so that each pass uncovers one more match. Over the pass limit the whole text
// is replaced.
func TestRedactSettles(t *testing.T) {
	t.Parallel()

	tab, err := compileTable(append(Patterns(), Pattern{ID: "custom:chain", Expr: `(?P<s>acme_[a-z]+;)(?:$|\[)`}), placeholderExprs())
	if err != nil {
		t.Fatal(err)
	}
	const link = "acme_link;"
	value := "Zq7mWp2xLk"
	assignment := longKeyName + j("PASS", "WORD=") + value
	cases := []struct {
		name, in, secret, want string // want is the log form
	}{
		{"key name", assignment, value, longKeyName + j("PASS", "WORD=") + "[REDACTED:password_pair]"},
		{"key name in text", "run " + assignment + " now", value, "run " + longKeyName + j("PASS", "WORD=") + "[REDACTED:password_pair] now"},
		{"short key name", j("DB_PASS", "WORD=") + value, value, j("DB_PASS", "WORD=") + "[REDACTED:password_pair]"},
		{"chain", "run " + strings.Repeat(link, 3), link, "run " + strings.Repeat("[REDACTED:custom:chain]", 3)},
		{"chain over the pass limit", "run " + strings.Repeat(link, 40), link, "[REDACTED:custom:chain]"},
	}
	set := &Set{t: tab}
	for _, c := range cases {
		if got := set.Redact(c.in, FormLog); got != c.want {
			t.Errorf("%s: Redact = %q, want %q", c.name, got, c.want)
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			once := set.Redact(c.in, form)
			if strings.Contains(once, c.secret) {
				t.Errorf("%s form %d: the secret survives: %q", c.name, form, once)
			}
			if twice := set.Redact(once, form); twice != once {
				t.Errorf("%s form %d: Redact is not idempotent: %q then %q", c.name, form, once, twice)
			}
		}
	}
}

// TestReplacementTokensAreStable checks the reason Redact is idempotent: the
// token of every pattern, in both forms, is not a secret in any context that
// makes a value one (assignment, quoted member, default of a reference, bearer
// header, URL userinfo, key word before a blank).
func TestReplacementTokensAreStable(t *testing.T) {
	t.Parallel()

	contexts := []struct{ pre, post string }{
		{"", ""},
		{j("pass", "word="), ""},
		{j("pass", "word="), "tail"},
		{j(`{"client_`, `secret": "`), `"}`},
		{j("pass", "word=${DB_PASSWORD:-"), "}"},
		{j("Authorization: Bea", "rer "), ""},
		{"https://deploy:", "@git.example.com/x.git"},
		{"hmac ", " tail"},
	}
	for _, p := range Patterns() {
		cases := keyless(p.ID)
		if len(cases) == 0 {
			t.Errorf("pattern %s: no positive case without a key name", p.ID)
			continue
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			token := replacement(form, p.ID, cases[0].span)
			for _, c := range contexts {
				in := c.pre + token + c.post
				if got := Default().Redact(in, form); got != in {
					t.Errorf("pattern %s form %d: Redact(%q) = %q, want it unchanged", p.ID, form, in, got)
				}
			}
		}
	}
}

// TestRedactDefaultOfReference pins the display form of ${VAR:-default}: the
// default is replaced, a second pass changes nothing, and text that only
// resembles a display token after ${VAR:- is still replaced.
func TestRedactDefaultOfReference(t *testing.T) {
	t.Parallel()

	in := j("pass", "word=", "${DB_PASSWORD:-", "Zq7mWp2xLk9v", "}")
	once := Default().Redact(in, FormDisplay)
	if want := j("pass", "word=", "${DB_PASSWORD:-", "[REDACTED:password_pair len=12 sha256:cd3ee48d]", "}"); once != want {
		t.Fatalf("Redact = %q, want %q", once, want)
	}
	if twice := Default().Redact(once, FormDisplay); twice != once {
		t.Errorf("second pass = %q, want %q", twice, once)
	}
	for _, tail := range []string{
		"[REDACTED:password_pair len=12 sha256:cd3ee48d] Zq7mWp2xLk9v}", // no closing brace after the token
		"[REDACTED:password_pair Zq7mWp2xLk9v]}",                        // not the display form
		"[REDACTED:password_pair",                                       // an open token
	} {
		text := j("pass", "word=", "${DB_PASSWORD:-", tail)
		if out := Default().Redact(text, FormDisplay); strings.Contains(out, "${DB_PASSWORD") {
			t.Errorf("Redact(%q) = %q: the unclosed reference was not replaced", text, out)
		}
	}
}

// TestApplySpans checks that apply replaces every byte of every span whatever
// the order, overlap or bounds of the spans: a broken ordering contract of
// collect must never panic or leave a byte of a span.
func TestApplySpans(t *testing.T) {
	t.Parallel()

	const text = "0123456789"
	cases := []struct {
		name string
		ms   []Match
		want string
	}{
		{"none", nil, text},
		{"nested", []Match{{"A", 0, 8}, {"B", 2, 5}}, "[REDACTED:A]89"},
		{"partial overlap", []Match{{"A", 0, 5}, {"B", 3, 8}}, "[REDACTED:A]89"},
		{"unsorted", []Match{{"B", 6, 8}, {"A", 0, 3}}, "[REDACTED:A]345[REDACTED:B]89"},
		{"adjacent", []Match{{"A", 0, 3}, {"B", 3, 5}}, "[REDACTED:A][REDACTED:B]56789"},
		{"same start", []Match{{"B", 2, 4}, {"A", 2, 6}}, "01[REDACTED:B]6789"},
		{"end past the text", []Match{{"A", 7, 99}}, "0123456[REDACTED:A]"},
		{"negative start", []Match{{"A", -3, 2}}, "[REDACTED:A]23456789"},
		{"inverted", []Match{{"A", 6, 4}}, "0123[REDACTED:A]6789"},
		{"empty span", []Match{{"A", 5, 5}}, "01234[REDACTED:A]56789"},
		{"wholly past the text", []Match{{"A", 20, 30}}, "0123456789[REDACTED:A]"},
	}
	for _, c := range cases {
		out, tokens := apply(text, c.ms, FormLog)
		if out != c.want {
			t.Errorf("%s: apply = %q, want %q", c.name, out, c.want)
		}
		for _, tk := range tokens {
			if !strings.HasPrefix(out[tk[0]:tk[1]], "[REDACTED:") || !strings.HasSuffix(out[tk[0]:tk[1]], "]") {
				t.Errorf("%s: token range %v is %q", c.name, tk, out[tk[0]:tk[1]])
			}
		}
	}
}

// TestRedactInvalidTableFailsClosed injects a table that does not compile:
// Redact must replace the whole text.
func TestRedactInvalidTableFailsClosed(t *testing.T) {
	t.Parallel()

	tab, err := compileTable([]Pattern{{ID: "broken", Expr: `(?P<s>[`}}, placeholderExprs())
	if err == nil {
		t.Fatal("compileTable accepted an invalid table")
	}
	want := "[REDACTED:" + InvalidTable + "]"
	for _, in := range []string{"plain text", ""} {
		if got := (&Set{t: tab, err: err}).Redact(in, FormLog); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (&Set{err: errors.New("injected")}).Redact("plain", FormLog); got != want {
		t.Errorf("Redact on a nil table = %q, want %q", got, want)
	}
	var none *Set
	if got := none.Redact("plain", FormLog); got != want {
		t.Errorf("Redact on a nil set = %q, want %q", got, want)
	}
	if got := none.Detect("plain", ""); len(got) != 1 || got[0].Pattern != InvalidTable {
		t.Errorf("Detect on a nil set = %+v, want one %s match", got, InvalidTable)
	}
}
