// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

// corpus returns every line the package tests use: the positive and
// negative cases of every family and the rows of shapes.jsonl.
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
	fh, err := os.Open(filepath.Join("..", "..", "testdata", "conformance", "secrets", "shapes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		var r struct {
			Parts []string `json:"parts"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, j(r.Parts...))
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// TestRedactIdempotent checks Redact(Redact(x)) == Redact(x) in both forms for
// every corpus line. The display token holds spaces, so the case of a token
// inside ${VAR:-…} is the one a second pass must still read as a reference.
func TestRedactIdempotent(t *testing.T) {
	t.Parallel()

	lines := corpus(t)
	changed := 0
	for i, x := range lines {
		for _, form := range []Form{FormLog, FormDisplay} {
			once := Default().Redact(x, form)
			if once != x {
				changed++
			}
			if twice := Default().Redact(once, form); twice != once {
				t.Errorf("line %d form %d: Redact is not idempotent: %q then %q", i, form, once, twice)
			}
		}
	}
	if changed == 0 {
		t.Error("no corpus line was redacted; the idempotence check would be vacuous")
	}
	t.Logf("%d corpus lines, %d redacted, all idempotent in both forms", len(lines), changed)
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
