// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"slices"
	"strings"
	"testing"
)

// TestSpoofedDisplayTokenIsRedacted: text after ${VAR:- that
// only looks like a display token (an unknown pattern name, a prefix for a
// pattern without a public prefix, a length of eight or more digits) is
// checked as a literal, so the span is replaced in both forms and nothing in
// the pattern-name slot survives. A genuine token still reads as a reference.
func TestSpoofedDisplayTokenIsRedacted(t *testing.T) {
	t.Parallel()

	cases := []struct{ in, hidden string }{
		{j("pass", "word=${X:-[REDACTED:hunter2hunter2 len=1 sha256:00000000]}"), "hunter2hunter2"},
		{j("pass", "word=${X:-[REDACTED:custom:Zq7mWp2xLk9v len=1 sha256:00000000]}"), "Zq7mWp2xLk9v"},
		// A bare unknown name.
		{j("pass", "word=${X:-[REDACTED:Zq7mWp2xLk9v len=1 sha256:00000000]}"), "Zq7mWp2xLk9v"},
		// A name longer than any table ID and an unbounded length.
		{j("pass", "word=${X:-[REDACTED:"+strings.Repeat("Zq7mWp2x", 12)+" len=1 sha256:00000000]}"), "Zq7mWp2x"},
		{j("pass", "word=${X:-[REDACTED:password_pair len=1234567890123 sha256:00000000]}"), "${X:-"},
		{j("pass", "word=${X:-[REDACTED:password_pair len=48151623 sha256:00000000]}"), "${X:-"},
		{j("pass", "word=${X:-[REDACTED:password_pair Zq7m… len=12 sha256:00000000]}"), "${X:-"},
		{j("pass", "word=${X:-[REDACTED:github_token len=12 sha256:00000000]}"), "${X:-"},
	}
	for _, c := range cases {
		for _, form := range []Form{FormLog, FormDisplay} {
			if out := Default().Redact(c.in, form); strings.Contains(out, c.hidden) || strings.Contains(out, "${X:-") {
				t.Errorf("form %d: Redact(%q) = %q keeps %q", form, c.in, out, c.hidden)
			}
		}
	}
	genuine := j("pass", "word=${X:-[REDACTED:password_pair len=12 sha256:cd3ee48d]}")
	if out := Default().Redact(genuine, FormDisplay); out != genuine {
		t.Errorf("a genuine display token was redacted again: %q", out)
	}
}

// TestWindowedScanEqualsUnwindowed: a match whose leading context
// lies before the next window and that cannot complete inside its own window
// is still found, so the windowed scan equals a scan without windows.
func TestWindowedScanEqualsUnwindowed(t *testing.T) {
	t.Parallel()

	tok := j("Zq7mWp2xLk9v", "Bn4cHs6tYu3o") // 24 characters
	step := scanWindow - scanOverlap
	bearer := j("Authorization: Bea", "rer")
	pad := strings.Repeat("a ", (step-len(bearer)-5000)/2)
	ws := strings.Repeat(" ", scanWindow-10-len(pad)-len(bearer))
	cases := map[string]string{
		"bearer": pad + bearer + ws + tok + " tail",
		"password with spaces after =": pad + j("pass", "word=") + strings.Repeat(" ", scanWindow-10-len(pad)-len("password=")) +
			tok + " tail",
	}
	tab, err := builtin()
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range cases {
		if len(in) <= scanWindow {
			t.Fatalf("%s: input of %d bytes does not need windows", name, len(in))
		}
		ref := merge(tab, tab.findIn(in, 0, len(in), 0, false, make([]int, len(tab.patterns))))
		if len(ref) == 0 {
			t.Fatalf("%s: the scan without windows finds nothing; the case is vacuous", name)
		}
		got := Detect(in, "")
		if !slices.Equal(ref, got) {
			t.Errorf("%s: Detect = %v, want %v as a scan without windows", name, got, ref)
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			if out := Default().Redact(in, form); strings.Contains(out, tok) {
				t.Errorf("%s form %d: the token survives Redact", name, form)
			}
		}
	}
}

// TestRedactJSONMemberNamesAndNumbers: a secret
// used as a member name and a number held by a credential key are replaced,
// as Redact replaces them in the raw text; a member name without a secret is
// kept; a nil set replaces every member name; colliding names give the same
// output on every run.
func TestRedactJSONMemberNamesAndNumbers(t *testing.T) {
	t.Parallel()

	gl := j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")
	gl2 := j("gl", "pat-", "Zq7mWp2xLk9vBn4cHs6t")
	doc := j(`{"`, gl, `": true, "pass`, `word": 12345678901234567890, "count": 12345678901234567890, "ok": false}`)
	want := j(`{"[REDACTED:gitlab_token]":true,"count":12345678901234567890,"ok":false,"pass`,
		`word":"[REDACTED:password_pair]"}`)
	got, err := Default().RedactJSON(doc, FormLog)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("RedactJSON = %s\nwant %s", got, want)
	}
	for _, form := range []Form{FormLog, FormDisplay} {
		out, err := Default().RedactJSON(doc, form)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, gl) || strings.Contains(out, `word":1234`) {
			t.Errorf("form %d: a secret survives: %s", form, out)
		}
	}

	var none *Set
	out, _ := none.RedactJSON(`{"alpha": "plain", "beta": 1}`, FormLog)
	if strings.Contains(out, "alpha") || strings.Contains(out, "beta") || strings.Contains(out, "plain") {
		t.Errorf("RedactJSON on a nil set kept a member name or value: %s", out)
	}

	collide := j(`{"`, gl, `": 1, "`, gl2, `": 2}`)
	first, err := Default().RedactJSON(collide, FormLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(first, gl) || strings.Contains(first, gl2) {
		t.Errorf("a member name survives: %s", first)
	}
	for range 50 {
		if again, _ := Default().RedactJSON(collide, FormLog); again != first {
			t.Fatalf("RedactJSON depends on map order: %s then %s", first, again)
		}
	}
	if n := strings.Count(first, "[REDACTED:gitlab_token]"); n != 2 {
		t.Errorf("colliding member names: %d kept, want 2: %s", n, first)
	}
}
