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

// TestWindowStartIsNoContext: the start of a window is neither the start of the
// text nor a word boundary. A token right after a character that forbids it is
// no finding when a window starts between the two, exactly as in a scan without
// windows.
func TestWindowStartIsNoContext(t *testing.T) {
	t.Parallel()

	tab, err := builtin()
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"start of text, ^":   j("AK", "IA", "Q3EGW7RTXZK4P2MN"),
		"word boundary, \\b": "https://deploy:" + "Zq7mWp2xLk9v" + "@git.example.com/x.git",
	} {
		for _, window := range []int{1, 2} {
			lo := window * (scanWindow - scanOverlap)
			text := strings.Repeat(" ", lo-1) + "_" + token + strings.Repeat(" ", scanOverlap)
			if name == "start of text, ^" {
				text = strings.Replace(text, "_", "x", 1)
			}
			// A search that forgets where the last one ended starts at the window.
			if len(tab.findIn(text, lo, len(text), 0, false, make([]int, len(tab.patterns)))) == 0 {
				t.Fatalf("%s: a search from the window start finds nothing; the case is vacuous", name)
			}
			if got := Detect(text, ""); len(got) != 0 {
				t.Errorf("%s, window %d: Detect = %s, want none", name, window+1, formatSpans(got))
			}
			if out := Default().Redact(text, FormLog); out != text {
				t.Errorf("%s, window %d: Redact changes the text", name, window+1)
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

// TestDigestWordReplaced: a run after a digest word (sha256:, git@) is a digest position only
// while the word stays in the output. When the word is itself in a replaced span, the run is
// replaced in the same pass, so that a second redaction finds nothing new.
func TestDigestWordReplaced(t *testing.T) {
	t.Parallel()

	run := strings.Repeat("0cdef0123456789ab", 2) + "cde" // no digest length
	long := "456789ab123456789abcdef0123"
	for name, c := range map[string]struct {
		text string
		want int
	}{
		"word intact":              {"image@sha256:" + run, 0},
		"word after a span":        {"https://u:" + long + "@h/sha256:" + run, 1},
		"word ends a longer run":   {"image@" + long + "sha256:" + run, 2},
		"word is a URL password":   {"https://u:sha256@" + run, 2},
		"word ends a token":        {j("gh", "p_") + long + "git:" + run + " end", 2},
		"each run ends in a word":  {long + "sha256:" + long + "commit:" + long + "sha512@" + run, 4},
		"the run holds a token":    {long + "sha256:" + long + "/" + j("gh", "p_") + long + "/a", 2},
		"digest after a long word": {long + "sha256:" + strings.Repeat("0123456789abcdef", 4), 1},
	} {
		for _, form := range []Form{FormLog, FormDisplay} {
			out := Default().Redact(c.text, form)
			if n := strings.Count(out, "[REDACTED:"); n != c.want {
				t.Errorf("%s, form %d: %d spans replaced, want %d: %q", name, form, n, c.want, out)
			}
			if again := Default().Redact(out, form); again != out {
				t.Errorf("%s, form %d: a second redaction changes %q to %q", name, form, out, again)
			}
		}
	}
}

// TestMarkerIsNoUserinfo: the colon inside a redaction marker is not the separator of a user
// name and a password in a URL. A password after a marker is still found, and a marker with an
// unknown pattern name hides nothing.
func TestMarkerIsNoUserinfo(t *testing.T) {
	t.Parallel()

	token := j("gh", "p_") + "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	for name, c := range map[string]struct{ text, want string }{
		"token inside the user":  {"https://a." + token + "!b@h/", "https://a.[REDACTED:github_token]!b@h/"},
		"token, then password":   {"https://a." + token + ":pw@h/", "https://a.[REDACTED:github_token]:[REDACTED:basic_auth_url]@h/"},
		"marker as user":         {"https://[REDACTED:github_token]@h/", "https://[REDACTED:github_token]@h/"},
		"marker, then password":  {"https://[REDACTED:github_token]:pw@h/", "https://[REDACTED:github_token]:[REDACTED:basic_auth_url]@h/"},
		"markers, then password": {"https://[REDACTED:jwt]a[REDACTED:npm_token]b:pw@h/", "https://[REDACTED:jwt]a[REDACTED:npm_token]b:[REDACTED:basic_auth_url]@h/"},
		"marker in a password":   {"https://u:pw[REDACTED:jwt]:x@h/", "https://u:[REDACTED:basic_auth_url]@h/"},
		"unknown pattern name":   {"https://u[REDACTED:pw]@h/", "https://u[REDACTED:[REDACTED:basic_auth_url]@h/"},
	} {
		out := Default().Redact(c.text, FormLog)
		if out != c.want {
			t.Errorf("%s: Redact(%q) = %q, want %q", name, c.text, out, c.want)
		}
		if again := Default().Redact(out, FormLog); name != "unknown pattern name" && again != out {
			t.Errorf("%s: a second redaction changes %q to %q", name, out, again)
		}
	}
}

// TestKeyBeforeMarker: the key name of a redacted assignment is kept by a second redaction,
// also when it is long enough for the unkeyed pattern: with its value replaced, "KEY=" is not a
// padded random run. Before other text that only resembles a marker, the run is replaced.
func TestKeyBeforeMarker(t *testing.T) {
	t.Parallel()

	key := "ACME_PAYMENTS_PRODUCTION_SERVICE_DEPLOY_TOKEN"
	token := j("gh", "p_") + "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"
	for _, form := range []Form{FormLog, FormDisplay} {
		out := Default().Redact(key+"="+token, form)
		if want := key + "=" + replacement(form, "github_token", token); out != want {
			t.Errorf("form %d: Redact = %q, want %q", form, out, want)
		}
		if again := Default().Redact(out, form); again != out {
			t.Errorf("form %d: a second redaction changes %q to %q", form, out, again)
		}
	}
	run := "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X="
	for _, after := range []string{"", "[x]", "[REDACTED:none]", "[REDACTED:jwt", "[REDACTED:jwt len=9]"} {
		if out := Default().Redact(run+after, FormLog); strings.Contains(out, run) {
			t.Errorf("the run before %q is not replaced", after)
		}
	}
}

// TestJWTAfterOtherSegment: a token whose header follows another dot-separated segment is found:
// the rejected match that starts at that segment does not use up the header.
func TestJWTAfterOtherSegment(t *testing.T) {
	t.Parallel()

	other := j("eyJ", "hIjoieHkifQ.")
	token := j("eyJ", "hbGciOiJ4In0.") + other + "c2ln"
	for _, pre := range []string{"", other, other + other, other + other + other} {
		want := []Match{{Pattern: "jwt", Start: len(pre), End: len(pre + token)}}
		if got := Detect(pre+token, ""); !slices.Equal(got, want) {
			t.Errorf("%d segments before the token: Detect = %s, want %s", strings.Count(pre, "."), formatSpans(got), formatSpans(want))
		}
		if out := Default().Redact(pre+token, FormLog); out != pre+"[REDACTED:jwt]" {
			t.Errorf("%d segments before the token: Redact = %q", strings.Count(pre, "."), out)
		}
	}
	if got := Detect(other+other+other+other, ""); len(got) != 0 {
		t.Errorf("segments without a header: Detect = %s, want none", formatSpans(got))
	}
}
