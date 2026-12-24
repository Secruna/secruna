// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// randomText returns up to n random words of letters, digits, punctuation and
// characters of two to four bytes, joined by random separators. The seed is
// fixed by the caller.
func randomText(r *rand.Rand, n int) string {
	letters := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" +
		"\"'`\\/._-+=:@#%$&|<>(){}[]*?!~^\u00e9\u00df\u0436\u2026\u65e5\U0001f600")
	seps := []string{" ", "\n", "\r\n", "\t", ", ", ": ", " = ", "; "}
	var b strings.Builder
	for i := range r.IntN(n + 1) {
		if i > 0 {
			b.WriteString(seps[r.IntN(len(seps))])
		}
		for range 1 + r.IntN(10) {
			b.WriteRune(letters[r.IntN(len(letters))])
		}
	}
	return b.String()
}

// sameLine are the separators between the random text and an embedded
// secret: none starts a new line.
var sameLine = []string{" ", "\t", ", ", "; ", " | "} //nolint:gochecknoglobals // read-only test table

// survives reports whether a substring of secret of 8 or more characters (the
// whole secret when it is shorter) occurs in out.
func survives(secret, out string) bool {
	if len(secret) < 8 {
		return strings.Contains(out, secret)
	}
	for i := 0; i+8 <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+8]) {
			return true
		}
	}
	return false
}

// TestRedactProperty is acceptance criterion 5 (S-R1). It embeds every
// positive case of every pattern, both profiles, in random surrounding text of
// up to about 600 bytes, on the same line as that text, so that the secret
// often straddles the 512-byte truncation limit. For both forms, no 8-character substring of a span that
// Redact replaces survives the redacted output or its truncation to 512
// bytes; the truncation is a prefix of the output, at most 512 bytes long,
// valid UTF-8 and never ends inside a replacement token; and Redact is
// idempotent.
func TestRedactProperty(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(16, 2026)) //nolint:gosec // G404: deterministic test input, not a secret
	const (
		rounds = 40
		limit  = 512
	)
	set := Default()
	cut := 0
	for _, p := range Patterns() {
		cases := keyless(p.ID)
		if len(cases) == 0 {
			t.Errorf("pattern %s: no positive case without a key name", p.ID)
			continue
		}
		for i, c := range cases {
			for round := range rounds {
				before, after := randomText(r, 1+r.IntN(90)), randomText(r, 6)
				if before == "" {
					before = "x"
				}
				lead, trail := sameLine[r.IntN(len(sameLine))], sameLine[r.IntN(len(sameLine))]
				in := before + lead + c.pre + c.span + c.post + trail + after
				off := len(before) + len(lead) + len(c.pre)
				ms := redactSpans(in)
				covered := false
				for _, m := range ms {
					if m.Start <= off && m.End >= off+len(c.span) {
						covered = true
					}
				}
				if !covered {
					t.Fatalf("pattern %s case %d round %d: the embedded secret is not replaced", p.ID, i, round)
				}
				for _, form := range []Form{FormLog, FormDisplay} {
					out, tokens := set.redact(in, "", form)
					short := set.RedactLimit(in, form, limit)
					if len(short) < len(out) {
						cut++
					}
					switch {
					case len(short) > limit || !strings.HasPrefix(out, short) || !utf8.ValidString(short):
						t.Fatalf("pattern %s case %d round %d form %d: bad truncation", p.ID, i, round, form)
					case slices.ContainsFunc(tokens, func(tk [2]int) bool { return tk[0] < len(short) && len(short) < tk[1] }):
						t.Fatalf("pattern %s case %d round %d form %d: truncation cut inside a token", p.ID, i, round, form)
					}
					for k, m := range ms {
						if survives(in[m.Start:m.End], out) || survives(in[m.Start:m.End], short) {
							t.Fatalf("pattern %s case %d round %d form %d: part of span %d (%s) survives", p.ID, i, round, form, k, m.Pattern)
						}
					}
					if again := set.Redact(out, form); again != out {
						t.Fatalf("pattern %s case %d round %d form %d: Redact is not idempotent", p.ID, i, round, form)
					}
				}
			}
		}
	}
	if cut == 0 {
		t.Error("no case was truncated; the truncation property would be vacuous")
	}
	t.Logf("%d truncated outputs checked", cut)
}

// TestTruncateNeverInsideToken checks the truncation rule of §8.4 at every
// limit around a token: the result never ends inside the token and never
// exceeds the limit.
func TestTruncateNeverInsideToken(t *testing.T) {
	t.Parallel()

	in := "\u00e9t\u00e9 " + j("DB_PASS", "WORD=", "Zq7mWp2xLk") + " tail"
	for _, form := range []Form{FormLog, FormDisplay} {
		out := Default().Redact(in, form)
		start := strings.Index(out, "[REDACTED:")
		end := start + strings.Index(out[start:], "]") + 1
		for limit := 0; limit <= len(out)+1; limit++ {
			// The longest prefix within the limit that ends on a rune
			// boundary and not inside the token.
			n := min(limit, len(out))
			for n > 0 && n < len(out) && !utf8.RuneStart(out[n]) {
				n--
			}
			if n > start && n < end {
				n = start
			}
			if got := Default().RedactLimit(in, form, limit); got != out[:n] {
				t.Errorf("form %d limit %d: got %q, want %q", form, limit, got, out[:n])
			}
		}
	}
	if got := Default().RedactLimit(in, FormLog, -1); got != "" {
		t.Errorf("a negative limit must give the empty string, got %q", got)
	}
}
