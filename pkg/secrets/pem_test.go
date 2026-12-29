// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestPEMEndsAtMatchingLine: a private-key block ends at the END line of its
// own type. An END line of another type does not end it, and without a
// matching line the block runs to the end of the input.
func TestPEMEndsAtMatchingLine(t *testing.T) {
	t.Parallel()

	begin := func(typ string) string { return j("-----BEGIN", " ", typ, "-----") }
	end := func(typ string) string { return j("-----END", " ", typ, "-----") }
	const (
		rsa, ec, pgp = "RSA PRIVATE KEY", "EC PRIVATE KEY", "PGP PRIVATE KEY BLOCK"
		body         = "\nMIIBOgIBAAJBAKj3\n"
	)
	for _, c := range []struct{ name, span, after string }{
		{"own type", begin(rsa) + body + end(rsa), "\nafter"},
		{"block suffix", begin(pgp) + body + end(pgp), "\nafter"},
		{"certificate END first", begin(rsa) + "\n" + end("CERTIFICATE") + body + end(rsa), "\nafter"},
		{"other key type END first", begin(rsa) + "\n" + end(ec) + body + end(rsa), "\nafter"},
		{"only another type", begin(rsa) + body + end(ec) + "\nafter", ""},
		{"END line cut off", begin(rsa) + body + strings.TrimSuffix(end(rsa), "-"), ""},
		{"interleaved blocks", begin(rsa) + "\n" + begin(ec) + body + end(rsa) + body + end(ec), "\nafter"},
		{"stray END shares dashes", begin(rsa) + body + end(rsa), strings.TrimPrefix(end(ec), "-----") + "\nafter"},
		{"END and BEGIN share dashes", begin(rsa) + body + end(rsa) + strings.TrimPrefix(begin(ec), "-----") + body + end(ec), "\nafter"},
	} {
		in := "before\n" + c.span + c.after
		want := []Match{{Pattern: "private_key_pem", Start: len("before\n"), End: len("before\n") + len(c.span)}}
		if got := Detect(in, ""); !slices.Equal(got, want) {
			t.Errorf("%s: Detect = %v, want %v", c.name, got, want)
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			if out := Default().Redact(in, form); strings.Contains(out, "MIIB") || !strings.HasSuffix(out, "]"+c.after) {
				t.Errorf("%s form %d: Redact = %q", c.name, form, out)
			}
		}
	}
	two := begin(rsa) + body + end(rsa) + "\nbetween\n" + begin(ec) + body + end(ec)
	if out, want := Default().Redact(two, FormLog), "[REDACTED:private_key_pem]\nbetween\n[REDACTED:private_key_pem]"; out != want {
		t.Errorf("two blocks: Redact = %q, want %q", out, want)
	}
}

// TestPEMSpansEqualDefinition compares every sequence of up to six BEGIN and
// END lines of two key types with the definition: each BEGIN line covers the
// text up to the first later END line of its type, or up to the end of the
// input, and overlapping blocks merge.
func TestPEMSpansEqualDefinition(t *testing.T) {
	t.Parallel()

	types := []string{"RSA PRIVATE KEY", "EC PRIVATE KEY"}
	set := tableOf(t, "private_key_pem")
	for n, total := 1, 4; n <= 6; n, total = n+1, total*4 {
		for code := range total {
			var b strings.Builder
			type begin struct {
				off int
				typ string
			}
			var begins []begin
			for c, i := code, 0; i < n; c, i = c/4, i+1 {
				typ := types[c%2]
				if c%4 < 2 {
					begins = append(begins, begin{b.Len(), typ})
					b.WriteString(j("-----BEGIN", " ", typ, "-----\n"))
				} else {
					b.WriteString(j("-----END", " ", typ, "-----\n"))
				}
			}
			in := b.String()
			var want []Match
			for _, bg := range begins {
				stop, mark := len(in), j("-----END", " ", bg.typ, "-----")
				if i := strings.Index(in[bg.off:], mark); i >= 0 {
					stop = bg.off + i + len(mark)
				}
				if k := len(want); k > 0 && bg.off < want[k-1].End {
					want[k-1].End = max(want[k-1].End, stop)
				} else {
					want = append(want, Match{Pattern: "private_key_pem", Start: bg.off, End: stop})
				}
			}
			if got := set.Detect(in, ""); !slices.Equal(got, want) {
				t.Fatalf("Detect(%q) = %v, want %v", in, got, want)
			}
		}
	}
}

// TestManyPEMHeaders: BEGIN lines without an END line do not make the scan
// quadratic. The count of filter calls stands in for the time: the first
// header covers the rest of the input, so it is the only one examined.
func TestManyPEMHeaders(t *testing.T) {
	t.Parallel()

	tab := *tableOf(t, "private_key_pem").t
	calls := 0
	extend := tab.patterns[0].filters[0]
	tab.patterns[0].filters = []filter{func(text string, s, e int) (int, int, bool) {
		calls++
		return extend(text, s, e)
	}}
	var b strings.Builder
	for i := 0; b.Len() <= 2*scanWindow; i++ { // each header with its own key type
		b.WriteString(j("-----BEGIN", fmt.Sprintf(" K%d", i), " PRIVATE KEY-----\n"))
	}
	in := b.String()
	got := merge(&tab, tab.find(in, 0, false))
	if len(got) != 1 || got[0].Start != 0 || got[0].End != len(in) {
		t.Fatalf("find returned %d spans, want one over the whole input", len(got))
	}
	if calls != 1 {
		t.Errorf("the PEM filter ran %d times, want 1", calls)
	}
}
