// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"maps"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

// The oracle retains the original whole-suffix search and group-end resume.
// A rejected jwt match resumes at its second segment instead.
// With overlap it also includes assignment contexts extending past an earlier
// raw match, as keyed redaction requires, without the window/literal optimizations.
func originalFind(tab *table, text string, from int, keyed, overlap bool) []span {
	if overlap {
		return originalOverlap(tab, text, from, keyed, originalFind(tab, text, from, keyed, false))
	}
	return originalScan(tab, text, from, keyed, false)
}

// originalOverlap is originalFind with overlap for a caller that already has found, the result
// without overlap: the scan of a long text is the expensive part and is not repeated.
func originalOverlap(tab *table, text string, from int, keyed bool, found []span) []span {
	return slices.Concat(found, originalScan(tab, text, from, keyed, true))
}

func originalScan(tab *table, text string, from int, keyed, overlap bool) []span {
	var out []span
	for i, p := range tab.patterns {
		if (keyed || overlap) && len(p.KeyHints) == 0 {
			continue
		}
		lastEnd := 0
		for pos := 0; pos <= len(text); {
			loc := p.re.FindStringSubmatchIndex(text[pos:])
			if loc == nil {
				break
			}
			s, e := loc[2*p.group], loc[2*p.group+1]
			next := pos + loc[1]
			if s >= 0 {
				s, e = pos+s, pos+e
				next = e
				if !overlap || e > lastEnd {
					ns, ne, ok := p.accept(text, s, e)
					if !overlap && ok && ns < from && e > from && strings.Trim(text[ns:from], "=") == "" {
						ns, ne, ok = p.accept(text, from, e) // the key name ends in a separator
					}
					if ok && ns >= from {
						out = append(out, span{idx: i, start: ns, end: ne})
					} else if ok && e > from {
						next = s // the key name was taken for the secret
					}
					if !ok && p.ID == "jwt" {
						next = s + strings.Index(text[s:e], ".")
					}
				}
				lastEnd = max(lastEnd, e)
				if overlap {
					next = s
				}
			}
			if next <= pos {
				next = pos + 1
			}
			pos = next
		}
	}
	return out
}

func TestRequiredLiterals(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want []string
	}{
		{`a*`, nil},
		{`(alpha|beta)`, []string{"ALPHA", "BETA"}},
		{`(?i)key[0-9]+`, []string{"KEY"}},
		{`(?:foo)?bar`, []string{"BAR"}},
		{`(?:x|y*)`, nil},
		{`(?:ab){2,}`, []string{"AB"}},
	} {
		re, err := syntax.Parse(tc.expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := requiredLiterals(re); !reflect.DeepEqual(tc.want, got) {
			t.Errorf("required literals: want %#v, got %#v", tc.want, got)
		}
	}
}

// withoutPrefix returns spans moved back by the n bytes of the key prefix they were found behind.
func withoutPrefix(spans []span, n int) []span {
	out := slices.Clone(spans)
	for i := range out {
		out[i].start -= n
		out[i].end -= n
	}
	return out
}

func detectorEquivalent(t *testing.T, tab *table, text, key string) {
	t.Helper()
	unkeyed := originalFind(tab, text, 0, false, false)
	want, all := unkeyed, originalOverlap(tab, text, 0, false, unkeyed)
	if key != "" {
		prefix := key + "="
		keyed := originalFind(tab, prefix+text, len(prefix), true, false)
		want = slices.Concat(want, withoutPrefix(keyed, len(prefix)))
		all = slices.Concat(all, withoutPrefix(originalOverlap(tab, prefix+text, len(prefix), true, keyed), len(prefix)))
	}
	for _, detectOnly := range []bool{false, true} {
		keep := func(sp span) bool { return !detectOnly || tab.patterns[sp.idx].Profile != ProfileRedact }
		var filtered []span
		for _, sp := range want {
			if keep(sp) {
				filtered = append(filtered, sp)
			}
		}
		expected := merge(tab, filtered)
		actual := collect(tab, nil, text, key, keep)
		if !reflect.DeepEqual(expected, actual) {
			t.Fatalf("span/order equivalence: want %#v, got %#v", expected, actual)
		}
		if !detectOnly {
			expected = merge(tab, all)
			seen := map[string][]Match{text: expected} // the original detector is slow on long texts
			original := func(text string) []Match {
				ms, ok := seen[text]
				if !ok {
					all := originalFind(tab, text, 0, false, true)
					if key != "" {
						prefix := key + "="
						all = slices.Concat(all, withoutPrefix(originalFind(tab, prefix+text, len(prefix), true, true), len(prefix)))
					}
					ms = merge(tab, all)
					seen[text] = ms
				}
				return tab.afterDigestWords(text, ms)
			}
			if got := collectAssignments(tab, nil, text, key, keep); !reflect.DeepEqual(expected, got) {
				t.Fatalf("assignment spans: want %#v, got %#v", expected, got)
			}
			expected = settle(text, original)
			for _, form := range []Form{FormLog, FormDisplay} {
				var out strings.Builder
				last := 0
				for _, m := range expected {
					out.WriteString(text[last:m.Start])
					out.WriteString(replacement(form, m.Pattern, text[m.Start:m.End]))
					last = m.End
				}
				out.WriteString(text[last:])
				got, _ := (&Set{t: tab}).redact(text, key, form)
				if got != out.String() {
					t.Fatal("redaction differs from original detector")
				}
			}
		}
	}
}

func TestDetectorOptimizationEquivalent(t *testing.T) {
	tab, err := compileTable(append(Patterns(), Pattern{ID: "custom:boundary", Expr: `(?i)(?:^|[^a-z])(?P<s>acme_[a-z0-9]+)(?:$|[^a-z])`}), placeholderExprs())
	if err != nil {
		t.Fatal(err)
	}
	cases := families()
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		family := cases[name]
		t.Run(name, func(t *testing.T) {
			for _, p := range family.pos {
				detectorEquivalent(t, tab, p.pre+p.span+p.post, p.key)
			}
			for _, n := range family.neg {
				detectorEquivalent(t, tab, n.value, n.key)
			}
		})
	}
	for _, text := range []string{
		"acme_123 acme_456", "acme_Kſ123", "\xffacme_123", "", strings.Repeat("x", 2<<20),
		strings.Repeat("a ", scanWindow/2-3) + "acme_123 tail",
		"BEARER" + strings.Repeat(" ", scanWindow+1) + strings.Repeat("aB3c", 8),
		"acme_123 " + strings.Repeat(" ", scanWindow) + "acme_456",
	} {
		detectorEquivalent(t, tab, text, "api_Key")
	}
}

func FuzzDetectorEquivalent(f *testing.F) {
	for _, text := range []string{"acme_123", "api_Key=acme_123", "\xff", "bearer acme_123", "password=password =00000000"} {
		f.Add(text)
	}
	f.Add(j("-----BEGIN", " A PRIVATE KEY-----\n", "-----BEGIN", " PRIVATE KEY-----\n", "-----END", " A PRIVATE KEY-----\n", "-----END", " PRIVATE KEY-----"))
	tab, err := compileTable(append(Patterns(), Pattern{ID: "custom:fold", Expr: `(?i)(?P<s>acme_[ks]+)`}), placeholderExprs())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) { detectorEquivalent(t, tab, text, "token") })
}

func TestRequiredRun(t *testing.T) {
	for _, tc := range []struct {
		expr, text string
		want       bool
	}{
		{`(?P<s>[a-z]{32,})`, "short words", false},
		{`(?P<s>[a-z]{32,})`, strings.Repeat("x", 32), true},
		{`(?i)[a-z]{32,}`, strings.Repeat("ſ", 32), true},
		{`(?:[a-z]{32,})?end`, "end", true},
		{`(?:[a-z]{32,}|end)`, "end", true},
		{`[a-z]{32,}`, strings.Repeat("x", 16) + "é" + strings.Repeat("x", 16), false},
	} {
		re, err := syntax.Parse(tc.expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := requiredRun(re).possible(tc.text); got != tc.want {
			t.Errorf("run %s: got %v", tc.expr, got)
		}
	}
}
