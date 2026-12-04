// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// maxFuzzInput bounds the value and key name of one fuzz input, in bytes.
const maxFuzzInput = 64 << 10

// FuzzDetectRedact checks, for any value and key name, that Detect does not
// panic and returns named, sorted, non-overlapping spans inside the value, and
// that a detected span never survives redaction (S-R1, NFR-1.3):
//
//   - Redact(value) replaces every span of Detect(value, "") with a redaction
//     marker and leaves the rest unchanged;
//   - when the key name is not empty, Redact(key + "=" + value), the keyed
//     redaction form that doc.go names, covers every byte of every span of
//     Detect(value, key), including spans found only because of the key name.
//
// The seeds are the conformance vectors, every case of the pattern table
// tests and the key-name cases of TestNoEntropyOnlyDetection.
func FuzzDetectRedact(f *testing.F) {
	for _, v := range loadVectors(f, "vectors.jsonl") {
		f.Add(v.value(), "")
	}
	fams := families()
	for _, id := range slices.Sorted(maps.Keys(fams)) {
		for _, c := range fams[id].pos {
			f.Add(c.pre+c.span+c.post, c.key)
		}
		for _, c := range fams[id].neg {
			f.Add(c.value, c.key)
		}
	}
	for _, c := range keyNameCases() {
		f.Add(c.value, c.key)
	}
	f.Fuzz(func(t *testing.T, value, key string) {
		if len(value)+len(key) > maxFuzzInput {
			return
		}
		if err := checkSpans(len(value), Detect(value, key)); err != nil {
			t.Fatalf("Detect with a key name: %v", err)
		}
		spans := redactSpans(value)
		if err := checkRedaction(value, spans, Default().Redact(value, FormLog), FormLog); err != nil {
			t.Fatalf("Redact: %v", err)
		}
		if err := checkCovered(Detect(value, ""), spans); err != nil {
			t.Fatalf("Redact: %v", err)
		}
		if err := checkKeyedRedaction(value, key, Detect(value, key), logRedact); err != nil {
			t.Fatalf("keyed redaction: %v", err)
		}
	})
}

// checkCovered returns an error unless every span of detected lies inside a
// span of redacted (S-R1: a span that Detect reports is a span that Redact
// replaces).
func checkCovered(detected, redacted []Match) error {
	for i, d := range detected {
		if !slices.ContainsFunc(redacted, func(r Match) bool { return r.Start <= d.Start && d.End <= r.End }) {
			return fmt.Errorf("detected span %d (%s) is not replaced", i, d.Pattern)
		}
	}
	return nil
}

// FuzzRedact checks, for any text, form and limit, that redaction does not
// panic, that the truncated output is never longer than the limit, is a
// prefix of the untruncated output, ends on a UTF-8 boundary for valid input
// and never ends inside a replacement token, and that no span Redact replaces
// survives in either output (§8.4).
func FuzzRedact(f *testing.F) {
	for _, v := range loadVectors(f, "vectors.jsonl") {
		f.Add(v.value(), false, uint16(512))
		f.Add(v.value(), true, uint16(7))
	}
	f.Add("x "+j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx")+" \u00e9\u00e9", true, uint16(20))
	f.Add(`{"a": "b"}`, false, uint16(0))
	f.Fuzz(func(t *testing.T, text string, display bool, limit uint16) {
		if len(text) > maxFuzzInput {
			return
		}
		form := FormLog
		if display {
			form = FormDisplay
		}
		set := Default()
		full := set.Redact(text, form)
		out := set.RedactLimit(text, form, int(limit))
		switch {
		case len(out) > int(limit):
			t.Fatalf("output of %d bytes exceeds the limit %d", len(out), limit)
		case !strings.HasPrefix(full, out):
			t.Fatal("the truncated output is not a prefix of the redacted output")
		case utf8.ValidString(text) && !utf8.ValidString(out):
			t.Fatal("truncation cut a UTF-8 sequence")
		}
		if open := strings.LastIndex(out, "[REDACTED:"); open >= 0 && !strings.Contains(out[open:], "]") &&
			strings.Count(full, "[REDACTED:") > strings.Count(text, "[REDACTED:") {
			t.Fatal("truncation cut inside a replacement token")
		}
		spans := redactSpans(text)
		if err := checkRedaction(text, spans, full, form); err != nil {
			t.Fatalf("Redact: %v", err)
		}
	})
}

// checkKeyedRedaction returns an error unless redact, applied to the keyed
// form key + "=" + value in the log form, is exact for the spans Redact
// replaces on that form (checkRedaction), and the spans Detect reports on that
// form cover every byte of every span in keyed, the spans of
// Detect(value, key) shifted past the prefix. So a span found only because of
// the key name cannot survive the keyed redaction. An empty key name has no
// keyed form; FuzzDetectRedact checks it with Redact(value). No error carries
// text of the value or the key name.
func checkKeyedRedaction(value, key string, keyed []Match, redact func(string) string) error {
	if key == "" {
		return nil
	}
	prefix := key + "="
	text := prefix + value
	whole := Detect(text, "")
	if err := checkRedaction(text, redactSpans(text), redact(text), FormLog); err != nil {
		return err
	}
	if err := checkCovered(whole, redactSpans(text)); err != nil {
		return err
	}
	for i, m := range keyed {
		if !covered(whole, m.Start+len(prefix), m.End+len(prefix)) {
			return fmt.Errorf("match %d (%s): a span detected with the key name survives the keyed redaction", i, m.Pattern)
		}
	}
	return nil
}

// covered reports whether the sorted, non-overlapping spans ms cover every
// byte of [s, e).
func covered(ms []Match, s, e int) bool {
	for _, m := range ms {
		if m.End <= s {
			continue
		}
		if m.Start > s {
			return false
		}
		s = m.End
		if s >= e {
			return true
		}
	}
	return s >= e
}

// keyNameCase is a value that Detect flags only when a credential-like key
// name is passed, so that only the keyed redaction form can redact it.
type keyNameCase struct{ value, key string }

// keyNameCases returns values whose detection depends on the key name.
func keyNameCases() []keyNameCase {
	run := "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X"
	return []keyNameCase{
		{run, "signing_key"},
		{run, "password"},
		{run, "client_secret"},
	}
}

// TestKeyedRedaction checks that every value that Detect flags only because
// of its key name is detected, is not redacted by Redact(value) alone, and is
// redacted by the keyed form Redact(key + "=" + value).
func TestKeyedRedaction(t *testing.T) {
	t.Parallel()

	for i, c := range keyNameCases() {
		keyed := Detect(c.value, c.key)
		if len(keyed) == 0 {
			t.Errorf("case %d: Detect with key name %q found nothing", i, c.key)
			continue
		}
		if len(Detect(c.value, "")) != 0 {
			t.Errorf("case %d: Detect without a key name found a span; the case does not isolate key-name detection", i)
		}
		if err := checkKeyedRedaction(c.value, c.key, keyed, logRedact); err != nil {
			t.Errorf("case %d (key name %q): %v", i, c.key, err)
		}
	}
}

// TestKeyedRedactionNegativeControl is the test of the keyed property: a
// redactor that ignores the key name (it redacts the value alone, the defect
// this property guards against), a redactor that is off, and key-name spans that the keyed
// form does not cover must each fail checkKeyedRedaction.
func TestKeyedRedactionNegativeControl(t *testing.T) {
	t.Parallel()

	c := keyNameCases()[0]
	keyed := Detect(c.value, c.key)
	if len(keyed) == 0 {
		t.Fatal("Detect found no span in the control input")
	}
	prefix := c.key + "="
	redactors := map[string]func(string) string{
		"key name ignored": func(string) string { return prefix + logRedact(c.value) },
		"redactor off":     func(s string) string { return s },
	}
	for name, r := range redactors {
		if checkKeyedRedaction(c.value, c.key, keyed, r) == nil {
			t.Errorf("%s: the keyed property did not catch it", name)
		}
	}
	plain := "plain words only"
	if len(Detect(prefix+plain, "")) != 0 {
		t.Fatal("the uncovered-span control input is detected")
	}
	fake := []Match{{Pattern: "p", Start: 0, End: len(plain)}}
	if checkKeyedRedaction(plain, c.key, fake, logRedact) == nil {
		t.Error("uncovered key-name span: the keyed property did not catch it")
	}
	if !covered([]Match{{Start: 0, End: 2}, {Start: 2, End: 5}}, 1, 4) || covered([]Match{{Start: 0, End: 2}, {Start: 3, End: 5}}, 1, 4) {
		t.Error("covered: adjacent spans must cover, a gap must not")
	}
}

// TestFuzzPropertyNegativeControl is the test of the fuzz property: a
// redactor that returns its input, one that keeps the tail of a span, one that
// drops text around a span and a detector with bad spans must each fail the
// checks that FuzzDetectRedact runs, on a known secret.
func TestFuzzPropertyNegativeControl(t *testing.T) {
	t.Parallel()

	in := "before " + j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") + " after"
	ms := Detect(in, "")
	if len(ms) != 1 {
		t.Fatalf("Detect found %d spans in the control input, want 1", len(ms))
	}
	m := ms[0]
	if err := checkRedaction(in, ms, Default().Redact(in, FormLog), FormLog); err != nil {
		t.Fatalf("the real redactor fails the property: %v", err)
	}
	marker := replacement(FormLog, m.Pattern, in[m.Start:m.End])
	outs := map[string]string{
		"redactor off":             in,
		"marker, then span tail":   in[:m.Start] + marker + in[m.Start+4:],
		"span tail, then marker":   in[:m.Start] + in[m.Start+4:m.End] + marker + in[m.End:],
		"text after the span cut":  in[:m.Start] + marker,
		"text before the span cut": marker + in[m.End:],
		"wrong pattern in marker":  in[:m.Start] + "[REDACTED:other]" + in[m.End:],
	}
	for name, out := range outs {
		if checkRedaction(in, ms, out, FormLog) == nil {
			t.Errorf("%s: the property did not catch it", name)
		}
	}
	spans := map[string][]Match{
		"no pattern name":   {{Start: m.Start, End: m.End}},
		"empty span":        {{Pattern: "p", Start: 3, End: 3}},
		"out of bounds":     {{Pattern: "p", Start: 0, End: len(in) + 1}},
		"overlapping spans": {{Pattern: "p", Start: 0, End: 5}, {Pattern: "p", Start: 4, End: 6}},
		"unsorted spans":    {{Pattern: "p", Start: 6, End: 8}, {Pattern: "p", Start: 0, End: 2}},
	}
	for name, bad := range spans {
		if checkSpans(len(in), bad) == nil {
			t.Errorf("%s: checkSpans did not catch it", name)
		}
	}
}
