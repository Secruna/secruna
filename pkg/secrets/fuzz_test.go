// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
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
//     Detect(value, key), including spans found only because of the key name;
//   - the redaction that takes the key name itself, as RedactJSON does for a
//     member value, replaces every span of Detect(value, key);
//   - redacting a redacted text again changes nothing and Detect finds nothing
//     in it, in both forms;
//   - a scan in small windows finds the spans of a scan without windows
//     (S-R5; the real window of 256 KiB is too slow to fuzz).
//
// The seeds are the conformance vectors, each without a key name and under a
// credential-like one, every case of the pattern table tests and the key-name
// cases of TestNoEntropyOnlyDetection.
func FuzzDetectRedact(f *testing.F) {
	values := fuzzVectorValues(f)
	for _, id := range slices.Sorted(maps.Keys(values)) {
		f.Add(values[id], "")
		f.Add(values[id], "password")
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
			t.Fatal(fuzzFailure("Detect with a key name", err, value, key))
		}
		spans := redactSpans(value)
		if err := checkRedaction(value, spans, Default().Redact(value, FormLog), FormLog); err != nil {
			t.Fatal(fuzzFailure("Redact", err, value, key))
		}
		if err := checkCovered(Detect(value, ""), spans); err != nil {
			t.Fatal(fuzzFailure("Redact", err, value, key))
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			redact := func(s string) string { return Default().Redact(s, form) }
			if err := checkKeyedRedaction(value, key, Detect(value, key), redact, form); err != nil {
				t.Fatal(fuzzFailure(fmt.Sprintf("keyed redaction, form %d", form), err, value, key))
			}
			if err := checkKeyNameRedaction(value, key, keyNameRedact(form), form); err != nil {
				t.Fatal(fuzzFailure(fmt.Sprintf("redaction with a key name, form %d", form), err, value, key))
			}
			if err := checkStable(redact(value), redact); err != nil {
				t.Fatal(fuzzFailure(fmt.Sprintf("second redaction, form %d", form), err, value, key))
			}
		}
		if err := checkWindows(value, (*table).findIn); err != nil {
			t.Fatal(fuzzFailure("windowed scan", err, value, key))
		}
	})
}

// keyNameRedact returns the redaction in form of a value held by a key name,
// as RedactJSON applies it to a member value.
func keyNameRedact(form Form) func(value, key string) string {
	return func(value, key string) string {
		out, _ := Default().redact(value, key, form)
		return out
	}
}

// checkKeyNameRedaction returns an error unless redact replaces in form exactly
// the spans of value under the key name key, and these cover every span that
// Detect(value, key) reports.
func checkKeyNameRedaction(value, key string, redact func(value, key string) string, form Form) error {
	spans := Default().redactMatches(value, key)
	if err := checkRedaction(value, spans, redact(value, key), form); err != nil {
		return err
	}
	return checkCovered(Detect(value, key), spans)
}

// checkStable returns an error unless redact leaves out, a redacted text,
// unchanged and Detect finds nothing in it.
func checkStable(out string, redact func(string) string) error {
	if redact(out) != out {
		return errors.New("Redact is not idempotent")
	}
	if ms := Detect(out, ""); len(ms) > 0 {
		return fmt.Errorf("Detect finds %s in the redacted text", formatSpans(ms))
	}
	return nil
}

// Window and overlap of checkWindows, small enough that a short input spans
// several windows.
const (
	fuzzWindow  = 32
	fuzzOverlap = 8
)

// checkWindows returns an error unless scan, called for successive small
// windows as find calls findIn for the real ones, gives the spans of one scan
// over the whole text (S-R5).
func checkWindows(text string, scan func(t *table, text string, lo, hi, from int, keyed bool, resume []int) []span) error {
	tab, err := builtin()
	if err != nil {
		return err
	}
	want := merge(tab, tab.findIn(text, 0, len(text), 0, false, make([]int, len(tab.patterns))))
	var found []span
	resume := make([]int, len(tab.patterns))
	for lo := 0; ; lo += fuzzWindow - fuzzOverlap {
		hi := min(lo+fuzzWindow, len(text))
		found = append(found, scan(tab, text, lo, hi, 0, false, resume)...)
		if hi == len(text) {
			break
		}
	}
	if got := merge(tab, found); !slices.Equal(got, want) {
		return fmt.Errorf("spans %s in windows, %s without", formatSpans(got), formatSpans(want))
	}
	return nil
}

// fuzzFailure returns the failure message of FuzzDetectRedact: the check and
// its error, then the key name and the value in %q form, the spans (pattern
// id and byte offsets) that Detect reports with and without the key name and
// that Redact replaces, for the value and for the keyed form, and the log-form
// redaction of both. Fuzz inputs are synthetic, so the message may carry them;
// it lets a CI failure be diagnosed from the log alone, without the corpus
// file the fuzzer writes on the CI machine.
func fuzzFailure(check string, err error, value, key string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %v\n", check, err)
	fmt.Fprintf(&b, "  key name: %q\n  value:    %q\n", key, value)
	fmt.Fprintf(&b, "  Detect(value, key): %s\n", formatSpans(Detect(value, key)))
	fmt.Fprintf(&b, "  Detect(value, \"\"):  %s\n", formatSpans(Detect(value, "")))
	fmt.Fprintf(&b, "  Redact spans of value: %s\n", formatSpans(redactSpans(value)))
	fmt.Fprintf(&b, "  Redact(value): %q", logRedact(value))
	if key != "" {
		text := key + "=" + value
		fmt.Fprintf(&b, "\n  keyed form: %q (value starts at offset %d)\n", text, len(key)+1)
		fmt.Fprintf(&b, "  Detect(keyed form, \"\"): %s\n", formatSpans(Detect(text, "")))
		fmt.Fprintf(&b, "  Redact spans of keyed form: %s\n", formatSpans(redactSpans(text)))
		fmt.Fprintf(&b, "  Redact(keyed form): %q", logRedact(text))
	}
	return b.String()
}

// formatSpans returns ms as "pattern[start,end)" items, or "none".
func formatSpans(ms []Match) string {
	if len(ms) == 0 {
		return "none"
	}
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = fmt.Sprintf("%s[%d,%d)", m.Pattern, m.Start, m.End)
	}
	return strings.Join(parts, " ")
}

// checkCovered returns an error unless every span of detected lies inside a
// span of redacted (S-R1: a span that Detect reports is a span that Redact
// replaces).
func checkCovered(detected, redacted []Match) error {
	for i, d := range detected {
		if !slices.ContainsFunc(redacted, func(r Match) bool { return r.Start <= d.Start && d.End <= r.End }) {
			return fmt.Errorf("detected span %d %s[%d,%d) is not replaced", i, d.Pattern, d.Start, d.End)
		}
	}
	return nil
}

// tokenBeforeAt matches a log-form token before an @ in a URL, which a second
// redaction reads as user:password.
var tokenBeforeAt = regexp.MustCompile(`://[^\s/?#@]*\[REDACTED:[a-z_]+\][^\s/?#@]*@`)

// FuzzRedact checks, for any text, form and limit, that redaction does not
// panic, that the truncated output is never longer than the limit, is a
// prefix of the untruncated output, ends on a UTF-8 boundary for valid input
// and never ends inside a replacement token, that no span Redact replaces
// survives in either output (§8.4), and that redacting the output again
// changes nothing, except in the open case of settle (tokenBeforeAt). The seeds are the conformance vectors and every positive
// case of the pattern table tests.
func FuzzRedact(f *testing.F) {
	values := fuzzVectorValues(f)
	for _, id := range slices.Sorted(maps.Keys(values)) {
		f.Add(values[id], false, uint16(512))
		f.Add(values[id], true, uint16(7))
	}
	fams := families()
	for _, id := range slices.Sorted(maps.Keys(fams)) {
		for _, c := range fams[id].pos {
			f.Add(c.pre+c.span+c.post, true, uint16(64))
		}
	}
	f.Add("x "+j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx")+" \u00e9\u00e9", true, uint16(20))
	f.Add(`{"a": "b"}`, false, uint16(0))
	f.Add(longKeyName+j("PASS", "WORD=", "Zq7mWp2xLk"), true, uint16(30))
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
		fail := func(err error) { t.Helper(); t.Fatal(fuzzRedactFailure(err, text, form, int(limit))) }
		switch {
		case len(out) > int(limit):
			fail(fmt.Errorf("output of %d bytes exceeds the limit", len(out)))
		case !strings.HasPrefix(full, out):
			fail(errors.New("the truncated output is not a prefix of the redacted output"))
		case utf8.ValidString(text) && !utf8.ValidString(out):
			fail(errors.New("truncation cut a UTF-8 sequence"))
		}
		if open := strings.LastIndex(out, "[REDACTED:"); open >= 0 && !strings.Contains(out[open:], "]") &&
			strings.Count(full, "[REDACTED:") > strings.Count(text, "[REDACTED:") {
			fail(errors.New("truncation cut inside a replacement token"))
		}
		spans := redactSpans(text)
		if err := checkRedaction(text, spans, full, form); err != nil {
			fail(err)
		}
		if again := set.Redact(full, form); again != full && !tokenBeforeAt.MatchString(full) {
			t.Fatalf("Redact is not idempotent:\n  text:   %q\n  first:  %q\n  second: %q", text, full, again)
		}
	})
}

// fuzzRedactFailure returns the failure message of FuzzRedact: the error, the
// form and the limit, then the text and both outputs in %q form and the spans
// (pattern id and byte offsets) that Redact replaces.
func fuzzRedactFailure(err error, text string, form Form, limit int) string {
	set := Default()
	return fmt.Sprintf("Redact: %v\n  form %d, limit %d\n  text: %q\n  Redact spans of text: %s\n  Redact(text): %q\n  RedactLimit(text): %q",
		err, form, limit, text, formatSpans(redactSpans(text)), set.Redact(text, form), set.RedactLimit(text, form, limit))
}

// checkKeyedRedaction returns an error unless redact, applied to the keyed
// form key + "=" + value in form, is exact for the spans Redact
// replaces on that form (checkRedaction), and the spans Detect reports on that
// form cover every byte of every span in keyed, the spans of
// Detect(value, key) shifted past the prefix. So a span found only because of
// the key name cannot survive the keyed redaction. An empty key name has no
// keyed form; FuzzDetectRedact checks it with Redact(value). No error carries
// text of the value or the key name.
func checkKeyedRedaction(value, key string, keyed []Match, redact func(string) string, form Form) error {
	if key == "" {
		return nil
	}
	prefix := key + "="
	text := prefix + value
	whole := Detect(text, "")
	if err := checkRedaction(text, redactSpans(text), redact(text), form); err != nil {
		return err
	}
	if err := checkCovered(whole, redactSpans(text)); err != nil {
		return err
	}
	for i, m := range keyed {
		if !covered(whole, m.Start+len(prefix), m.End+len(prefix)) {
			return fmt.Errorf("match %d %s[%d,%d) of the value: a span detected with the key name survives the keyed redaction", i, m.Pattern, m.Start, m.End)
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
// name is passed. alone tells that Redact(value) replaces it without the key
// name too, as a long random run (high_entropy_unkeyed).
type keyNameCase struct {
	value, key string
	alone      bool
}

// keyNameCases returns values whose detection depends on the key name.
func keyNameCases() []keyNameCase {
	run := run33()
	return []keyNameCase{
		{run, "signing_key", true},
		{run, "password", true},
		{run, "client_secret", true},
		{"Zq7mWp2xLk9v", "password", false},
		{"Zq7mWp2xLk9v", "client_secret", false},
	}
}

// TestKeyedRedaction checks that every value that Detect flags only because
// of its key name is redacted by the keyed form Redact(key + "=" + value), in
// both forms. Redact(value) alone replaces only the long random runs among
// them; it returns the others unchanged.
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
		for _, form := range []Form{FormLog, FormDisplay} {
			redact := func(s string) string { return Default().Redact(s, form) }
			if err := checkKeyedRedaction(c.value, c.key, keyed, redact, form); err != nil {
				t.Errorf("case %d form %d (key name %q): %v", i, form, c.key, err)
			}
			if alone := redact(c.value) != c.value; alone != c.alone {
				t.Errorf("case %d form %d: Redact without the key name replaces the value: %v, want %v", i, form, alone, c.alone)
			}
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
		if checkKeyedRedaction(c.value, c.key, keyed, r, FormLog) == nil {
			t.Errorf("%s: the keyed property did not catch it", name)
		}
	}
	plain := "plain words only"
	if len(Detect(prefix+plain, "")) != 0 {
		t.Fatal("the uncovered-span control input is detected")
	}
	fake := []Match{{Pattern: "p", Start: 0, End: len(plain)}}
	if checkKeyedRedaction(plain, c.key, fake, logRedact, FormLog) == nil {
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

// TestFuzzStabilityNegativeControl is the test of the remaining properties of
// FuzzDetectRedact: a redactor that ignores the key name, a second redaction
// that changes the text, a secret left in the redacted text, and a windowed
// scan that takes the window end for the end of input must each be caught.
func TestFuzzStabilityNegativeControl(t *testing.T) {
	t.Parallel()

	c := keyNameCases()[0]
	if err := checkKeyNameRedaction(c.value, c.key, keyNameRedact(FormLog), FormLog); err != nil {
		t.Errorf("the real redactor fails the key-name property: %v", err)
	}
	if checkKeyNameRedaction(c.value, c.key, func(value, _ string) string { return logRedact(value) }, FormLog) == nil {
		t.Error("key name ignored: the key-name property did not catch it")
	}

	secret := strings.Repeat("- ", fuzzWindow/2-4) + j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") + " after"
	if err := checkStable(logRedact(secret), logRedact); err != nil {
		t.Errorf("the real redactor is not stable: %v", err)
	}
	if checkStable("plain", func(s string) string { return s + "." }) == nil {
		t.Error("second redaction changes the text: checkStable did not catch it")
	}
	if checkStable(secret, func(s string) string { return s }) == nil {
		t.Error("secret left in the redacted text: checkStable did not catch it")
	}

	if err := checkWindows(secret, (*table).findIn); err != nil {
		t.Errorf("the real scan fails the window property: %v", err)
	}
	cut := func(tab *table, text string, lo, hi, from int, keyed bool, resume []int) []span {
		return tab.findIn(text[:hi], lo, hi, from, keyed, resume)
	}
	if checkWindows(secret, cut) == nil {
		t.Error("window end taken for the end of input: checkWindows did not catch it")
	}
}

// fuzzVectorValues returns the joined value of every conformance vector by id.
func fuzzVectorValues(tb testing.TB) map[string]string {
	tb.Helper()
	out := map[string]string{}
	for _, v := range loadVectors(tb, "vectors.jsonl") {
		out[v.ID] = v.value()
	}
	for _, v := range loadSecVectors(tb) {
		out[v.ID] = strings.Join(v.Parts, "")
	}
	return out
}

// TestFuzzSeedsCoverVectors checks that the fuzz targets start from every
// conformance vector of both files, not only from the SN vectors.
func TestFuzzSeedsCoverVectors(t *testing.T) {
	t.Parallel()

	values := fuzzVectorValues(t)
	for _, v := range loadSecVectors(t) {
		if got, ok := values[v.ID]; !ok || got != strings.Join(v.Parts, "") {
			t.Errorf("%s is not a fuzz seed (present %v)", v.ID, ok)
		}
	}
	for _, v := range loadVectors(t, "vectors.jsonl") {
		if got, ok := values[v.ID]; !ok || got != v.value() {
			t.Errorf("%s is not a fuzz seed (present %v)", v.ID, ok)
		}
	}
}

// TestFuzzFailureMessage checks that a FuzzDetectRedact failure message names
// the key name and the value in %q form, and the pattern id and byte offsets
// of every span detected with the key name, both in the value and in the
// keyed form, so that a CI failure can be diagnosed from the log alone.
func TestFuzzFailureMessage(t *testing.T) {
	t.Parallel()

	c := keyNameCases()[0]
	value := "\t" + c.value
	keyed := Detect(value, c.key)
	if len(keyed) == 0 {
		t.Fatal("Detect found no span in the control input")
	}
	msg := fuzzFailure("keyed redaction", errors.New("injected"), value, c.key)
	off := len(c.key) + 1
	want := []string{"keyed redaction: injected", fmt.Sprintf("%q", c.key), fmt.Sprintf("%q", value), fmt.Sprintf("%q", c.key+"="+value)}
	for _, m := range keyed {
		want = append(want,
			fmt.Sprintf("%s[%d,%d)", m.Pattern, m.Start, m.End),
			fmt.Sprintf("%s[%d,%d)", m.Pattern, m.Start+off, m.End+off))
	}
	for _, w := range want {
		if !strings.Contains(msg, w) {
			t.Errorf("the failure message lacks %q:\n%s", w, msg)
		}
	}
	if got := formatSpans(nil); got != "none" {
		t.Errorf("formatSpans(nil) = %q, want %q", got, "none")
	}
}

// TestFuzzRedactFailureMessage checks that a FuzzRedact failure message names
// the text in %q form, the form, the limit and the pattern id and byte offsets
// of every span that Redact replaces.
func TestFuzzRedactFailureMessage(t *testing.T) {
	t.Parallel()

	text := "\t" + j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx") + " after"
	spans := redactSpans(text)
	if len(spans) == 0 {
		t.Fatal("Redact replaces no span in the control input")
	}
	msg := fuzzRedactFailure(errors.New("injected"), text, FormDisplay, 20)
	want := []string{"Redact: injected", fmt.Sprintf("%q", text), fmt.Sprintf("form %d", FormDisplay), "limit 20"}
	for _, m := range spans {
		want = append(want, fmt.Sprintf("%s[%d,%d)", m.Pattern, m.Start, m.End))
	}
	for _, w := range want {
		if !strings.Contains(msg, w) {
			t.Errorf("the failure message lacks %q:\n%s", w, msg)
		}
	}
}
