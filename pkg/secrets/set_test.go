// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// names returns the pattern names of ms in order.
func names(ms []Match) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Pattern)
	}
	return out
}

// TestNewSetRejectsUnsafeCustom is acceptance criterion 2 (§8.5): a custom
// pattern is rejected when it does not compile, matches the empty string,
// matches a built-in non-secret vector (SK-*, SN-05 to SN-17), or matches by
// its length alone.
func TestNewSetRejectsUnsafeCustom(t *testing.T) {
	t.Parallel()

	bad := map[string]Custom{
		"matches everything (.*)":      {Name: "all", Regex: `.*`},
		"matches vector SK-01":         {Name: "spn", Regex: `spn-acme-dev-[0-9]+`},
		"matches vector SN-05":         {Name: "hex", Regex: `[0-9a-f]{40}`},
		"matches the empty string":     {Name: "opt", Regex: `(?P<s>z?)`},
		"does not compile":             {Name: "broken", Regex: `(?P<s>[`},
		"empty name":                   {Name: "", Regex: `acme_[A-Z0-9]{24}`},
		"name with a bracket":          {Name: "a]b", Regex: `acme_[A-Z0-9]{24}`},
		"negative minimum length":      {Name: "neg", Regex: `acme_[A-Z0-9]{24}`, MinLength: -1},
		"entropy minimum out of range": {Name: "ent", Regex: `acme_[A-Z0-9]{24}`, EntropyMin: 9},
		"two groups s":                 {Name: "grp", Regex: `(?P<s>qqq1)|(?P<s>qqq2)`},
	}
	for name, c := range bad {
		set, err := NewSet(Patterns(), []Custom{c}, nil, nil)
		if err == nil || set != nil || !errors.Is(err, ErrInvalidSet) {
			t.Errorf("%s: NewSet = %v, %v; want ErrInvalidSet", name, set, err)
		}
	}
	// Anchored patterns that match the empty string but no
	// non-secret vector, so only the empty-string rule can refuse them.
	for _, re := range []string{`^$`, `^(?:q)?$`, `^(?P<s>z?)$`} {
		_, err := NewSet(Patterns(), []Custom{{Name: "empty", Regex: re}}, nil, nil)
		if err == nil || !errors.Is(err, ErrInvalidSet) || !strings.Contains(err.Error(), "matches the empty string") {
			t.Errorf("NewSet(custom %q) = %v; want the empty-string refusal", re, err)
		}
	}
	// Patterns that match any text of enough characters. The last ones are
	// longer than every vector, so only the long ordinary text refuses them.
	for _, re := range []string{`.{20,}`, `.{300,}`, `.{1000}`, `(?s)^.{999,}`, `[^\n]{500,}$`, `(?P<s>.{400,})`} {
		_, err := NewSet(Patterns(), []Custom{{Name: "long", Regex: re}}, nil, nil)
		if !errors.Is(err, ErrInvalidSet) {
			t.Errorf("NewSet(custom %q) = %v; want ErrInvalidSet", re, err)
		}
	}
	// A long run without a space is a shape that a token can have (doc.go).
	if _, err := NewSet(Patterns(), []Custom{{Name: "run", Regex: `\S{100,}`}}, nil, nil); err != nil {
		t.Errorf("NewSet refused a long run without spaces: %v", err)
	}
	dup := []Custom{{Name: "x", Regex: `acme_[A-Z0-9]{24}`}, {Name: "x", Regex: `acme_[A-Z0-9]{24}`}}
	if _, err := NewSet(Patterns(), dup, nil, nil); err == nil {
		t.Error("NewSet accepted two custom patterns with the same name")
	}
	if _, err := NewSet(nil, nil, nil, nil); err == nil {
		t.Error("NewSet accepted an empty built-in table")
	}
	if _, err := NewSet([]Pattern{{ID: "broken", Expr: `(?P<s>[`}}, nil, nil, nil); err == nil {
		t.Error("NewSet accepted a built-in table that does not compile")
	}
}

// TestNewSetErrorsDoNotEchoInput checks that no refusal repeats an expression,
// an allow entry or an invalid pattern name: a policy author may paste a
// secret into any of them. An expression with an unclosed \Q compiles alone but
// not inside the group s that NewSet adds.
func TestNewSetErrorsDoNotEchoInput(t *testing.T) {
	t.Parallel()

	const marker = "Zq7mWp2xLk9v"
	builtins := Patterns()
	custom := func(name, regex string) func() (*Set, error) {
		return func() (*Set, error) { return NewSet(builtins, []Custom{{Name: name, Regex: regex}}, nil, nil) }
	}
	cases := map[string]func() (*Set, error){
		"does not compile":        custom("x", marker+`(`),
		"unclosed quote":          custom("x", `\Q`+marker),
		"matches everything":      custom("x", `(?:`+marker+`)?`),
		"matches a vector":        custom("x", marker+`|spn-acme-dev`),
		"two groups s":            custom("x", `(?P<s>`+marker+`)|(?P<s>q)`),
		"invalid name":            custom(marker+"]", `acme_[A-Z0-9]{24}`),
		"unknown disabled name":   func() (*Set, error) { return NewSet(builtins, nil, []string{marker}, nil) },
		"malformed allow entry":   func() (*Set, error) { return NewSet(builtins, nil, nil, []string{marker}) },
		"broken built-in pattern": func() (*Set, error) { return NewSet([]Pattern{{ID: "b", Expr: `(?P<s>[` + marker}}, nil, nil, nil) },
	}
	for name, build := range cases {
		set, err := build()
		if set != nil || !errors.Is(err, ErrInvalidSet) {
			t.Errorf("%s: NewSet = %v, %v; want ErrInvalidSet", name, set, err)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
	if _, err := custom("quoted", `\Q`+marker+`\E`)(); err != nil {
		t.Errorf("NewSet refused a closed quote: %v", err)
	}
}

// TestCustomPattern checks that an accepted custom pattern is reported as
// custom:<name>, is wrapped in group s when it has none, honours its minimum
// length and entropy, and is redacted in both forms.
func TestCustomPattern(t *testing.T) {
	t.Parallel()

	set, err := NewSet(Patterns(), []Custom{
		{Name: "acme", Regex: `acme_[A-Z0-9]{8,}`, MinLength: 20},
		{Name: "grouped", Regex: `tok=(?P<s>[a-z0-9]{12,})`, EntropyMin: 3},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		in   string
		want []string
		log  string
	}{
		{"use acme_" + "Q3EGW7RTXZK4P2MN here", []string{"custom:acme"}, "use [REDACTED:custom:acme] here"},
		{"use acme_" + "Q3EGW7RT here", []string{}, "use acme_Q3EGW7RT here"},
		{"tok=" + "q3egw7rtxzk4p2mn end", []string{"custom:grouped"}, "tok=[REDACTED:custom:grouped] end"},
		{"tok=" + "aaaaaaaaaaaaaaaa end", []string{}, "tok=aaaaaaaaaaaaaaaa end"},
	}
	for _, c := range cases {
		if got := names(set.Detect(c.in, "")); !slices.Equal(got, c.want) {
			t.Errorf("Detect(%q) = %v, want %v", c.in, got, c.want)
		}
		if got := set.Redact(c.in, FormLog); got != c.log {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.log)
		}
	}
	if got := set.Redact("use acme_"+"Q3EGW7RTXZK4P2MN", FormDisplay); !strings.HasPrefix(got, "use [REDACTED:custom:acme len=21 sha256:") {
		t.Errorf("display form of a custom pattern = %q", got)
	}
}

// TestDisableKeepsRedaction is acceptance criterion 3: disabling high_entropy
// removes its findings from Detect while Redact still replaces the span.
func TestDisableKeepsRedaction(t *testing.T) {
	t.Parallel()

	in := j("signing_", "key: ", run33())
	on, err := NewSet(Patterns(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	off, err := NewSet(Patterns(), nil, []string{"high_entropy"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(on.Detect(in, "")); !slices.Equal(got, []string{"high_entropy"}) {
		t.Fatalf("enabled: Detect = %v, want [high_entropy]", got)
	}
	if got := off.Detect(in, ""); len(got) != 0 {
		t.Errorf("disabled: Detect = %+v, want no finding", got)
	}
	if got := off.Detect(in, "signing_key"); len(got) != 0 {
		t.Errorf("disabled, with a key name: Detect = %+v, want no finding", got)
	}
	want := j("signing_", "key: [REDACTED:high_entropy]")
	if got := off.Redact(in, FormLog); got != want {
		t.Errorf("disabled: Redact = %q, want %q", got, want)
	}
	if got := off.Redact(in, FormDisplay); strings.Contains(got, "Zx9Qw3Er") {
		t.Errorf("disabled: the display form shows the value: %q", got)
	}
	for _, bad := range [][]string{{"no_such_pattern"}, {"high_entropy_unkeyed"}, {""}} {
		if _, err := NewSet(Patterns(), nil, bad, nil); err == nil {
			t.Errorf("NewSet accepted disable %q", bad)
		}
	}
}

// TestAllowListKeepsRedaction is acceptance criterion 4: a finding whose value
// fingerprint is allow-listed is dropped from Detect, and the value is still
// redacted; other findings stay.
func TestAllowListKeepsRedaction(t *testing.T) {
	t.Parallel()

	value := "Zq7mWp2xLk"
	other := j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")
	in := j("DB_PASS", "WORD=", value) + " " + other
	fp := Fingerprint(value)
	if !strings.HasPrefix(fp, "sha256:") || len(fp) != len("sha256:")+64 {
		t.Fatalf("Fingerprint = %q, want sha256: and 64 hex", fp)
	}
	set, err := NewSet(Patterns(), nil, nil, []string{strings.ToUpper(fp[len("sha256:"):])})
	if err == nil || set != nil {
		t.Error("NewSet accepted an allow entry without the sha256: prefix")
	}
	set, err = NewSet(Patterns(), nil, nil, []string{"sha256:" + strings.ToUpper(fp[len("sha256:"):])})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(set.Detect(in, "")); !slices.Equal(got, []string{"gitlab_token"}) {
		t.Errorf("Detect = %v, want only [gitlab_token]", got)
	}
	want := j("DB_PASS", "WORD=[REDACTED:password_pair] [REDACTED:gitlab_token]")
	if got := set.Redact(in, FormLog); got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
	if got := set.Redact(in, FormDisplay); strings.Contains(got, value) {
		t.Errorf("display form shows the allow-listed value: %q", got)
	}
	for _, bad := range []string{"sha256:", "sha256:xyz", "md5:" + strings.Repeat("0", 32), "sha256:" + strings.Repeat("0", 63)} {
		if _, err := NewSet(Patterns(), nil, nil, []string{bad}); err == nil {
			t.Errorf("NewSet accepted allow entry %q", bad)
		}
	}
}

// TestWindowedScan checks S-R5 (§8.1): an input over 256 KiB is scanned
// whole, a secret across a window boundary and one in the overlap are each
// reported once, and a PEM block longer than the overlap is replaced from its
// BEGIN line to its END line.
func TestWindowedScan(t *testing.T) {
	t.Parallel()

	tok := j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")
	var b strings.Builder
	at := func(off int, s string) {
		b.WriteString(strings.Repeat(" ", off-b.Len()))
		b.WriteString(s)
	}
	step := scanWindow - scanOverlap
	at(scanWindow-10, tok)        // across the end of the first window
	at(2*step+scanOverlap/2, tok) // inside the overlap of windows two and three
	at(3*scanWindow, tok)         // past the third window
	in := b.String()
	got := Detect(in, "")
	if !slices.Equal(names(got), []string{"gitlab_token", "gitlab_token", "gitlab_token"}) {
		t.Fatalf("Detect = %v, want three gitlab_token findings", names(got))
	}
	for _, m := range got {
		if in[m.Start:m.End] != tok {
			t.Errorf("span [%d,%d) is not the token", m.Start, m.End)
		}
	}
	if out := Default().Redact(in, FormLog); strings.Contains(out, tok) || strings.Count(out, "[REDACTED:gitlab_token]") != 3 {
		t.Error("Redact left a token of the long input")
	}

	body := strings.Repeat("MIIBOgIBAAJBAKj34GkxFhD9\n", (8<<10)/25)
	pem := j("-----BEGIN", " RSA PRIVATE KEY-----\n", body, "-----END RSA PRIVATE KEY-----")
	long := strings.Repeat(" ", step-1000) + pem + "\nafter" // BEGIN only in window one, END only in window two
	if out := Default().Redact(long, FormLog); !strings.HasSuffix(out, "[REDACTED:private_key_pem]\nafter") || strings.Contains(out, "MIIB") {
		t.Error("a PEM block across a window boundary was not replaced whole")
	}
}

// TestWindowedScanLongValue checks that a value longer than the overlap that
// crosses a window end is replaced whole, exactly as without windows (S-R1,
// S-R5): no tail of it may survive Redact.
func TestWindowedScanLongValue(t *testing.T) {
	t.Parallel()

	value := strings.Repeat("Zq7mWp2xLk9vBn4cHs6t.", (5<<10)/21) // longer than scanOverlap
	key := j("pass", "word=")
	for _, tail := range []int{1, 600, scanOverlap + 100} { // bytes of the value past the window end
		pad := strings.Repeat(" ", scanWindow-len(key)-len(value)+tail)
		in := pad + key + value + " after"
		if cross := len(pad) + len(key) + len(value) - scanWindow; cross != tail || len(value) <= scanOverlap {
			t.Fatalf("tail %d: the value crosses the window end by %d bytes", tail, cross)
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			want := pad + key + replacement(form, "password_pair", value) + " after"
			if out := Default().Redact(in, form); out != want {
				t.Errorf("tail %d form %d: a %d-byte value across a window end is not replaced whole (output %d bytes, want %d; tail survives: %v)",
					tail, form, len(value), len(out), len(want), strings.Contains(out, value[len(value)-tail:]))
			}
		}
		if got := Detect(in, ""); len(got) != 1 || in[got[0].Start:got[0].End] != value {
			t.Errorf("tail %d: Detect = %v, want the whole value as one finding", tail, got)
		}
	}
}

// TestRedactJSON checks structured redaction (§8.4): JSON is redacted string
// by string, member names without a secret stay, a value is checked with its
// key as the key name, and
// input that is not one JSON value is refused without echoing it.
func TestRedactJSON(t *testing.T) {
	t.Parallel()

	doc := j(`{"command": "curl -H 'Authorization: Bea`, `rer Zq7mWp2xLk9vRt5sYu3oNb1c'", `,
		`"env": {"DB_PASS`, `WORD": "Zq7mWp2xLk"}, "n": 12345678901234567890, "list": ["a<b", "`,
		j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q"), `"], "Zq7mWp2xLk9vRt5s": true}`)
	want := j(`{"Zq7mWp2xLk9vRt5s":true,"command":"curl -H 'Authorization: Bea`, `rer [REDACTED:bearer_literal]'",`,
		`"env":{"DB_PASS`, `WORD":"[REDACTED:password_pair]"},"list":["a<b","[REDACTED:gitlab_token]"],"n":12345678901234567890}`)
	got, err := Default().RedactJSON(doc, FormLog)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("RedactJSON = %s\nwant %s", got, want)
	}
	for _, bad := range []string{"", "{", `{"a": 1} {"b": 2}`, `"secret" x`} {
		out, err := Default().RedactJSON(bad, FormLog)
		if err == nil || out != "" || !errors.Is(err, ErrNotJSON) {
			t.Errorf("RedactJSON(%q) = %q, %v; want ErrNotJSON and no output", bad, out, err)
		}
	}
	var none *Set
	if out, _ := none.RedactJSON(`{"a": "plain"}`, FormLog); strings.Contains(out, "plain") {
		t.Errorf("RedactJSON on a nil set kept a value: %s", out)
	}
}

// TestRedactJSONLimits checks that a document nested deeper than encoding/json
// accepts is refused without output, that a deep one below that limit is
// redacted, and that a repeated member name keeps its last value, redacted.
func TestRedactJSONLimits(t *testing.T) {
	t.Parallel()

	tok := j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")
	nested := func(depth int) string {
		return strings.Repeat("[", depth) + `"` + tok + `"` + strings.Repeat("]", depth)
	}
	if out, err := Default().RedactJSON(nested(10_001), FormLog); !errors.Is(err, ErrNotJSON) || out != "" {
		t.Errorf("too deep: %d bytes of output, %v; want none and ErrNotJSON", len(out), err)
	}
	want := strings.Replace(nested(10_000), tok, "[REDACTED:gitlab_token]", 1)
	if out, err := Default().RedactJSON(nested(10_000), FormLog); err != nil || out != want {
		t.Errorf("deep document: %v, or its string is not redacted", err)
	}
	out, err := Default().RedactJSON(`{"a": "first", "a": "`+tok+`"}`, FormLog)
	if err != nil || out != `{"a":"[REDACTED:gitlab_token]"}` {
		t.Errorf("repeated member name: %q, %v", out, err)
	}
}
