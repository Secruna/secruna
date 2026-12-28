// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// TestSanitiseTerminal: the terminal rule of scan-engine §6.7 on single
// values (SEC-14).
func TestSanitiseTerminal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
	}{
		{"plain", ".claude/settings.json", ".claude/settings.json"},
		{"unicode text kept", "Zürich · → …", "Zürich · → …"},
		{"CSI colour", "a\x1b[31mred\x1b[0m", "a[31mred[0m"},
		{"OSC title with BEL", "\x1b]0;title\x07x", "]0;titlex"},
		{"8-bit CSI and NEL", "a\u009b31m\u0085b", "a31mb"},
		{"DEL and tab", "a\x7fb\tc", "abc"},
		{"NUL", "a\x00b", "ab"},
		{"newline shown", "one\ntwo", `one\ntwo`},
		{"carriage return removed", "one\r\ntwo", `one\ntwo`},
		{"right-to-left override", "src/\u202egnp.exe", `src/\u{202E}gnp.exe`},
		{"bidi marks and isolates", "\u200e\u200f\u061c\u2066\u2069\u202a", `\u{200E}\u{200F}\u{61C}\u{2066}\u{2069}\u{202A}`},
		{"zero width", "a\u200bb\u200c\u200d\u2060\ufeff", `a\u{200B}b\u{200C}\u{200D}\u{2060}\u{FEFF}`},
		{"tag character", "x\U000E0041", `x\u{E0041}`},
		{"unassigned tag character", "x\U000E0002", `x\u{E0002}`},
		{"line and paragraph separators", "a\u2028b\u2029c", `a\u{2028}b\u{2029}c`},
		{"soft hyphen and vowel separator", "pass\u00adword\u180e", `pass\u{AD}word\u{180E}`},
		{"invisible operators and annotations", "f\u2061x\u2064\u206a\ufff9", `f\u{2061}x\u{2064}\u{206A}\u{FFF9}`},
		{"other spaces are kept", "a\u00a0b\u3000c", "a\u00a0b\u3000c"},
		{"invalid UTF-8 with an 8-bit CSI byte", "a\x9b31mb\xff", "a" + string(utf8.RuneError) + "31mb" + string(utf8.RuneError)},
		{"backticks and pipes are kept for the terminal", "`rm` | x", "`rm` | x"},
		{"512 characters are kept", strings.Repeat("a", 512), strings.Repeat("a", 512)},
		{"cut at 512", strings.Repeat("a", 10000), strings.Repeat("a", 512) + "…[+9488]"},
		{"cut counts characters, not bytes", strings.Repeat("é", 600), strings.Repeat("é", 512) + "…[+88]"},
		{"cut never splits an escape", strings.Repeat("a", 510) + "\u202e" + "bc", strings.Repeat("a", 510) + "…[+10]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, SanitiseTerminal(tc.in)); diff != "" {
				t.Errorf("SanitiseTerminal(%q) (-want +got):\n%s", tc.in, diff)
			}
		})
	}
}

// forbiddenRune reports whether r must never reach the terminal from
// scanned content: C0 other than the line feed the renderer writes, DEL, C1,
// bidirectional controls, zero-width and tag characters, line and paragraph
// separators and every other invisible format character.
func forbiddenRune(r rune) bool {
	switch {
	case r == '\n':
		return false
	case r < 0x20, r >= 0x7f && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		return true
	case r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0xfeff, r >= 0xe0000 && r <= 0xe007f:
		return true
	}

	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// TestSanitiseTerminalProperty: for any input the value is valid UTF-8 on one
// line without a forbidden rune, and holds at most 512 characters before the
// …[+N] mark, N being at least 1. The inputs are joined from hostile and plain
// pieces by a generator with a fixed seed.
func TestSanitiseTerminalProperty(t *testing.T) {
	t.Parallel()

	pieces := []string{
		"a", "é", "界", " ", "\\u{", "…[+1]", "\n", "\r", "\t", "\x00", "\x1b[31m", "\x1b]0;x\x07", "\x7f", "\u009b", "\x9b", "\xff", "\xe2\x80",
		"\u061c", "\u200b", "\u200f", "\u202e", "\u2066", "\u2060", "\ufeff", "\u2028", "\u2029", "\u00ad", "\u180e", "\U000e0002", "\U000e0041",
		strings.Repeat("a", 100), strings.Repeat("b", 505),
	}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed for test inputs, not a secret
	cuts := 0

	for range 5000 {
		var b strings.Builder
		for range rng.IntN(60) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}

		in := b.String()
		got := SanitiseTerminal(in)

		if !utf8.ValidString(got) {
			t.Fatalf("SanitiseTerminal(%q) is not valid UTF-8", in)
		}

		if i := strings.IndexFunc(got, func(r rune) bool { return r == '\n' || forbiddenRune(r) }); i >= 0 {
			t.Fatalf("SanitiseTerminal(%q) has a forbidden rune at byte %d: %q", in, i, got)
		}

		if utf8.RuneCountInString(got) <= maxValueChars {
			continue
		}

		cuts++

		cut := strings.LastIndex(got, "…[+")
		if cut < 0 || utf8.RuneCountInString(got[:cut]) > maxValueChars {
			t.Fatalf("SanitiseTerminal(%q) keeps more than %d characters", in, maxValueChars)
		}

		if n, err := strconv.Atoi(strings.TrimSuffix(got[cut+len("…[+"):], "]")); err != nil || n < 1 {
			t.Fatalf("SanitiseTerminal(%q) ends with %q, want …[+N]", in, got[cut:])
		}
	}

	if cuts == 0 {
		t.Error("no input was cut: the test does not reach the limit")
	}
}

// TestHostileNamesTable: criterion 3. The hostile-names fixture renders
// with no control, bidirectional or zero-width character, the visible
// \u{…} forms instead, and the 10,000-character name cut. With colour the
// only escape sequences are the renderer's own.
func TestHostileNamesTable(t *testing.T) {
	t.Parallel()

	res := loadResult(t, hostileResult)

	for _, w := range []int{80, 100} {
		plain := renderTable(t, res, TableOptions{Width: w, ShowInfo: true})
		coloured := renderTable(t, res, TableOptions{Width: w, ShowInfo: true, Color: true})

		for _, sgr := range []string{sgrCritical, sgrHigh, sgrMedium, sgrLow, sgrInfo, sgrReset} {
			coloured = strings.ReplaceAll(coloured, sgr, "")
		}

		for name, out := range map[string]string{"plain": plain, "colour": coloured} {
			if !utf8.ValidString(out) {
				t.Errorf("width %d %s: output is not valid UTF-8", w, name)
			}

			for i, r := range out {
				if forbiddenRune(r) {
					t.Errorf("width %d %s: rune %U at byte %d reaches the terminal", w, name, r, i)
				}
			}
		}
	}

	// A width no line reaches, so that no value is wrapped.
	flat := renderTable(t, res, TableOptions{Width: 1 << 20, ShowInfo: true})
	for _, want := range []string{
		`src/\u{202E}gnp.exe:4`,
		`server "docs\u{200B}"`,
		`\u{2066}isolate\u{2069} \u{FEFF}bom \u{E0041}tag`,
		".claude/[31mred[0m.json:3",
		`line one\nline two\n`,
		"github.com/acme/app\\u{2066}",
		"…[+9488]",
		"CUSTOM-[1m1",
		// A hostile key on a finding without a message is the
		// detail line, so the key's OSC, BEL and zero-width characters
		// reach the renderer: ESC and BEL removed, the others as \u{…}.
		`.mcp.json:2   /mcpServers/]8;;https://example.com/x\u{200D}link]8;;\u{202E}`,
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

// fill sets every exported field below v: strings to "x", numbers to 1,
// booleans to b, and pointers, slices and maps to one element, so that a
// field added to a type is filled without a change here.
func fill(v reflect.Value, b bool) {
	switch kind := v.Kind().String(); kind {
	case "string":
		v.SetString("x")
	case "int":
		v.SetInt(1)
	case "bool":
		v.SetBool(b)
	case "ptr":
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), b)
	case "slice":
		if v.Type() == reflect.TypeFor[json.RawMessage]() {
			v.SetBytes([]byte(`{"x":"x"}`))

			return
		}

		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), b)
	case "map":
		e := reflect.New(v.Type().Elem()).Elem()
		fill(e, b)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(reflect.ValueOf("ASI01"), e)
	case "struct":
		for i := range v.NumField() {
			fill(v.Field(i), b)
		}
	default:
		panic("fill: no value for a field of kind " + kind)
	}
}

// filledResult is a result with every field of the result types set, and
// the values that select what a renderer writes set to known ones.
func filledResult(t *testing.T, b bool) schema.Result {
	t.Helper()

	var (
		res schema.Result
		m   members
		cmp mdComparison
	)

	fill(reflect.ValueOf(&res).Elem(), b)

	for _, v := range []any{&m.tool, &m.run, &m.units, &m.inventory, &m.coverage, &m.summary, &cmp} {
		fill(reflect.ValueOf(v).Elem(), b)
	}

	m.tool.Feed.PublishedAt = "2026-11-01T00:00:00.000Z"

	if err := m.encode(&res); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(cmp)
	if err != nil {
		t.Fatal(err)
	}

	res.Comparison = raw
	res.Baselined = json.RawMessage(emptyBaselined)
	res.Findings[0].Severity = "high"
	res.Diagnostics[0].Class = "error"

	return res
}

// TestEveryStringNeutralised is the structure test of scan-engine §6.7: it
// walks the result and puts hostile characters into one string at a time;
// none of them reaches the table, the comparison block of the table or the
// Markdown report. The result is filled by reflection, so a new field that
// a renderer writes unwrapped fails here.
func TestEveryStringNeutralised(t *testing.T) {
	t.Parallel()

	const hostile = "2026-11-01\x1b[31m\n\u202e\u200b\u0085\x07\U000E0041\u2028\u00ad"

	detail := func(res schema.Result) CompareDetail { return CompareDetail{New: res.Findings} }
	renderers := map[string]func(schema.Result) ([]byte, error){
		"table": func(res schema.Result) ([]byte, error) { return RenderTable(res, TableOptions{ShowInfo: true}) },
		"table comparison": func(res schema.Result) ([]byte, error) {
			return AddComparisonTable(nil, res, detail(res), TableOptions{})
		},
		"md": func(res schema.Result) ([]byte, error) {
			doc, err := RenderMarkdown(res, MarkdownOptions{})
			if err != nil {
				return nil, err
			}

			return AddComparison(doc, res, detail(res))
		},
	}

	reached := map[string]int{}

	for _, b := range []bool{true, false} {
		res := filledResult(t, b)

		for name, renderer := range renderers {
			if _, err := renderer(res); err != nil {
				t.Fatalf("%s: the filled result does not render: %v", name, err)
			}
		}

		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}

		for i := range leaves(decoded(t, raw)) {
			v := decoded(t, raw)
			leaves(v)[i](hostile)

			tainted, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}

			var in schema.Result
			if err := json.Unmarshal(tainted, &in); err != nil {
				t.Fatal(err)
			}

			for name, renderer := range renderers {
				out, err := renderer(in)
				if errors.Is(err, ErrInvalid) {
					continue // a value outside its fixed set is refused: no output
				}

				if err != nil {
					t.Fatalf("%s, string %d: %v", name, i, err)
				}

				if at := strings.IndexFunc(string(out), forbiddenRune); at >= 0 {
					t.Errorf("%s, string %d of the result reaches the output unwrapped: %q", name, i, out[max(0, at-40):at+1])
				}

				if strings.Contains(string(out), "202E") {
					reached[name]++
				}
			}
		}
	}

	for name := range renderers {
		if reached[name] == 0 {
			t.Errorf("%s: no hostile string reached the output: the test proves nothing", name)
		}
	}

	t.Logf("hostile strings that reached an output, all neutralised: %v", reached)
}

// TestHostileNamesJSON: SEC-14 for JSON. The names of the hostile-names
// fixture are JSON-encoded only: no raw C0 character is written and every
// location, key and message decodes to the value it had. The fixture also has
// hostile values in members that the schema limits to a fixed set, which
// RenderJSON refuses, so its findings and units are put into a valid result.
// The length of a value is not checked: RenderJSON does not cut one.
func TestHostileNamesJSON(t *testing.T) {
	t.Parallel()

	hostile := loadResult(t, hostileResult)

	if out, err := RenderJSON(hostile); !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("a hostile client, scope and rule id: RenderJSON = %d bytes, %v; want nil, ErrInvalid", len(out), err)
	}

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	res.Findings, res.Units = hostile.Findings, hostile.Units
	res.Findings[3].RuleID = "SCN-704"

	out, err := RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	if strings.ContainsFunc(string(out), func(r rune) bool { return r < 0x20 && r != '\n' }) {
		t.Error("raw C0 control character in the output")
	}

	var got schema.Result
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}

	for i, want := range res.Findings {
		if utf8.RuneCountInString(want.Location.Path) > maxValueChars {
			continue
		}

		g := got.Findings[i]
		if g.Location != want.Location || g.Message != want.Message || g.Title != want.Title || g.Remediation != want.Remediation {
			t.Errorf("finding %d is not the value of the fixture: %q", i+1, g.Location.Path)
		}
	}
}
