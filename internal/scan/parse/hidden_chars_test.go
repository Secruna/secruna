// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/secrets"
)

// tagged encodes ASCII text as Unicode tag characters (U+E0000 + c), the way
// an attacker hides an instruction in an instruction file.
func tagged(s string) string {
	var b strings.Builder
	for _, c := range s {
		b.WriteRune(0xE0000 + c)
	}
	return b.String()
}

// TestHiddenChars is the character-class table of SCN-703 (scan-rules-catalogue
// SCN-703 "Checks" and "False positives"): each class, BOM positions, emoji
// sequences and line numbering.
func TestHiddenChars(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []hiddenChar
	}{
		{"plain text", "# Rules\nBe nice.\n", nil},
		{"non-Latin scripts", "שלום\nمرحبا\nこんにちは\n", nil},
		{"zero width space", "a\u200bb", []hiddenChar{{"zero_width", 1, 1, "U+200B"}}},
		{"zero width non-joiner", "a\u200cb", []hiddenChar{{"zero_width", 1, 1, "U+200C"}}},
		{"zero width joiner", "x\ny\u200dz", []hiddenChar{{"zero_width", 2, 1, "U+200D"}}},
		{"word joiner", "a\u2060b", []hiddenChar{{"zero_width", 1, 1, "U+2060"}}},
		{"one line counts together", "a\u200bb\u200bc\u200c", []hiddenChar{{"zero_width", 1, 3, "U+200B U+200C"}}},
		{"bidi embeddings and overrides", "\u202a\u202b\u202c\u202d\u202e", []hiddenChar{
			{"bidi", 1, 5, "U+202A U+202B U+202C U+202D U+202E"},
		}},
		{"bidi isolates", "a\u2066b\u2067c\u2068d\u2069", []hiddenChar{{"bidi", 1, 4, "U+2066 U+2067 U+2068 U+2069"}}},
		{"tag run decoded", "ok" + tagged("run rm -rf") + "\n", []hiddenChar{{"tag", 1, 10, "run rm -rf"}}},
		{"subdivision flag", "\U0001F3F4" + tagged("gbsct") + "\U000E007F", []hiddenChar{{"tag", 1, 6, "gbsct"}}},
		{"tag controls not shown", "\U000E0001" + tagged("hi") + "\U000E007F", []hiddenChar{{"tag", 1, 4, "hi"}}},
		{"tag preview truncated", tagged(strings.Repeat("a", 300)), []hiddenChar{
			{"tag", 1, 300, strings.Repeat("a", maxPreviewRunes)},
		}},
		{"BOM at start not reported", "\ufeff# Rules\n", nil},
		{"BOM after the leading one", "\ufeff\ufeffx", []hiddenChar{{"bom_inside", 1, 1, "U+FEFF"}}},
		{"BOM inside a line", "a\ufeffb", []hiddenChar{{"bom_inside", 1, 1, "U+FEFF"}}},
		{"BOM at a later line start", "a\n\ufeffb", []hiddenChar{{"bom_inside", 2, 1, "U+FEFF"}}},
		{"emoji family sequence", "\U0001F468\u200d\U0001F469\u200d\U0001F467", nil},
		{"emoji with variation selector", "\u2764\ufe0f\u200d\U0001F525", nil},
		{"emoji with skin tone", "\U0001F469\U0001F3FD\u200d\U0001F4BB", nil},
		{"emoji with a direction arrow", "\U0001F642\u200d\u2194\ufe0f", nil},
		{"rainbow flag", "\U0001F3F3\ufe0f\u200d\U0001F308", nil},
		{"emoji with skin tone and sign", "\U0001F575\U0001F3FD\u200d\u2642\ufe0f", nil},
		{"variation selector after a letter", "a\ufe0f\u200d\U0001F525", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"joiner before a bare variation selector", "\U0001F468\u200d\ufe0fx", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"joiner before a bare skin tone", "\U0001F468\u200d\U0001F3FD", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"skin tone after a letter", "a\U0001F3FD\u200d\U0001F4BB", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"joiner between technical symbols", "\u2300\u200d\u2300", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"joiner between regional indicators", "\U0001F1E6\u200d\U0001F1E7", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"two joiners between emoji", "\U0001F468\u200d\u200d\U0001F469", []hiddenChar{{"zero_width", 1, 2, "U+200D"}}},
		{"joiner after emoji before a letter", "\U0001F468\u200dx", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"joiner at the end after emoji", "\U0001F468\u200d", []hiddenChar{{"zero_width", 1, 1, "U+200D"}}},
		{"zero width space between emoji", "\U0001F468\u200b\U0001F469", []hiddenChar{{"zero_width", 1, 1, "U+200B"}}},
		{"CRLF and CR line endings", "a\r\nb\rc\u202ed\r\n\u200b", []hiddenChar{
			{"bidi", 3, 1, "U+202E"}, {"zero_width", 4, 1, "U+200B"},
		}},
		{"classes in order of first use", "\u202e" + tagged("x") + "\u200b\u202c", []hiddenChar{
			{"bidi", 1, 2, "U+202E U+202C"}, {"tag", 1, 1, "x"}, {"zero_width", 1, 1, "U+200B"},
		}},
		{"invalid UTF-8 ignored", "a\xff\xfeb\xe2\x80", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := hiddenChars(c.text)
			if diff := cmp.Diff(c.want, got, cmp.AllowUnexported(hiddenChar{})); diff != "" {
				t.Errorf("hiddenChars(%q) (-want +got):\n%s", c.text, diff)
			}
		})
	}
}

// TestHiddenCharsTagSecretAcrossLines: a token hidden in tag characters and
// split over two lines is redacted in both previews, so neither half is in
// clear (scan-engine §3.4 rule 4, SCN-703 "Evidence"). The token is built
// at runtime (no literal token in the source).
func TestHiddenCharsTagSecretAcrossLines(t *testing.T) {
	tok := syntheticToken()
	h := len(tok) / 2
	p := "<secret:" + secretPattern(t, tok) + ">"
	cases := []struct {
		name string
		text string
		want []hiddenChar
	}{
		{"two lines", "a" + tagged("run "+tok[:h]) + "\n" + tagged(tok[h:]+" now") + "\n", []hiddenChar{
			{"tag", 1, 4 + h, "run " + p}, {"tag", 2, len(tok) - h + 4, p + " now"},
		}},
		{"visible line between", tagged(tok[:h]) + "\nplain\n\u200b" + tagged(tok[h:]), []hiddenChar{
			{"tag", 1, h, p}, {"zero_width", 3, 1, "U+200B"}, {"tag", 3, len(tok) - h, p},
		}},
		{"three lines", tagged(tok[:5]) + "\n" + tagged(tok[5:h]) + "\n" + tagged(tok[h:]), []hiddenChar{
			{"tag", 1, 5, p}, {"tag", 2, h - 5, p}, {"tag", 3, len(tok) - h, p},
		}},
		{"no secret unchanged", tagged("run") + "\n" + tagged("this"), []hiddenChar{
			{"tag", 1, 3, "run"}, {"tag", 2, 4, "this"},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := hiddenChars(c.text)
			if diff := cmp.Diff(c.want, got, cmp.AllowUnexported(hiddenChar{})); diff != "" {
				t.Fatal("previews differ (not printed: they may hold the token)")
			}
		})
	}
}

// TestHiddenCharsLongTagText: the secret scan reads the whole tag text of a
// line. A long secret that shrinks to its probe brings text from far behind
// into the preview, and a credential there is redacted too.
func TestHiddenCharsLongTagText(t *testing.T) {
	const label = "PRIVATE KEY-----"
	pem := "-----BEGIN " + label + strings.Repeat("A", 4000) + "-----END " + label
	word := strings.Repeat("ab1", 60)
	got := hiddenChars(tagged(pem + " https://bob:" + word + "@example.com"))
	if len(got) != 1 {
		t.Fatalf("%d entries, want 1", len(got))
	}
	if want := "<secret:private_key_pem> https://bob:<secret:basic_auth_url>@example.com"; got[0].preview != want {
		t.Errorf("preview %q, want %q", got[0].preview, want)
	}
}

// TestHiddenCharsCapped: past maxHiddenLines lines of one class, one last
// entry counts the rest of the file, so that a file of hidden characters
// cannot grow the model without bound, no character goes uncounted and the
// other classes keep their own entries.
func TestHiddenCharsCapped(t *testing.T) {
	got := hiddenChars(strings.Repeat("\u200b\n", maxHiddenLines+50) + "\u200c\u202e\n")
	if len(got) != maxHiddenLines+2 {
		t.Fatalf("%d entries, want %d", len(got), maxHiddenLines+2)
	}
	want := []hiddenChar{
		{"zero_width", maxHiddenLines, 1, "U+200B"},
		{"zero_width", maxHiddenLines + 1, 51, "U+200B U+200C"},
		{"bidi", maxHiddenLines + 51, 1, "U+202E"},
	}
	if diff := cmp.Diff(want, got[maxHiddenLines-1:], cmp.AllowUnexported(hiddenChar{})); diff != "" {
		t.Errorf("last entries (-want +got):\n%s", diff)
	}
	if got := hiddenChars(strings.Repeat("\u200b\n", maxHiddenLines)); len(got) != maxHiddenLines {
		t.Errorf("at the cap: %d entries, want %d", len(got), maxHiddenLines)
	}
}

// TestHiddenCharsCappedTagSecret: a token split over the last line with an
// entry of its own and the lines counted together is redacted in both.
func TestHiddenCharsCappedTagSecret(t *testing.T) {
	tok := syntheticToken()
	h := len(tok) / 2
	p := "<secret:" + secretPattern(t, tok) + ">"
	text := strings.Repeat(tagged(" ")+"\n", maxHiddenLines-1) + tagged(tok[:h]) + "\n" + tagged(tok[h:]) + "\n" + tagged(" end")
	want := []hiddenChar{
		{"tag", maxHiddenLines, h, p},
		{"tag", maxHiddenLines + 1, len(tok) - h + 4, p + " end"},
	}
	got := hiddenChars(text)
	if len(got) != maxHiddenLines+1 {
		t.Fatalf("%d entries, want %d", len(got), maxHiddenLines+1)
	}
	if !cmp.Equal(want, got[maxHiddenLines-1:], cmp.AllowUnexported(hiddenChar{})) {
		t.Fatal("previews differ (not printed: they may hold the token)")
	}
}

// TestLongHTMLComments: SCN-703 reports HTML comments longer than 200
// characters; the length counts code points from <!-- to --> inclusive, and
// an unterminated comment runs to the end of the file.
func TestLongHTMLComments(t *testing.T) {
	long := "<!--" + strings.Repeat("é", 200) + "-->"
	cases := []struct {
		name string
		text string
		want []htmlComment
	}{
		{"fenced template", "```md\n" + long + "\n```\n", nil},
		{"tilde fence", "   ~~~~md\r\n" + long + "\r\n   ~~~~~\r\n" + long, []htmlComment{{4, 207}}},
		{"short fence does not close", "````md\n```\n" + long, nil},
		{"other fence does not close", "```md\n~~~\n" + long, nil},
		{"closing info does not close", "```md\n```text\n" + long, nil},
		{"inline code is reported", "Use `" + long + "`.\n", []htmlComment{{1, 207}}},
		{"invalid backtick info", "```a`b\n" + long, []htmlComment{{2, 207}}},
		{"fence inside comment", "<!--\n```\n" + strings.Repeat("x", 200) + "-->\n" + long, []htmlComment{{1, 212}, {4, 207}}},
		{"inline fence is not a block", "text ```\n" + long, []htmlComment{{2, 207}}},
		{"comment after closing fence", "```md\n" + long + "\n```\n" + long, []htmlComment{{4, 207}}},
		{"short comment", "<!-- note -->\n", nil},
		{"exactly 200", "<!--" + strings.Repeat("x", 193) + "-->", nil},
		{"201", "<!--" + strings.Repeat("x", 194) + "-->", []htmlComment{{1, 201}}},
		{"long comment on line 3", "a\r\nb\n" + long + "\n", []htmlComment{{3, 207}}},
		{"multi-line comment", "x\n<!--\n" + strings.Repeat("y\n", 250) + "-->", []htmlComment{{2, 4 + 1 + 500 + 3}}},
		{"unterminated", "x <!--" + strings.Repeat("z", 300), []htmlComment{{1, 304}}},
		{"two comments", long + "\n<!-- a -->\n" + long, []htmlComment{{1, 207}, {3, 207}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := longHTMLComments(c.text)
			if diff := cmp.Diff(c.want, got, cmp.AllowUnexported(htmlComment{})); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestLongHTMLCommentsRawHTML keeps fence-looking text in possible HTML
// contexts from hiding comments. HTML block endings are deliberately not
// inferred: an uncertain context keeps comments visible to the scanner.
func TestLongHTMLCommentsRawHTML(t *testing.T) {
	long := "<!--" + strings.Repeat("x", 200) + "-->"
	for _, opener := range []string{
		"<div>", "   <DIV>", "</div>", "<custom-element>",
		"<script>", "<pre>", "<style>", "<textarea>",
		"<?instruction", "<!DECLARATION", "<![CDATA[", "<!-- short -->",
	} {
		for _, fence := range []string{"```", "   ~~~~"} {
			for _, newline := range []string{"\n", "\r\n", "\r"} {
				t.Run(fmt.Sprintf("%s/%s/%q", opener, fence, newline), func(t *testing.T) {
					text := strings.Join([]string{opener, fence, long, fence, "</div>"}, newline)
					want := []htmlComment{{3, 207}}
					if diff := cmp.Diff(want, longHTMLComments(text), cmp.AllowUnexported(htmlComment{})); diff != "" {
						t.Errorf("(-want +got):\n%s", diff)
					}
				})
			}
		}
	}
	for _, tc := range []struct {
		name, text string
		want       []htmlComment
	}{
		{"raw HTML across blank line", "<script>\n\n```\n" + long, []htmlComment{{4, 207}}},
		{"unterminated raw HTML", "<div>\n~~~\n<!--" + strings.Repeat("x", 200), []htmlComment{{3, 204}}},
		{"uncertain HTML ending", "<div>\n</div>\n\n```\n" + long + "\n```", []htmlComment{{5, 207}}},
		{"HTML inside code", "```html\n<div>\n" + long + "\n</div>\n```\n~~~\n" + long + "\n~~~", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, longHTMLComments(tc.text), cmp.AllowUnexported(htmlComment{})); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestLongHTMLCommentsContainers: a comment in a code block inside a list
// item is shown as text and not reported. A fence of a list item never hides
// a comment behind the end of that item, and a structure the scanner cannot
// place keeps every later comment reported.
func TestLongHTMLCommentsContainers(t *testing.T) {
	long := "<!--" + strings.Repeat("x", 200) + "-->"
	at := func(line int) []htmlComment { return []htmlComment{{line, 207}} }
	for _, tc := range []struct {
		name, text string
		want       []htmlComment
	}{
		{"fence in bullet item", "- a\n\n  ```md\n  " + long + "\n  ```\n", nil},
		{"fence in wide ordered item", "10. a\n\n    ```md\n    " + long + "\n    ```\n", nil},
		{"fence in nested item", "- a\n  - b\n    ~~~\n    " + long + "\n    ~~~\n", nil},
		{"fence on the marker line", "- ```md\n  " + long + "\n  ```\n", nil},
		{"fence behind nested markers", "- 1. ```md\n     " + long + "\n     ```\n", nil},
		{"tab after marker", "-\ta\n\n\t```\n\t" + long + "\n\t```\n", nil},
		{"indented code", "text\n\n    " + long + "\n    " + long + "\n", nil},
		{"indented code in item", "- a\n\n      " + long + "\n", nil},
		{"front matter then fence", "---\nname: acme\n---\n```\n" + long + "\n```\n", nil},
		{"byte-order mark then fence", "\ufeff```\n" + long + "\n```\n", nil},

		{"after fence on the marker line", "- ```md\n  x\n  ```\n" + long, at(4)},
		{"item ends inside its fence", "- a\n\n  ```\n  x\n" + long, at(5)},
		{"item ends, second fence closed", "- a\n\n  ```\nb\n```\nx\n```\n" + long, at(8)},
		{"outer item goes on after inner fence", "- a\n  - ```\n  " + long, at(3)},
		{"indented continuation is not code", "a\n    " + long, at(2)},
		{"indented continuation in item is not a fence", "- a\n      ```\n      " + long, at(3)},
		{"lazy continuation", "- a\nb\n  ```\n" + long, at(4)},
		{"deep lazy continuation", "- 10000000. a\n      b\n\n            c\n\n            " + long, at(6)},
		{"item after nested item", "- a\n  - b\n- c\n\n  ```\n  " + long + "\n  ```\n", nil},
		{"number that cannot interrupt a paragraph", "a\n2. ```\n   " + long, at(3)},
		{"empty item", "-\n\n     ```\n  " + long, at(4)},
		{"raw HTML in item", "- <div>\n  ```\n  " + long, at(3)},
		{"raw HTML in item with an unknown list", "- a\nb\n- <pre>\n\nc\n\n```\n" + long, at(8)},
		{"comment over several lines", "a <!--\n```\n-->\n```\n" + long, at(5)},
		{"fence in front matter", "---\na: |\n  ```\n---\n" + long, at(5)},
		{"open front matter", "---\n```\n" + long, at(3)},
		{"footnote", "[^1]: a\n\n    " + long, at(3)},
		{"fence in quote", "> ```\n> " + long + "\n> ```\n", at(2)},
		{"after fence in quote", "> ```\n\n" + long, at(3)},
	} {
		for _, newline := range []string{"\n", "\r\n", "\r"} {
			t.Run(fmt.Sprintf("%s/%q", tc.name, newline), func(t *testing.T) {
				got := longHTMLComments(strings.ReplaceAll(tc.text, "\n", newline))
				if diff := cmp.Diff(tc.want, got, cmp.AllowUnexported(htmlComment{})); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestRedactSpans: a span that overlaps the previous one extends the
// redacted range instead of being skipped, so no byte of either span is
// left in clear; a span past the end is clipped; spans need not come sorted.
func TestRedactSpans(t *testing.T) {
	cases := []struct {
		name string
		ms   []secrets.Match
		want string
	}{
		{"disjoint", []secrets.Match{{Pattern: "a", Start: 1, End: 3}, {Pattern: "b", Start: 5, End: 7}}, "0<secret:a>34<secret:b>789"},
		{"overlap extends", []secrets.Match{{Pattern: "a", Start: 1, End: 4}, {Pattern: "b", Start: 2, End: 7}}, "0<secret:a>789"},
		{"contained", []secrets.Match{{Pattern: "a", Start: 1, End: 6}, {Pattern: "b", Start: 2, End: 4}}, "0<secret:a>6789"},
		{"unsorted", []secrets.Match{{Pattern: "b", Start: 5, End: 7}, {Pattern: "a", Start: 1, End: 3}}, "0<secret:a>34<secret:b>789"},
		{"past the end", []secrets.Match{{Pattern: "a", Start: 8, End: 99}}, "01234567<secret:a>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redactSpans("0123456789", c.ms); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// FuzzHiddenChars: the scanner never panics, reports lines inside the file,
// positive counts, and previews without control or invisible characters. An
// agent document of the same content yields its two nodes or is Unparsed.
func FuzzHiddenChars(f *testing.F) {
	for _, s := range []string{
		skillFixture, commandFixture, "---\na: [\n---\n", "---\n", "- ```!\n\n> ~~~!\n", "\ufeff---\r\na: 1\r\n...\r\n",
		"a\u200bb", "\ufeff\ufeff", tagged("hello"), "\U0001F468\u200d\U0001F469", "\r\n\u202e\r", "\xff\U000E0041",
		"<!--" + strings.Repeat("-", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		lines := strings.Count(s, "\n") + strings.Count(s, "\r") + 1
		for _, h := range hiddenChars(s) {
			if h.line < 1 || h.line > lines || h.count < 1 {
				t.Fatalf("bad entry %+v", h)
			}
			if utf8.RuneCountInString(h.preview) > maxPreviewRunes {
				t.Fatalf("preview too long: %d", utf8.RuneCountInString(h.preview))
			}
			for _, r := range h.preview {
				if !unicode.IsPrint(r) {
					t.Fatalf("preview holds %U", r)
				}
			}
		}
		for _, c := range longHTMLComments(s) {
			if c.line < 1 || c.line > lines || c.length <= maxHTMLCommentRunes {
				t.Fatalf("bad comment %+v", c)
			}
		}
		file := docFile(".claude/skills/s/SKILL.md", "claude-code", s)
		out := ModelDocs(t.Context(), UnitInput{ID: "local/acme", Kind: "repository", Files: []FileInput{file}})
		if len(out.Nodes) != 2 && len(out.Unparsed) != 1 {
			t.Fatalf("%d nodes, %d unparsed", len(out.Nodes), len(out.Unparsed))
		}
	})
}
