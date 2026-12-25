// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"fmt"
	"html"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// marker is one claim marker and the text it marks.
type marker struct {
	file string
	line int
	id   string
	text string
}

type scanResult struct {
	findings []finding
	markers  []marker
	quoted   int
}

// scanned says whether a repository path is one of the texts of
// claims-register.md §4, and whether it carries claim markers.
func scanned(file, register string) (scan, withMarkers bool) {
	under := func(prefix string) bool { return strings.HasPrefix(file, prefix) }
	base := path.Base(file)

	switch {
	case file == register:
		return false, false
	case under("internal/guard/compile/testdata/"):
		return true, false
	case !strings.Contains(file, "/") && (base == "README.md" || base == "PRIVACY.md" || base == "SECURITY.md" || base == "CHANGELOG.md"),
		under("docs/") && strings.HasSuffix(file, ".md"),
		under("integrations/") && (base == "README.md" || base == "action.yml" || strings.HasSuffix(base, ".json")),
		(under("internal/cli/") || under("internal/guard/")) && strings.HasPrefix(base, "messages") &&
			strings.HasSuffix(base, ".go") && !strings.HasSuffix(base, "_test.go"),
		under("site/"):
		return true, true
	default:
		return false, false
	}
}

// scanText finds the forbidden phrases outside quoted prohibitions and, when
// withMarkers is set, the claim markers with their marked text.
func scanText(file, text string, words []string, withMarkers bool) scanResult {
	var result scanResult

	lines := splitLines(text)
	claimMarker := regexp.MustCompile(`<!--\s*claim:\s+([^\s>]+)\s*-->|//\s*claim:\s+(\S+)|data-claim="([^"]*)"`)

	hits, count := forbiddenHits(file, lines, words)
	result.quoted = count

	for _, hit := range hits {
		result.findings = append(result.findings, finding{
			Code: "CLAIM005", File: file, Line: hit.line, Message: fmt.Sprintf("forbidden phrase %q", hit.word),
		})
	}

	for i, line := range lines {
		if !withMarkers {
			continue
		}

		for _, groups := range claimMarker.FindAllStringSubmatch(line, -1) {
			m := marker{file: file, line: i + 1, id: groups[1] + groups[2] + groups[3]}

			if rest := claimMarker.ReplaceAllString(line, ""); strings.TrimSpace(rest) != "" {
				m.text = rest
			} else {
				block := make([]bool, len(lines))
				markBlock(lines, i+1, block)

				var below []string

				for j, in := range block {
					if in {
						below = append(below, lines[j])
					}
				}

				m.text = strings.Join(below, "\n")
			}

			result.markers = append(result.markers, m)
		}
	}

	return result
}

// splitLines splits a text into lines without their line ends.
func splitLines(text string) []string {
	return strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
}

// forbiddenHits returns the entries of words that the lines of a file use
// outside a quoted prohibition, and the number of claims:quote markers that
// quote something.
func forbiddenHits(file string, lines, words []string) (hits []hit, count int) {
	published, quoted, count := quotedLines(lines)
	words = wordsFor(file, words)

	hits = matches(published, quoted, words)
	if holdsStringLiterals(file) {
		// Both readings count, so that decoding never hides a phrase.
		for _, h := range matches(decodeEscapes(published), quoted, words) {
			if !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		}
	}

	return hits, count
}

// quotedLines applies the claims:quote markers: published is the lines without
// the text that a marker quotes on its own line, quoted marks the lines that a
// marker exempts whole, and count is the number of markers that quote
// something.
func quotedLines(lines []string) (published []string, quoted []bool, count int) {
	quoteMarker := regexp.MustCompile(`<!--\s*claims:quote\s*-->|//\s*claims:quote\b`)
	quoted = make([]bool, len(lines))
	published = slices.Clone(lines)

	for i, line := range lines {
		at := quoteMarker.FindStringIndex(line)
		if quoted[i] || at == nil {
			continue
		}

		// The marker quotes what follows it: the rest of its line or, on its own
		// line, the block below. After a text it quotes nothing.
		before, after := line[:at[0]], line[at[1]:]

		switch {
		case strings.TrimSpace(after) != "":
			count++
			published[i] = before + string(stop)
		case strings.TrimSpace(before) == "":
			count++
			quoted[i] = true
			markBlock(lines, i+1, quoted)
		}
	}

	return published, quoted, count
}

// holdsStringLiterals says whether the strings of a file may spell a character
// as an escape sequence.
func holdsStringLiterals(file string) bool {
	switch path.Ext(file) {
	case ".go", ".js", ".json", ".ts", ".tsx", ".yaml", ".yml":
		return true
	default:
		return false
	}
}

// escape is an escape sequence of a string literal. An escaped backslash is
// matched as well, so that what follows it is not read as an escape.
var escape = regexp.MustCompile(`\\(?:\\|[nrt]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})`)

// decodeEscapes returns the lines with each escape sequence replaced by the
// character it stands for; an escaped line break or tab becomes a space.
func decodeEscapes(lines []string) []string {
	decoded := make([]string, len(lines))

	for i, line := range lines {
		decoded[i] = escape.ReplaceAllStringFunc(line, func(sequence string) string {
			switch sequence[1] {
			case '\\':
				return sequence
			case 'n', 'r', 't':
				return " "
			}

			code, err := strconv.ParseUint(sequence[2:], 16, 32)
			if err != nil || code > unicode.MaxRune {
				return sequence
			}

			return string(rune(code))
		})
	}

	return decoded
}

// Forbidden returns "<line>: <entry>" for each entry of words that text uses
// outside a quoted prohibition, with the same matching and the same
// claims:quote rule as the check (claims-register.md §5). Other packages use
// it to apply a word list of their own to a document.
func Forbidden(file, text string, words []string) []string {
	var found []string

	hits, _ := forbiddenHits(file, splitLines(text), words)

	for _, hit := range hits {
		found = append(found, fmt.Sprintf("%d: %s", hit.line, hit.word))
	}

	return found
}

// wordsFor returns the entries that apply to a file. The generated rule pages
// docs/scan/rules/*.md skip the entry "sandbox" only, because they name the
// clients' own isolation settings (claims-register.md §5 rule 4).
func wordsFor(file string, words []string) []string {
	if ok, _ := path.Match("docs/scan/rules/*.md", file); !ok {
		return words
	}

	kept := make([]string, 0, len(words))

	for _, word := range words {
		if word != "sandbox" {
			kept = append(kept, word)
		}
	}

	return kept
}

// markBlock sets in[i] for the block that starts at line from: a fenced code
// block up to its closing fence, or else the lines up to the next blank line.
// A fence that never closes marks nothing, so that one marker cannot exempt
// the rest of the file.
func markBlock(lines []string, from int, in []bool) {
	if from >= len(lines) {
		return
	}

	first := strings.TrimSpace(lines[from])
	if strings.HasPrefix(first, "```") || strings.HasPrefix(first, "~~~") {
		fence := first[:3]

		for j := from + 1; j < len(lines); j++ {
			if strings.HasPrefix(strings.TrimSpace(lines[j]), fence) {
				for k := from; k <= j; k++ {
					in[k] = true
				}

				return
			}
		}

		return
	}

	for j := from; j < len(lines) && strings.TrimSpace(lines[j]) != ""; j++ {
		in[j] = true
	}
}

// hit is one forbidden entry found at a line (1-based) of a text.
type hit struct {
	line int
	word string
}

// stop is put in place of quoted text: no phrase matches across it.
const stop = '\x00'

// hyphens are the characters that read as a hyphen inside a word: hyphen-minus,
// hyphen, non-breaking hyphen, figure dash, en dash and minus sign.
const hyphens = "-\u2010\u2011\u2012\u2013\u2212"

// fold lower-cases text and removes what renders or prints a phrase without
// spelling it: line breaks, hyphens and short dashes become one space, Markdown emphasis and
// code marks and invisible format characters go, and a string concatenation
// such as "can " + "never" is joined. at[i] is the line of the rune out[i].
func fold(text []rune, lineOf []int) (out []rune, at []int) {
	for i := 0; i < len(text); i++ {
		r := text[i]

		if next, ok := concatenation(text, i); ok {
			i = next

			continue
		}

		switch {
		case unicode.Is(unicode.Cf, r), strings.ContainsRune("*_`~", r):
			continue
		case strings.ContainsRune(hyphens, r) || unicode.IsSpace(r):
			if len(out) == 0 || out[len(out)-1] != ' ' {
				out, at = append(out, ' '), append(at, lineOf[i])
			}
		default:
			out, at = append(out, unicode.ToLower(r)), append(at, lineOf[i])
		}
	}

	return out, at
}

// concatenation reports whether a closing quote at text[i] is followed by
// "+" and an opening quote, and returns the index of that opening quote.
func concatenation(text []rune, i int) (int, bool) {
	quote := func(r rune) bool { return r == '"' || r == '\'' || r == '`' }
	if !quote(text[i]) {
		return 0, false
	}

	skip := func(j int) int {
		for j < len(text) && unicode.IsSpace(text[j]) {
			j++
		}

		return j
	}

	j := skip(i + 1)
	if j >= len(text) || text[j] != '+' {
		return 0, false
	}

	if j = skip(j + 1); j >= len(text) || !quote(text[j]) {
		return 0, false
	}

	return j, true
}

// matches returns the entries of words found in the lines that are not
// quoted, in line order. HTML entities are read as the characters they render.
// The lines are scanned as one folded text, so a phrase
// wrapped over a line break is found at the line where it starts. A match is
// case-insensitive and starts at a word boundary; an entry of several words
// also ends at one, a one-word entry is a stem.
func matches(lines []string, quoted []bool, words []string) []hit {
	var raw []rune

	var lineOf []int

	for i, line := range lines {
		if quoted[i] {
			raw, lineOf = append(raw, stop), append(lineOf, i+1)

			continue
		}

		for _, r := range html.UnescapeString(dropFlags(line)) + "\n" {
			raw, lineOf = append(raw, r), append(lineOf, i+1)
		}
	}

	text, at := fold(raw, lineOf)

	var found []hit

	seen := map[hit]bool{}

	for _, word := range words {
		// A one-word entry stays a stem even when it holds a hyphen; the hyphen
		// matches a space, a hyphen or nothing ("tamper-proof", "tamperproof").
		phrase := strings.Contains(word, " ")

		for _, form := range []string{word, strings.ReplaceAll(word, "-", "")} {
			entry, _ := fold([]rune(form), make([]int, len([]rune(form))))
			if entry = []rune(strings.TrimSpace(string(entry))); len(entry) == 0 {
				continue
			}

			for start := 0; start+len(entry) <= len(text); start++ {
				if !equal(text[start:start+len(entry)], entry) || (start > 0 && isWordRune(text[start-1])) {
					continue
				}

				if end := start + len(entry); phrase && end < len(text) && isWordRune(text[end]) {
					continue
				}

				if h := (hit{line: at[start], word: word}); !seen[h] {
					seen[h] = true
					found = append(found, h)
				}
			}
		}
	}

	sort.SliceStable(found, func(a, b int) bool { return found[a].line < found[b].line })

	return found
}

// flagToken is a command-line flag ("--dangerously-bypass-approvals-and-sandbox")
// at the start of a line or after a rune that is neither a word rune nor a
// hyphen.
var flagToken = regexp.MustCompile(`(^|[^\p{L}\p{N}_-])--[\p{L}\p{N}][\p{L}\p{N}_-]*`)

// dropFlags replaces every command-line flag token of a line by one space: the
// words of a flag are the quoted name of a real option, not a claim.
// A phrase around the flag is still joined and matched.
func dropFlags(line string) string {
	return flagToken.ReplaceAllString(line, "$1 ")
}

func equal(a, b []rune) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// normalise removes Markdown emphasis, reads the escaped pipe of a table cell
// as a pipe and collapses whitespace.
func normalise(text string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("*", "", "_", "", `\|`, "|").Replace(text)), " ")
}
