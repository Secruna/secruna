// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Form is a replacement form of guard-classification §8.4.
type Form int

// The forms of §8.4. The zero value is the log form, which carries no
// material derived from the value; an unknown form is treated as FormLog.
const (
	// FormLog replaces a span with [REDACTED:<pattern>].
	FormLog Form = iota
	// FormDisplay replaces a span with [REDACTED:<pattern> <first 4>…
	// len=<n> sha256:<8 hex>]; the first 4 characters only for the
	// prefix-bearing patterns.
	FormDisplay
)

// Fingerprint returns the value fingerprint of §8.5: "sha256:" and the
// hexadecimal SHA-256 of the UTF-8 value.
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Redact returns text with every span of the built-in table replaced in the
// display form (scan-engine §5.4 step 3, guard-classification §8.1 step
// 5 and §8.4). It is Default().Redact(text, FormDisplay); a caller that needs
// the log form, a limit or a configured set uses the methods of Set. Spans of
// both profiles are replaced, so a span that Detect reports is replaced
// (S-R1). An assignment KEY=value keeps its key (not_key_of_marker); before
// a colon or a quote, a key name that looks like a random run is replaced too.
// URL userinfo keeps the user name, and a PEM block is replaced from its BEGIN
// line to its END line, because detection spans only the value. When the table does not compile, the whole text is
// replaced (fail closed). The display form carries a prefix and a hash
// prefix of the value, from which a guess of the value can be confirmed; a
// writer of the local log must use
// Default().Redact(text, FormLog) instead (§8.4, NFR-3.8). The size of text is
// not limited; see "Stated limits" in the package documentation.
func Redact(text string) string {
	return Default().Redact(text, FormDisplay)
}

// Redact returns text with every span of the set replaced in form. Disabled
// and allow-listed findings are still replaced (§8.5).
func (s *Set) Redact(text string, form Form) string {
	out, _ := s.redact(text, "", form)
	return out
}

// RedactLimit returns Redact(text, form) truncated to at most limit bytes, on
// a UTF-8 boundary and never inside a replacement token (§8.4). Nothing in the
// result marks the cut; a caller that shows the result as complete text adds its
// own mark. A limit of zero or less gives the empty string.
func (s *Set) RedactLimit(text string, form Form, limit int) string {
	out, tokens := s.redact(text, "", form)
	return truncate(out, tokens, limit)
}

// redactMatches returns the merged spans of both profiles in text, settled:
// the spans that Redact replaces.
func (s *Set) redactMatches(text, keyName string) []Match {
	t, err := s.table()
	return settle(text, func(text string) []Match {
		ms := collectAssignments(t, err, text, keyName, func(span) bool { return true })
		if err != nil || t == nil {
			return ms
		}
		return t.afterDigestWords(text, ms)
	})
}

// digestPositionFilter names the post-filter that exempts a run after a digest word.
const digestPositionFilter = "not_digest_position"

// afterDigestWords adds to ms the runs that not_digest_position left out because of a digest
// word (sha256:, git@) that a span of ms replaces: in the redacted text the word is gone and
// the run is no digest position, so one pass must replace it too. An added run may end in the
// digest word of the next one.
func (t *table) afterDigestWords(text string, ms []Match) []Match {
	var out []Match
	add := func(m Match) {
		if n := len(out); n > 0 && m.Start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, m.End)
			return
		}
		out = append(out, m)
	}
	for i := 0; i <= len(ms); i++ {
		next := len(text) + 1 // start of the next span of ms
		if i < len(ms) {
			next = ms[i].Start
		}
		var run Match
		ok := false
		for len(out) > 0 {
			if run, ok = t.runAfter(text, out[len(out)-1].End); !ok || run.Start >= next {
				break
			}
			add(run)
		}
		if i == len(ms) {
			break
		}
		add(ms[i])
		if ok && run.Start < out[len(out)-1].End {
			add(run) // ms[i] replaces only a part of the run
		}
	}
	return out
}

// runAfter returns the run that follows the span ending at end, with at most the rest of a
// digest word and its separator between them, when a pattern with the digest-position filter
// accepts it without the text of the span. It reads no further than the end of the run.
func (t *table) runAfter(text string, end int) (Match, bool) {
	sep := end
	for sep < len(text) && sep-end < len("sha256") && (isLetter(text[sep]) || isDigit(text[sep])) {
		sep++
	}
	if sep == len(text) || !strings.ContainsRune(":=@", rune(text[sep])) {
		return Match{}, false
	}
	stop := sep + 1
	for stop < len(text) && (isLetter(text[stop]) || isDigit(text[stop]) || strings.IndexByte("+/_=-", text[stop]) >= 0) {
		stop++
	}
	rest := text[end:min(stop+1, len(text))]
	for _, p := range t.patterns {
		if !slices.Contains(p.Post, digestPositionFilter) {
			continue
		}
		loc := p.re.FindStringSubmatchIndex(rest)
		if loc == nil || loc[2*p.group] < 0 {
			continue
		}
		if s, e, ok := p.accept(rest, loc[2*p.group], loc[2*p.group+1]); ok {
			return Match{Pattern: p.ID, Start: end + s, End: end + e}, true
		}
	}
	return Match{}, false
}

// settlePasses bounds the searches of settle. The built-in table needs two or
// three; only a configured pattern can uncover one more match per pass.
const settlePasses = 8

// settle returns the spans that find reports in text and those it reports only
// once these are replaced, so that a second redaction changes nothing: a token
// ends a run that the replaced value continued, which can make the text before
// it match. A span found in the redacted text is mapped back to text, where a
// token stands for the whole span it replaced. When settlePasses searches do
// not settle, the whole text is one span (fail closed). One case stays open:
// a marker with an unknown pattern name before the @ of a URL reads as
// user:password, so each redaction nests a token in it.
func settle(text string, find func(text string) []Match) []Match {
	ms := find(text)
	for range settlePasses - 1 {
		if len(ms) == 0 {
			return ms
		}
		out, tokens := apply(text, ms, FormLog)
		next := slices.Clone(ms)
		for _, m := range find(out) {
			next = append(next, Match{
				Pattern: m.Pattern,
				Start:   sourceOffset(m.Start, ms, tokens, false),
				End:     sourceOffset(m.End, ms, tokens, true),
			})
		}
		next = mergeSpans(text, next)
		if slices.Equal(next, ms) {
			return ms
		}
		ms = next
	}
	return []Match{{Pattern: ms[0].Pattern, Start: 0, End: len(text)}}
}

// sourceOffset maps offset i of a redacted text to the text it was made from;
// tokens[k] replaced ms[k]. An offset inside a token gives the start of its
// span, or the end when end is set.
func sourceOffset(i int, ms []Match, tokens [][2]int, end bool) int {
	shift := 0
	for k, tk := range tokens {
		if i <= tk[0] {
			break
		}
		if i < tk[1] {
			if end {
				return ms[k].End
			}
			return ms[k].Start
		}
		shift = ms[k].End - tk[1]
	}
	return i + shift
}

// redact returns the redacted text and the byte ranges of its replacement
// tokens. TestRedactionMarkerNegativeControl (internal/guard) replaces the
// line that sets ms to switch the redactor off; change the two together.
func (s *Set) redact(text, keyName string, form Form) (string, [][2]int) {
	ms := s.redactMatches(text, keyName)
	return apply(text, ms, form)
}

// apply replaces the spans ms of text in form and returns the result and the
// byte ranges of its tokens. collect returns sorted spans that do not
// overlap; apply does not rely on it (mergeSpans), so that every byte of every
// span is replaced and nothing panics. An empty span still becomes a token
// (fail closed: the invalid-table match of an empty text).
func apply(text string, ms []Match, form Form) (string, [][2]int) {
	merged := mergeSpans(text, ms)
	if len(merged) == 0 {
		return text, nil
	}
	var b strings.Builder
	tokens := make([][2]int, 0, len(merged))
	last := 0
	for _, m := range merged {
		b.WriteString(text[last:m.Start])
		start := b.Len()
		b.WriteString(replacement(form, m.Pattern, text[m.Start:m.End]))
		tokens = append(tokens, [2]int{start, b.Len()})
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), tokens
}

// mergeSpans returns ms sorted by start and without overlaps: an inverted span
// is turned round, each span is clamped into text, and overlapping spans are
// merged, the earlier keeping its pattern.
func mergeSpans(text string, ms []Match) []Match {
	clamp := func(i int) int { return min(max(i, 0), len(text)) }
	spans := make([]Match, 0, len(ms))
	for _, m := range ms {
		s, e := clamp(min(m.Start, m.End)), clamp(max(m.Start, m.End))
		spans = append(spans, Match{Pattern: m.Pattern, Start: s, End: e})
	}
	if len(spans) == 0 {
		return nil
	}
	slices.SortStableFunc(spans, func(a, b Match) int { return a.Start - b.Start })
	merged := spans[:1]
	for _, m := range spans[1:] {
		if last := &merged[len(merged)-1]; m.Start < last.End {
			last.End = max(last.End, m.End)
			continue
		}
		merged = append(merged, m)
	}
	return merged
}

// displayFormExpr matches, at the start of a text, a token of the display
// form followed by a closing brace. Group 1 is the pattern name, group 2 the
// prefix. The length has at most seven digits, so no slot but the pattern
// name holds eight free characters; isDisplayToken checks the name.
const displayFormExpr = `^\[REDACTED:([A-Za-z0-9_.:-]{1,80}) (?:([^\s\]]{1,4})… )?len=[1-9][0-9]{0,6} sha256:[0-9a-f]{8}\]\}`

// isDisplayToken reports whether text starts with a display-form token that
// Redact could have written with t, followed by a closing brace: its pattern
// name is a pattern of t, and it has a prefix exactly when that pattern is
// prefix-bearing. Text that only resembles a token is not one.
func (t *table) isDisplayToken(text string) bool {
	m := t.token.FindStringSubmatchIndex(text)
	if m == nil {
		return false
	}
	name := text[m[2]:m[3]]
	if prefixBearing(name) != (m[4] >= 0) {
		return false
	}
	return slices.ContainsFunc(t.patterns, func(p compiledPattern) bool { return p.ID == name })
}

// maxMarker bounds the length of a redaction marker in either form, in bytes.
const maxMarker = 200

// isMarker reports whether text starts with a complete marker that Redact could have written
// with t, in the log or the display form.
func (t *table) isMarker(text string) bool {
	const open = "[REDACTED:"
	if !strings.HasPrefix(text, open) {
		return false
	}
	end := strings.IndexByte(text[:min(len(text), maxMarker)], ']')
	if end < 0 {
		return false
	}
	return slices.ContainsFunc(t.patterns, func(p compiledPattern) bool { return p.ID == text[len(open):end] }) ||
		t.isDisplayToken(text[:end+1]+"}")
}

// replacement returns the token that replaces value, a span of pattern, in
// form.
func replacement(form Form, pattern, value string) string {
	if form != FormDisplay {
		return "[REDACTED:" + pattern + "]"
	}
	sum := Summarise(pattern, value)
	prefix := ""
	if sum.Prefix4 != "" {
		prefix = sum.Prefix4 + "… "
	}
	return "[REDACTED:" + pattern + " " + prefix + "len=" + strconv.Itoa(sum.Length) + " sha256:" + sum.SHA256Prefix + "]"
}

// truncate cuts out to at most limit bytes, back to a UTF-8 boundary and, when
// the cut falls inside a token, back to the start of that token.
func truncate(out string, tokens [][2]int, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(out) <= limit {
		return out
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	for _, tk := range tokens {
		if tk[0] < cut && cut < tk[1] {
			cut = tk[0]
			break
		}
	}
	return out[:cut]
}
