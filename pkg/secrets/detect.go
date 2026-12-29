// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// InvalidTable is the pattern name of the match that Detect returns, over the
// whole value, when the pattern table does not compile. Detection fails
// closed: the value is treated as a secret.
const InvalidTable = "invalid_pattern_table"

// Match is one detected secret: the pattern family and the byte span
// [Start, End) of the secret in the value. It carries neither the value nor
// anything derived from it; Fingerprint(value[m.Start:m.End]) is the
// fingerprint of a match.
type Match struct {
	Pattern    string
	Start, End int
}

// filter checks or adjusts a span [s, e) of text; ok false rejects it.
type filter func(text string, s, e int) (ns, ne int, ok bool)

type compiledPattern struct {
	Pattern
	re       *lazyRegexp
	group    int
	filters  []filter
	literals [][]string // see patternFacts
	hints    []string   // see patternFacts
	run      *asciiRun
	tail     int // see assignmentTail
}

type table struct {
	patterns     []compiledPattern
	index        literalIndex // the literals of the patterns
	placeholders []*lazyRegexp
	// token matches a display-form token and the closing brace of the
	// ${VAR:-default} it stands in.
	token *lazyRegexp
	// pemLine matches a BEGIN or END line of a private-key block; group 1 is
	// BEGIN or END, group 2 the key type. It is compiled when a block is found.
	pemLine *lazyRegexp
}

// builtin is the built-in table, whose expressions are compiled when a text
// needs them. An error makes Detect and IsReference fail closed.
var builtin = sync.OnceValues(func() (*table, error) { //nolint:gochecknoglobals // immutable compiled table, built once on first use
	return compileTable(Patterns(), placeholderExprs())
})

// compileTable prepares patterns and placeholder expressions. An expression
// that does not compile, a pattern without group s and an unknown post-filter
// are errors. No error repeats an expression. The built-in expressions, which
// the tests compile, are compiled on first use; any other is compiled here.
func compileTable(ps []Pattern, placeholders []string) (*table, error) {
	t := &table{token: &lazyRegexp{expr: displayFormExpr}, pemLine: &lazyRegexp{expr: pemLineExpr}}
	known := slices.Equal(placeholders, placeholderExprs())
	for _, expr := range placeholders {
		re, err := newRegexp(expr, known)
		if err != nil {
			return nil, fmt.Errorf("placeholder: %s", syntaxCode(err))
		}
		t.placeholders = append(t.placeholders, re)
	}
	builtins := builtinFacts()
	for _, p := range ps {
		expr := expandKeys(p)
		i := slices.IndexFunc(builtins, func(f patternFacts) bool { return f.expr == expr })
		re, err := newRegexp(expr, i >= 0)
		if err != nil {
			return nil, fmt.Errorf("pattern %s: %s", p.ID, syntaxCode(err))
		}
		var facts patternFacts
		if i >= 0 {
			facts = builtins[i]
		} else if facts, err = analyse(p); err != nil {
			return nil, fmt.Errorf("pattern %s: %s", p.ID, syntaxCode(err))
		}
		cp := compiledPattern{Pattern: p, re: re, group: facts.group, literals: facts.literals, hints: facts.hints, run: facts.run(), tail: assignmentTail(p)}
		for _, set := range cp.literals {
			for _, lit := range set {
				t.index.add(lit)
			}
		}
		if cp.group < 0 {
			return nil, fmt.Errorf("pattern %s: no group s", p.ID)
		}
		if p.Profile != "" && p.Profile != ProfileDetect && p.Profile != ProfileRedact {
			return nil, fmt.Errorf("pattern %s: unknown profile", p.ID)
		}
		for _, name := range p.Post {
			f, err := t.filter(name)
			if err != nil {
				return nil, fmt.Errorf("pattern %s: %w", p.ID, err)
			}
			cp.filters = append(cp.filters, f)
		}
		t.patterns = append(t.patterns, cp)
	}
	return t, nil
}

// syntaxCode returns the reason in a regexp error without the expression, which
// a policy author may have written around a secret.
func syntaxCode(err error) string {
	var se *syntax.Error
	if errors.As(err, &se) {
		return se.Code.String()
	}
	return "invalid expression"
}

// Detect returns the secrets in value with the built-in table, sorted by
// start and then table order, with overlapping spans merged
// (guard-classification §8.1). keyName is the name of the key that holds
// value, if any ("" when there is none); patterns with key hints also match
// value as the literal of keyName. Patterns of the redact profile are never
// reported. Detect makes no network call and validates nothing with a
// provider (FR-1.8).
func Detect(value, keyName string) []Match {
	return Default().Detect(value, keyName)
}

// collect returns the merged spans in value of the patterns that keep
// accepts. When the table does not compile, it returns the whole value as one
// span (fail closed).
func collect(t *table, err error, value, keyName string, keep func(sp span) bool) []Match {
	if err != nil || t == nil {
		return []Match{{Pattern: InvalidTable, Start: 0, End: len(value)}}
	}
	found := t.find(value, 0, false)
	if keyName != "" {
		prefix := keyName + "="
		for _, f := range t.find(prefix+value, len(prefix), true) {
			f.start -= len(prefix)
			f.end -= len(prefix)
			found = append(found, f)
		}
	}
	return merge(t, slices.DeleteFunc(found, func(sp span) bool { return !keep(sp) }))
}

type span struct{ idx, start, end int }

// Window and overlap of the scan of long inputs (§8.1, S-R5).
const (
	scanWindow  = 256 << 10
	scanOverlap = 4 << 10
)

// find runs every pattern over text and returns the accepted spans that start
// at or after from. keyed limits the run to patterns with key hints. Text
// over scanWindow bytes is walked in windows that overlap by scanOverlap;
// searches and post-filters see the rest of the text (see findIn), and a span
// is reported once. resume holds, per pattern, where its next search starts.
func (t *table) find(text string, from int, keyed bool) []span {
	return t.findPossible(text, from, keyed, t.possible(text))
}

// findPossible is find for the patterns that possible names; the expressions
// still decide every candidate against the full raw input.
func (t *table) findPossible(text string, from int, keyed bool, possible []bool) []span {
	if !slices.Contains(possible, true) {
		return nil
	}
	var out []span
	seen := map[span]bool{}
	resume := make([]int, len(t.patterns))
	for i := range resume {
		if !possible[i] {
			resume[i] = len(text) + 1
		}
	}
	for lo := 0; ; lo += scanWindow - scanOverlap {
		hi := min(lo+scanWindow, len(text))
		for _, sp := range t.findIn(text, lo, hi, from, keyed, resume) {
			if !seen[sp] {
				seen[sp] = true
				out = append(out, sp)
			}
		}
		if hi == len(text) {
			return out
		}
	}
}

// findIn runs the searches of every pattern that start in text[lo:hi]. Each
// search runs on the rest of the text, not on the window: a match may need
// context before the next window and bytes after this one, and a window end
// must not stand in for the end of input. Nor does a window start stand in for
// the start of input or a word boundary: a search goes on from resume, which
// the previous window left past its own end. The result therefore equals a scan
// without windows (S-R1); the windows only partition where the
// searches start. resume records, per pattern, where its next search starts
// when that is past hi (len(text)+1 when no match is left).
func (t *table) findIn(text string, lo, hi, from int, keyed bool, resume []int) []span {
	var out []span
	for i, p := range t.patterns {
		if keyed && len(p.KeyHints) == 0 {
			continue
		}
		for pos := max(lo, resume[i]); pos <= hi; {
			loc := p.re.FindStringSubmatchIndex(text[pos:])
			if loc == nil {
				resume[i] = len(text) + 1 // no match of p in the rest of the text
				break
			}
			s, e := loc[2*p.group], loc[2*p.group+1]
			next := pos + loc[1]
			if s >= 0 {
				s, e = pos+s, pos+e
				next = e // resume after the end of the group s (§8.1 step 1)
				ns, ne, ok := p.accept(text, s, e)
				if ok && ns < from && e > from && strings.Trim(text[ns:from], "=") == "" {
					// The key name ends in its own separator, as in "password=":
					// the span starts at the "=" added before the value.
					ns, ne, ok = p.accept(text, from, e)
				}
				if ok && ns >= from {
					out = append(out, span{idx: i, start: ns, end: ne})
					// A filter that extended the span covered every match of p
					// inside it. Resuming after it gives the same merged spans
					// and keeps many BEGIN lines from costing quadratic time.
					next = max(next, ne)
					if ne == len(text) {
						resume[i] = len(text) + 1 // the span covers the rest of the text
						break
					}
				} else if ok && e > from {
					// The rest of the key name was taken for the secret, as in
					// "auth signing_key=…": search again from there, so that the
					// value is checked against the last key word too.
					next = s
				}
				if !ok && p.ID == "jwt" {
					next = s + strings.IndexByte(text[s:e], '.') // the header may be the next segment
				}
			}
			if next <= pos {
				next = pos + 1
			}
			pos = next
			resume[i] = pos
		}
	}
	return out
}

// requiredLiterals returns alternatives of which at least one must occur in
// every match. A nil result disables the prefilter. Optional or unsupported
// syntax never justifies rejecting input; concatenation needs only one child,
// while alternation needs a necessary literal from every branch.
func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary, syntax.OpStar, syntax.OpQuest:
		return nil
	case syntax.OpLiteral:
		if len(re.Rune) > 0 {
			return []string{foldLiteral(string(re.Rune))}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		score := 0
		for _, sub := range re.Sub {
			literals := requiredLiterals(sub)
			shortest := 0
			for i, lit := range literals {
				if i == 0 || len(lit) < shortest {
					shortest = len(lit)
				}
			}
			if shortest > score {
				best, score = literals, shortest
			}
		}
		return best
	case syntax.OpAlternate:
		var literals []string
		for _, sub := range re.Sub {
			next := requiredLiterals(sub)
			if len(next) == 0 || len(literals)+len(next) > 64 {
				return nil
			}
			literals = append(literals, next...)
		}
		return literals
	}
	return nil
}

// asciiRun is a mandatory run of bytes. A class with characters outside ASCII,
// also one that case folding introduced, admits every byte from 128 on: that
// only lets more texts through to the regexp.
type asciiRun struct {
	bytes [256]bool
	min   int
}

func requiredRun(re *syntax.Regexp) *asciiRun {
	if re.Op == syntax.OpRepeat && re.Min >= 8 && re.Sub[0].Op == syntax.OpCharClass {
		run := &asciiRun{min: re.Min}
		rs := re.Sub[0].Rune
		for i := 0; i < len(rs); i += 2 {
			for r := rs[i]; r <= min(rs[i+1], 127); r++ {
				run.bytes[r] = true
			}
			for c := 128; c < 256 && rs[i+1] >= 128; c++ {
				run.bytes[c] = true // a character outside ASCII has two bytes or more, all of these
			}
		}
		return run
	}
	if re.Op == syntax.OpCapture || re.Op == syntax.OpPlus || (re.Op == syntax.OpRepeat && re.Min > 0) {
		return requiredRun(re.Sub[0])
	}
	if re.Op == syntax.OpConcat {
		var best *asciiRun
		for _, sub := range re.Sub {
			run := requiredRun(sub)
			if run != nil && (best == nil || run.min > best.min) {
				best = run
			}
		}
		return best
	}
	return nil
}

// possible reports whether text holds the run. It reads each stretch of min
// bytes from its end: a byte outside the class rules out every stretch that
// holds it.
func (r *asciiRun) possible(text string) bool {
	if r == nil {
		return true
	}
	for start := 0; start+r.min <= len(text); {
		i := start + r.min - 1
		for i >= start && r.bytes[text[i]] {
			i--
		}
		if i < start {
			return true
		}
		start = i + 1
	}
	return false
}

// Canonical simple folding preserves RE2's Unicode case equivalence (including
// Kelvin sign and long s). Folding case-sensitive patterns only admits extra
// candidates; the regexp still uses the original text and byte offsets.
func foldLiteral(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 128 {
			if r >= 'a' && r <= 'z' {
				return r - ('a' - 'A')
			}
			return r
		}
		least := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			least = min(least, next)
		}
		return least
	}, text)
}

// accept applies the post-filters and the minimum length to a span.
func (p *compiledPattern) accept(text string, s, e int) (int, int, bool) {
	for _, f := range p.filters {
		var ok bool
		if s, e, ok = f(text, s, e); !ok {
			return 0, 0, false
		}
	}
	v := text[s:e]
	for _, pre := range p.Prefixes {
		if strings.HasPrefix(v, pre) {
			v = v[len(pre):]
			break
		}
	}
	return s, e, e > s && len(v) >= p.MinLen
}

// merge sorts spans by start and table order and merges overlapping spans:
// the earlier-starting span keeps its pattern and extends to the later end.
func merge(t *table, spans []span) []Match {
	slices.SortStableFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.idx - b.idx
	})
	var out []Match
	for _, sp := range spans {
		if n := len(out); n > 0 && sp.start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, sp.end)
			continue
		}
		out = append(out, Match{Pattern: t.patterns[sp.idx].ID, Start: sp.start, End: sp.end})
	}
	return out
}

// filter returns the post-filter named name (§8.1).
func (t *table) filter(name string) (filter, error) {
	arg := ""
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name, arg = name[:i], name[i+1:]
	}
	switch name {
	case "pem_extend_to_end":
		return t.pemExtend, nil
	case "not_prefix":
		if arg == "" {
			return nil, errors.New("not_prefix needs a prefix")
		}
		return func(text string, s, e int) (int, int, bool) {
			return s, e, !strings.HasPrefix(text[s:e], arg)
		}, nil
	case "jwt_header_json":
		return jwtHeader, nil
	case "not_reference":
		return t.notReference, nil
	case "after_marker":
		return t.afterMarker, nil
	case "not_key_of_marker":
		return func(text string, s, e int) (int, int, bool) {
			return s, e, !strings.HasSuffix(text[s:e], "=") || !t.isMarker(text[e:])
		}, nil
	case "not_plain_identifier":
		return func(text string, s, e int) (int, int, bool) { return s, e, !isPlainIdentifier(text[s:e]) }, nil
	case "not_uuid":
		return func(text string, s, e int) (int, int, bool) { return s, e, !isUUID(text[s:e]) }, nil
	case "hex_digest_needs_assignment":
		return hexDigestNeedsAssignment, nil
	case "not_hex_digest":
		return func(text string, s, e int) (int, int, bool) { return s, e, !isHexDigest(text[s:e]) }, nil
	case digestPositionFilter:
		return notDigestPosition, nil
	case "entropy_min":
		bits, err := strconv.ParseFloat(arg, 64)
		if err != nil {
			return nil, fmt.Errorf("entropy_min: %w", err)
		}
		return func(text string, s, e int) (int, int, bool) { return s, e, entropy(text[s:e]) >= bits }, nil
	}
	return nil, fmt.Errorf("unknown post-filter %q", name)
}

// pemLineExpr matches a BEGIN or END line of a private-key block.
const pemLineExpr = `-----(BEGIN|END) (` + pemKeyType + `)-----`

// pemExtend extends the span of a BEGIN line to the end of the first later END
// line of the same key type, or to the end of input when there is none. An END
// line of another type does not end the block. A block of another type that
// begins inside the span extends it to its own END line, so that the span is
// the merge of all blocks that overlap.
func (t *table) pemExtend(text string, s, e int) (int, int, bool) {
	open := map[string]bool{text[s+len("-----BEGIN ") : e-len("-----")]: true}
	for pos := e; ; {
		loc := t.pemLine.FindStringSubmatchIndex(text[pos:])
		if len(open) == 0 && (loc == nil || loc[0] > 0 || text[pos+loc[2]] != 'B') {
			return s, pos + len("-----"), true
		}
		if loc == nil {
			return s, len(text), true
		}
		typ := text[pos+loc[4] : pos+loc[5]]
		if text[pos+loc[2]:pos+loc[3]] == "BEGIN" {
			open[typ] = true
			pos += loc[1]
			continue
		}
		delete(open, typ)
		// The closing dashes can also open the next line.
		pos += loc[1] - len("-----")
	}
}

// jwtHeader accepts a span whose first segment decodes to a JSON object with
// an alg member.
func jwtHeader(text string, s, e int) (int, int, bool) {
	seg, _, _ := strings.Cut(text[s:e], ".")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
	if err != nil {
		return 0, 0, false
	}
	var hdr map[string]json.RawMessage
	if json.Unmarshal(raw, &hdr) != nil {
		return 0, 0, false
	}
	_, ok := hdr["alg"]
	return s, e, ok
}

// notReference rejects a reference or placeholder. For ${VAR:-default} it
// narrows the span to the default, the innermost one of ${A:-${B:-default}},
// which must be a literal of at least 8 characters. A default that Redact already replaced in the display form is
// a reference too: that token holds spaces, so the span ends inside it and
// lacks the closing brace. Only a complete token of a pattern of the table,
// followed by the brace, counts (isDisplayToken); anything else is checked as
// a literal.
func (t *table) notReference(text string, s, e int) (int, int, bool) {
	v := text[s:e]
	if d, off, ok := defaultOf(v); ok {
		for in, o, nested := defaultOf(d); nested; in, o, nested = defaultOf(d) {
			d, off = in, off+o
		}
		if len(d) < 8 || t.isReference(d) {
			return 0, 0, false
		}
		return s + off, s + off + len(d), true
	}
	for off := 0; strings.HasPrefix(v[off:], "${"); {
		name, _, ok := strings.Cut(v[off:], ":-")
		if !ok || strings.ContainsRune(name, '}') {
			break
		}
		off += len(name) + len(":-")
		if t.isDisplayToken(text[s+off:]) {
			return 0, 0, false
		}
	}
	return s, e, !t.isReference(v)
}

// afterMarker corrects a URL password whose separator is the colon inside a
// log-form redaction marker: https://u[REDACTED:jwt]@h has only a user name.
// It narrows the span to the text after the first colon outside a marker and
// rejects it when there is none. Only a complete marker of a pattern of the
// table counts; anything else stays a password.
func (t *table) afterMarker(text string, s, e int) (int, int, bool) {
	const open = "[REDACTED:"
	for pos := s; strings.HasSuffix(text[:pos], open); {
		id, _, closed := strings.Cut(text[pos:e], "]")
		if !closed || !slices.ContainsFunc(t.patterns, func(p compiledPattern) bool { return p.ID == id }) {
			break
		}
		pos += len(id) + 1
		colon := strings.IndexByte(text[pos:e], ':')
		if colon < 0 {
			return 0, 0, false
		}
		pos += colon + 1
		s = pos
	}
	return s, e, true
}

// hexDigestNeedsAssignment rejects a hexadecimal span of exactly 32, 40, 64 or
// 128 characters unless an assignment (= or :) precedes it (S-R3).
func hexDigestNeedsAssignment(text string, s, e int) (int, int, bool) {
	if !isHexDigest(text[s:e]) {
		return s, e, true
	}
	before := strings.TrimRight(text[:s], " \t\"'")
	return s, e, strings.HasSuffix(before, "=") || strings.HasSuffix(before, ":")
}

// isHexDigest reports a hexadecimal run of exactly 32, 40, 64 or 128
// characters (S-R3).
func isHexDigest(v string) bool {
	return isHex(v) && slices.Contains([]int{32, 40, 64, 128}, len(v))
}

// notDigestPosition rejects a span after sha1, sha256, sha512, md5, git,
// commit or digest followed by :, = or @ (§8.1).
func notDigestPosition(text string, s, e int) (int, int, bool) {
	before := text[:s]
	if before == "" || !strings.ContainsRune(":=@", rune(before[len(before)-1])) {
		return s, e, true
	}
	word := strings.ToLower(before[max(0, len(before)-7) : len(before)-1])
	for _, w := range []string{"sha1", "sha256", "sha512", "md5", "git", "commit", "digest"} {
		if strings.HasSuffix(word, w) {
			return 0, 0, false
		}
	}
	return s, e, true
}

// entropy returns the Shannon entropy of v in bits per byte.
func entropy(v string) float64 {
	if v == "" {
		return 0
	}
	var counts [256]int
	for i := range len(v) {
		counts[v[i]]++
	}
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(len(v))
			h -= p * math.Log2(p)
		}
	}
	return h
}

func isHex(v string) bool {
	for i := range len(v) {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return v != ""
}
