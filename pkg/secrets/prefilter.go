// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// lazyRegexp is an expression that is compiled when it is first searched. Every hook call is a
// new process, and most texts hold no candidate of most patterns.
type lazyRegexp struct {
	expr string
	once sync.Once
	re   *regexp.Regexp
}

// get returns the compiled expression. An expression is left uncompiled only when it is one of
// this package that the tests compile; if it did not compile after all, the panic ends the caller's
// work, which the hook answers by failing closed, instead of a search that finds nothing.
func (l *lazyRegexp) get() *regexp.Regexp {
	l.once.Do(func() {
		if l.re == nil {
			l.re = regexp.MustCompile(l.expr)
		}
	})
	return l.re
}

// FindStringSubmatchIndex is that of the compiled expression.
func (l *lazyRegexp) FindStringSubmatchIndex(s string) []int {
	return l.get().FindStringSubmatchIndex(s)
}

// newRegexp returns expr, compiled now unless it is known to compile.
func newRegexp(expr string, known bool) (*lazyRegexp, error) {
	if known {
		return &lazyRegexp{expr: expr}, nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	return &lazyRegexp{expr: expr, re: re}, nil
}

// patternFacts is what the syntax of an expression says about every match of it. The facts of the
// built-in patterns are committed (facts.gen.go), so that a process does not parse them.
type patternFacts struct {
	expr     string     // the expression, with the key hints in place
	group    int        // the number of the group s
	literals [][]string // of each set, a match holds at least one literal, in the form of foldLiteral
	hints    []string   // the same for the key hints alone; nil when nothing is known
	runClass string     // a match holds runMin bytes of this class in a row; runMin 0 for no such run
	runMin   int
}

// analyse derives the facts of p from its expression.
func analyse(p Pattern) (patternFacts, error) {
	f := patternFacts{expr: expandKeys(p)}
	parsed, err := syntax.Parse(f.expr, syntax.Perl)
	if err != nil {
		return f, err
	}
	f.group = slices.Index(parsed.CapNames(), "s")
	f.literals = requiredSets(parsed)
	if len(p.KeyHints) > 0 {
		hints, err := syntax.Parse("(?i)(?:"+strings.Join(p.KeyHints, "|")+")", syntax.Perl)
		if err == nil {
			if sets := requiredSets(hints); len(sets) > 0 {
				f.hints = sets[0]
			}
		}
	}
	if run := requiredRun(parsed); run != nil {
		class := []byte{}
		for c, in := range run.bytes {
			if in {
				class = append(class, byte(c))
			}
		}
		f.runClass, f.runMin = string(class), run.min
	}
	return f, nil
}

// maxHeads bounds the alternatives of one set of literals.
const maxHeads = 64

// heads returns texts, folded, of which every match of re begins with one, and whether each match is
// one of them as a whole. {""} says nothing about a match.
func heads(re *syntax.Regexp) ([]string, bool) {
	nothing := []string{""}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return nothing, true
	case syntax.OpLiteral:
		return []string{foldLiteral(string(re.Rune))}, true
	case syntax.OpCapture:
		return heads(re.Sub[0])
	case syntax.OpQuest:
		hs, whole := heads(re.Sub[0])
		return union(nothing, hs), whole
	case syntax.OpPlus:
		hs, _ := heads(re.Sub[0])
		return hs, false
	case syntax.OpRepeat:
		if re.Min > 0 {
			hs, _ := heads(re.Sub[0])
			return hs, false
		}
	case syntax.OpCharClass:
		var hs []string
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if hs = union(hs, []string{foldLiteral(string(r))}); len(hs) > 8 {
					return nothing, false
				}
			}
		}
		return hs, len(hs) > 0
	case syntax.OpConcat:
		out, whole := nothing, true
		for _, sub := range re.Sub {
			hs, w := heads(sub)
			if len(out)*len(hs) > maxHeads {
				return out, false
			}
			if out, whole = product(out, hs), w; !whole {
				break
			}
		}
		return out, whole
	case syntax.OpAlternate:
		var out []string
		whole := true
		for _, sub := range re.Sub {
			hs, w := heads(sub)
			out, whole = union(out, hs), whole && w
		}
		if len(out) > maxHeads {
			return nothing, false
		}
		return out, whole
	case syntax.OpNoMatch, syntax.OpAnyCharNotNL, syntax.OpAnyChar, syntax.OpStar:
	}
	return nothing, false
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func product(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			out = union(out, []string{x + y})
		}
	}
	return out
}

// requiredSets returns sets of alternatives; every match holds a literal of each set. An empty
// result says nothing about a match. In a sequence, neighbours whose texts are known are taken
// together: gh[po]_ needs GHP_ or GHO_.
func requiredSets(re *syntax.Regexp) [][]string {
	var sets [][]string
	add := func(set []string) {
		all := set // a text that holds PASSWORD" holds PASSWORD too: the shorter one is enough
		set = slices.DeleteFunc(slices.Clone(all), func(s string) bool {
			return slices.ContainsFunc(all, func(o string) bool { return o != s && strings.Contains(s, o) })
		})
		if len(set) > 0 && !slices.Contains(set, "") && !slices.ContainsFunc(sets, func(s []string) bool { return slices.Equal(s, set) }) {
			sets = append(sets, set)
		}
	}
	if re.Op == syntax.OpCapture || re.Op == syntax.OpPlus || re.Op == syntax.OpRepeat && re.Min > 0 {
		return requiredSets(re.Sub[0])
	}
	if re.Op != syntax.OpConcat {
		if hs, _ := heads(re); !slices.Contains(hs, "") {
			add(hs)
		} else {
			add(requiredLiterals(re))
		}
		return sets
	}
	for i := 0; i < len(re.Sub); {
		n := i + 1
		for ; n < len(re.Sub); n++ {
			if _, whole := heads(re.Sub[n-1]); !whole {
				break
			}
		}
		hs, _ := heads(&syntax.Regexp{Op: syntax.OpConcat, Sub: re.Sub[i:n]})
		if add(hs); slices.Contains(hs, "") || n == i+1 {
			for _, sub := range re.Sub[i:n] {
				for _, set := range requiredSets(sub) {
					add(set)
				}
			}
		}
		i = n
	}
	return sets
}

// run returns the run of the facts in the form that searches.
func (f patternFacts) run() *asciiRun {
	if f.runMin == 0 {
		return nil
	}
	r := &asciiRun{min: f.runMin}
	for i := range len(f.runClass) {
		r.bytes[f.runClass[i]] = true
	}
	return r
}

// literalIndex finds which of its words occur in a text, in one pass over it. The words are ASCII,
// folded as foldLiteral does, and two bytes or longer.
type literalIndex struct {
	words []string
	heads [1 << 10]uint16 // by pairKey of the first two bytes: 1 + the index of a word
	next  []uint16        // the other words of the same key, linked in the same way
}

func pairKey(a, b byte) int { return (int(a)<<5 ^ int(b)) & (1<<10 - 1) }

// add returns the index of word, or -1 when the index cannot hold it.
func (x *literalIndex) add(word string) int {
	if len(word) < 2 || strings.ContainsFunc(word, func(r rune) bool { return r >= utf8.RuneSelf }) || len(x.words) >= 1<<15 {
		return -1
	}
	if i := slices.Index(x.words, word); i >= 0 {
		return i
	}
	k := pairKey(word[0], word[1])
	x.words, x.next = append(x.words, word), append(x.next, x.heads[k])
	x.heads[k] = uint16(len(x.words)) //nolint:gosec // G115: at most 1<<15 words
	return len(x.words) - 1
}

// foldByte is foldLiteral for an ASCII byte; another byte stays as it is.
func foldByte(c byte) byte {
	if c-'a' < 26 {
		c -= 'a' - 'A'
	}
	return c
}

// foldLongRunes replaces the only two characters outside ASCII that fold to an ASCII letter.
func foldLongRunes(text string) string {
	if strings.Contains(text, "ſ") || strings.Contains(text, "K") {
		return strings.NewReplacer("ſ", "S", "K", "K").Replace(text)
	}
	return text
}

// scan reports for every word whether text holds it.
func (x *literalIndex) scan(text string) []bool {
	seen := make([]bool, len(x.words))
	if len(text) < 2 {
		return seen
	}
	prev := foldByte(text[0])
	for i := 1; i < len(text); i++ {
		c := foldByte(text[i])
		for w := x.heads[pairKey(prev, c)]; w != 0; w = x.next[w-1] {
			if word := x.words[w-1]; !seen[w-1] && len(text)-i+1 >= len(word) && hasFolded(text[i-1:], word) {
				seen[w-1] = true
			}
		}
		prev = c
	}
	return seen
}

// hasFolded reports whether text, not shorter than word, starts with word when folded.
func hasFolded(text, word string) bool {
	for i := range len(word) {
		if foldByte(text[i]) != word[i] {
			return false
		}
	}
	return true
}

// possible reports for every pattern whether text holds what each match of the pattern needs. A
// pattern that is not possible has no match in text; the expression decides about the others.
func (t *table) possible(text string) []bool {
	plain := foldLongRunes(text)
	seen := t.index.scan(plain)
	out := make([]bool, len(t.patterns))
	folded, isFolded := "", false
	holds := func(lit string) bool {
		if i := slices.Index(t.index.words, lit); i >= 0 {
			return seen[i]
		}
		if len(lit) == 1 && lit[0] < utf8.RuneSelf && foldByte(lit[0]) == lit[0] && (lit[0] < 'A' || lit[0] > 'Z') {
			return strings.IndexByte(plain, lit[0]) >= 0
		}
		if !isFolded {
			folded, isFolded = foldLiteral(text), true
		}
		return strings.Contains(folded, lit)
	}
	for i := range t.patterns {
		p := &t.patterns[i]
		out[i] = !slices.ContainsFunc(p.literals, func(set []string) bool { return !slices.ContainsFunc(set, holds) }) && p.run.possible(text)
	}
	return out
}

// keyedScan reports whether a search of "name=value" can find more than one of the value alone.
// It cannot when the name holds no key word and every pattern with key hints is a built-in one (a
// known tail): these hold no operator before their operator, so a match either takes its key word
// from the name or starts at the "=" or later, where the value alone has the start of input.
func (t *table) keyedScan(name string) bool {
	if name == "" {
		return false
	}
	folded := foldLiteral(name)
	return slices.ContainsFunc(t.patterns, func(p compiledPattern) bool {
		return len(p.KeyHints) > 0 && (p.tail == 0 || len(p.hints) == 0 ||
			slices.ContainsFunc(p.hints, func(h string) bool { return strings.Contains(folded, h) }))
	})
}
