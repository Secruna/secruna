// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package names

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// MinTerms is the smallest list the check accepts (design notes, private: sdl §2.1,
// gate G12: "fewer than 5 entries" is a failure).
const MinTerms = 5

// shortTerm is the length up to which a term matches only at word boundaries.
const shortTerm = 4

// ErrListMissing means that there is no usable deny-list. The check then
// fails closed: it never reports a pass.
var ErrListMissing = errors.New("deny-list missing: failing closed")

// Term is one entry of the deny-list, prepared for matching.
type Term struct {
	// Ordinal is the 1-based position of the entry among the entries of the
	// list. It is the only thing about a term that the check ever prints.
	Ordinal int

	folded   string
	squashed string
	pattern  *regexp.Regexp
}

// Parse reads a deny-list: one term per line, "#" starts a comment line, and
// the prefix "re:" marks an RE2 expression. It returns ErrListMissing when
// the list holds fewer than MinTerms entries.
func Parse(content string) ([]Term, error) {
	var terms []Term

	for _, line := range strings.Split(content, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}

		term := Term{Ordinal: len(terms) + 1}

		if expr, ok := strings.CutPrefix(entry, "re:"); ok {
			pattern, err := regexp.Compile("(?i)" + strings.TrimSpace(expr))
			if err != nil {
				// The expression is part of the private list: do not echo it.
				return nil, fmt.Errorf("%w: entry %d is not a valid RE2 expression", ErrListMissing, term.Ordinal)
			}

			term.pattern = pattern
		} else {
			term.folded = strings.ToLower(entry)
			term.squashed = squash(term.folded)
		}

		terms = append(terms, term)
	}

	if len(terms) < MinTerms {
		return nil, fmt.Errorf("%w: %d entries, at least %d are required", ErrListMissing, len(terms), MinTerms)
	}

	return terms, nil
}

// Match returns the ordinals of the terms that occur in text, in list order.
// Matching is case-insensitive. A term of up to four characters matches only
// at word boundaries; a longer term also matches when it is split by spaces,
// hyphens, underscores or dots.
func Match(terms []Term, text string) []int {
	folded := strings.ToLower(text)
	squashed := squash(folded)

	var hits []int

	for _, term := range terms {
		if term.matches(folded, squashed) {
			hits = append(hits, term.Ordinal)
		}
	}

	return hits
}

func (t Term) matches(folded, squashed string) bool {
	if t.pattern != nil {
		return t.pattern.MatchString(folded)
	}

	if len([]rune(t.folded)) <= shortTerm {
		return containsWord(folded, t.folded)
	}

	if strings.Contains(folded, t.folded) {
		return true
	}

	return len([]rune(t.squashed)) > shortTerm && strings.Contains(squashed, t.squashed)
}

// containsWord reports whether word occurs in text with no letter or digit
// directly before or after it.
func containsWord(text, word string) bool {
	for start := 0; ; {
		at := strings.Index(text[start:], word)
		if at < 0 {
			return false
		}

		at += start
		end := at + len(word)

		if !wordRuneBefore(text, at) && !wordRuneAfter(text, end) {
			return true
		}

		start = at + 1
	}
}

func wordRuneBefore(text string, at int) bool {
	if at == 0 {
		return false
	}

	runes := []rune(text[:at])

	return isWordRune(runes[len(runes)-1])
}

func wordRuneAfter(text string, end int) bool {
	for _, r := range text[end:] {
		return isWordRune(r)
	}

	return false
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// squash removes the separators that may split a name.
func squash(text string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '-', '_', '.':
			return -1
		default:
			return r
		}
	}, text)
}
