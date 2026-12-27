// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/canon"
)

// The fingerprint of scan-engine §5.5. The normative reference is
// docs/examples/scan/fingerprint_ref.py; where the prose and the
// reference differ, this file follows the reference. One difference from
// both is deliberate: the standard library has no NFC normaliser, so a string
// that is not known to be in NFC is refused (ErrNotNFC) instead of
// normalised. A fingerprint is never computed over a string that NFC could
// change, so every fingerprint this file returns is the reference's.

// ErrNotNFC is returned for a path, key, line or discriminator that is not
// valid UTF-8 or not known to be in NFC. The finding has no fingerprint.
var ErrNotNFC = errors.New("engine: string is not valid UTF-8 or not known to be in NFC")

var errSpan = errors.New("engine: secret span outside its line")

// Segment is one segment of the pointer of a value in its file. Index is
// true for an array index, which the shape pointer replaces by *; a member
// whose name is a number is not an index.
type Segment struct {
	Name  string `json:"name"`
	Index bool   `json:"index"`
}

// The anchors without input: a unit-level and a file-level aggregate.
const (
	anchorUnit = "unit:"
	anchorFile = "file:"
)

// secretPlaceholder replaces a secret span in a snippet before it is hashed.
const secretPlaceholder = "<secret>"

// nfcKnown reports whether s is valid UTF-8 made only of code points below
// U+0300. Such a string is its own NFC form: no code point below U+0300 has
// a combining class, and none is changed or composed by NFC.
func nfcKnown(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r >= 0x300 {
			return false
		}
	}
	return true
}

// escape escapes one pointer segment per RFC 6901.
func escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// keyAnchor returns key: and the shape pointer of segs: array indices become
// *, and a segment that is home or lies below it (a project key of
// ~/.claude.json) starts with ~ instead (belowHome).
func keyAnchor(segs []Segment, home string) (string, error) {
	var b strings.Builder
	b.WriteString("key:")
	for _, s := range segs {
		b.WriteByte('/')
		if s.Index {
			b.WriteByte('*')
			continue
		}
		n := s.Name
		if !nfcKnown(n) {
			return "", ErrNotNFC
		}
		b.WriteString(escape(belowHome(n, home)))
	}
	return b.String(), nil
}

// belowHome returns name with a leading home directory replaced by ~, and
// name itself when it is not home and does not lie below it. home is "" when
// there is none; a trailing separator does not count. Below a Windows home
// (C:\ or \\server) the separators / and \ are the same, as is the case of the
// letters, and the result has / separators.
func belowHome(name, home string) string {
	n, equal := name, func(a, b string) bool { return a == b }
	if strings.HasPrefix(home, `\\`) || (len(home) > 1 && home[1] == ':') {
		n, home, equal = strings.ReplaceAll(name, `\`, "/"), strings.ReplaceAll(home, `\`, "/"), strings.EqualFold
	}
	if len(home) > 1 {
		home = strings.TrimRight(home, "/")
	}
	if home == "" || len(n) < len(home) || !equal(n[:len(home)], home) || (len(n) > len(home) && n[len(home)] != '/') {
		return name
	}
	return "~" + n[len(home):]
}

// lineAnchor returns line: and the SHA-256 of the normalised snippet of a
// source line: the byte spans [start, end) of its secrets replaced by
// <secret>, leading and trailing white space removed, runs of white space
// collapsed to one space. No part of a secret is hashed: overlapping spans
// are merged into their union first, as secrets.Detect merges them, so that
// one replacement never shifts the offsets of another. Spans that only touch
// stay apart, as in the reference.
func lineAnchor(line string, spans [][2]int) (string, error) {
	sorted := slices.Clone(spans)
	slices.SortFunc(sorted, func(a, b [2]int) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })
	var merged [][2]int
	for _, sp := range sorted {
		if sp[0] < 0 || sp[0] > sp[1] || sp[1] > len(line) {
			return "", errSpan
		}
		if n := len(merged); n > 0 && sp[0] < merged[n-1][1] {
			merged[n-1][1] = max(merged[n-1][1], sp[1])
			continue
		}
		merged = append(merged, sp)
	}
	s := line
	for i := len(merged) - 1; i >= 0; i-- {
		s = s[:merged[i][0]] + secretPlaceholder + s[merged[i][1]:]
	}
	if !nfcKnown(s) {
		return "", ErrNotNFC
	}
	// The reference trims with str.strip, which also removes U+001C to U+001F,
	// and collapses only the six ASCII white-space characters.
	s = strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\r\n\f\v", r) }), " ")
	sum := sha256.Sum256([]byte(s))
	return "line:" + hex.EncodeToString(sum[:]), nil
}

// identity is the input of a fingerprint: what makes two findings "the same
// problem". It holds no line, no column, no absolute path, no unit id, no
// rule version, no severity and no secret material.
type identity struct {
	RuleID        string
	Path          string // location.path of §5.3; "." for a unit-level finding
	Anchor        string
	Discriminator string
}

// canonical returns the JCS object that is hashed. occurrence is 0 for the
// first finding with this identity in its unit and n for the n-th duplicate,
// which gets #n appended to its discriminator; build skips an n that gives
// the identity of another finding.
func (i identity) canonical(occurrence int) ([]byte, error) {
	d := i.Discriminator
	if occurrence > 0 {
		d += "#" + strconv.Itoa(occurrence)
	}
	if !nfcKnown(i.Path) || !nfcKnown(d) {
		return nil, ErrNotNFC
	}
	b, err := canon.Marshal(struct {
		V             int    `json:"v"`
		RuleID        string `json:"rule_id"`
		Path          string `json:"path"`
		Anchor        string `json:"anchor"`
		Discriminator string `json:"discriminator"`
	}{1, i.RuleID, i.Path, i.Anchor, d})
	if err != nil {
		return nil, fmt.Errorf("engine: fingerprint: %w", err)
	}
	return b, nil
}

// fingerprintOf returns sha256: and the hexadecimal SHA-256 of a canonical
// object.
func fingerprintOf(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// findingID returns f_ and the first 12 hexadecimal characters of SHA-256 of
// unit, a line feed and the fingerprint (scan-engine §5.1).
func findingID(unit, fingerprint string) string {
	sum := sha256.Sum256([]byte(unit + "\n" + fingerprint))
	return "f_" + hex.EncodeToString(sum[:6])
}
