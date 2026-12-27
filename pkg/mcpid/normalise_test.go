// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"unicode"
)

// TestNFCInertPinned pins the non-ASCII code points that nfcInert accepts. The set was compared,
// code point by code point, with golang.org/x/text/unicode/norm for Unicode 17.0.0: each one is
// its own NFC form, has combining class 0 and never composes with the code point before it.
// The set follows the Unicode tables of the Go toolchain, so this test fails when a toolchain
// brings a new Unicode version. Repeat the comparison then, extend the rejected ranges for the
// new code points and only after that change the values here.
func TestNFCInertPinned(t *testing.T) {
	t.Parallel()
	const (
		version  = "17.0.0"
		accepted = 292865
		digest   = "83daefd7fc5282cb8d84e061b36d6a30c567e7ed9beb995873e526ef41ea35f1"
	)
	if unicode.Version != version {
		t.Fatalf("Unicode %s, but nfcInert was compared with NFC for %s only", unicode.Version, version)
	}
	var set []byte
	n := 0
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if nfcInertRune(r) {
			set = fmt.Appendf(set, "%X\n", r)
			n++
		}
	}
	sum := sha256.Sum256(set)
	if got := hex.EncodeToString(sum[:]); n != accepted || got != digest {
		t.Errorf("nfcInert accepts %d code points with digest %s, want %d with %s", n, got, accepted, digest)
	}
}

// TestNFCInertRejects: one code point of each kind that NFC changes, reorders or composes, and
// one that is not assigned, is refused; ordinary text is accepted.
func TestNFCInertRejects(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]string{
		"combining mark":          "e\u0301",
		"Hangul jamo":             "\u1100\u1161",
		"singleton (ohm sign)":    "\u2126",
		"singleton (Kelvin sign)": "\u212a",
		"composition exclusion":   "\u0958",
		"compatibility ideograph": "\uf900",
		"supplementary ideograph": "\U0002f800",
		"musical symbol":          "\U0001d15e",
		"Greek extended":          "\u1f71",
		"unassigned":              "\u0378",
		"invalid UTF-8":           "a\xffb",
	} {
		if nfcInert(s) {
			t.Errorf("%s: %+q accepted", name, s)
		}
	}
	for _, s := range []string{"", "plain", "bücher", "日本語", "한국어", "Привет", "🙂"} {
		if !nfcInert(s) {
			t.Errorf("%+q refused", s)
		}
	}
}
