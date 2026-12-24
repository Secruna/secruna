// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// messageRuns is the number of generated inputs per situation: redaction dominates the cost, and
// more runs make the test slow under -race.
const messageRuns = 12

// randomText returns a text of a random length around the field caps, or far above them, of
// characters of one to four bytes. Half of the texts hold the SEC-006 secret, with or without its
// key name, as a word of its own at a random place or across a field cap.
func randomText(r *rand.Rand) string {
	n := pickOne(r, 0, 1, maxID-1, maxID, maxID+1, maxReason-1, maxReason, maxReason+1, r.IntN(2*maxReason), maxMessage+r.IntN(maxMessage))
	var b strings.Builder
	secretAt := -1
	if r.IntN(2) == 0 {
		secretAt = min(n, pickOne(r, r.IntN(n+1), maxID-2-r.IntN(20), maxReason-2-r.IntN(20)))
	}
	for i := range n + 1 {
		if i == secretAt {
			b.WriteString(" " + pickOne(r, markerSecret, markerRaw) + " ")
		}
		if i < n {
			b.WriteString(pickOne(r, "a", "Z", "7", " ", ".", `"`, "\n", "é", "—", "漢", "🔒"))
		}
	}
	return b.String()
}

// TestMessageProperty proves for random values of every length, in every situation, that a
// message is valid UTF-8, holds no part of the secret and stays below 1,000 characters (§3.2).
// Strictly below: the caps of the values alone bound it, so the last cut never removes the
// instruction at the end of a text.
func TestMessageProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(0x5ec, 0x32)) //nolint:gosec // G404: deterministic test generator, not a secret
	redacted := 0
	for _, s := range allSituations() {
		for i := range messageRuns {
			in := MessageInput{
				Situation: s, Reason: randomText(r), RuleID: randomText(r), Hint: randomText(r), DecisionID: randomText(r),
				RequestID: randomText(r), Group: randomText(r), Comment: randomText(r),
				TimeoutMinutes: r.IntN(1 << 30), StaleHours: r.IntN(1 << 30),
			}
			if r.IntN(2) == 0 {
				in.At = time.Unix(r.Int64N(1<<32), 0)
			}
			got := Message(nil, in)
			if n := utf8.RuneCountInString(got); n >= maxMessage || !utf8.ValidString(got) {
				t.Fatalf("%s run %d: %d characters (valid UTF-8: %v): %q", s, i, n, utf8.ValidString(got), got)
			}
			if strings.Contains(got, markerRaw[:4]) {
				t.Fatalf("%s run %d: a part of the secret reaches the message: %q", s, i, got)
			}
			if strings.Contains(got, markerRedacted) {
				redacted++
			}
		}
	}
	if redacted == 0 {
		t.Error("no message held a redacted secret: the generator does not reach the redaction")
	}
}

// TestCapCharsProperty proves that capChars returns the longest prefix of at most n characters,
// for lengths on both sides of the cap.
func TestCapCharsProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(0x5ec, 0x33)) //nolint:gosec // G404: deterministic test generator, not a secret
	for i := range 2000 {
		s := randomText(r)
		length := utf8.RuneCountInString(s)
		n := pickOne(r, 0, 1, max(length-1, 0), length, length+1, maxMessage)
		got := capChars(s, n)
		if !strings.HasPrefix(s, got) || !utf8.ValidString(got) || utf8.RuneCountInString(got) != min(length, n) {
			t.Fatalf("run %d: capChars of %d characters to %d gives %d", i, length, n, utf8.RuneCountInString(got))
		}
	}
}
