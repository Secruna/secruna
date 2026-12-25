// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/secrets"
)

// Limits of the redacted members (guard-runtime §8.4 table), in characters. No member is larger
// than maxBytes bytes either: the log refuses a record above 16 KiB, which 4,096 four-byte
// characters fill on their own.
const (
	// MaxSummary bounds summary after redaction.
	MaxSummary = 512
	// MaxArgs bounds local.args_redacted.
	MaxArgs = 4096

	maxPath   = 4096
	maxBytes  = 4096
	maxReason = 512
)

const tokenStart = "[REDACTED:"

// Summary returns text redacted with the log form and cut to MaxSummary on a UTF-8 boundary,
// never inside a replacement token (guard-classification §8.4), and whether it was cut. text
// is the command line, "mcp <server>.<tool> {<keys>}" or "write <path>" of a tool call.
func Summary(set *secrets.Set, text string) (summary string, truncated bool) {
	return clip(set, text, MaxSummary)
}

// Args returns the JSON text of a tool input redacted with the log form (including member
// names) and cut to maxBytes, so to at most MaxArgs characters, and whether it was cut. Input
// that is not one JSON value gives "" and true: nothing of it is written.
func Args(set *secrets.Set, toolInput string) (args string, truncated bool) {
	out, err := set.RedactJSON(toolInput, secrets.FormLog)
	if err != nil {
		return "", true
	}

	if len(out) <= maxBytes {
		return out, false
	}

	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}

	out = out[:cut]
	// Do not end inside a replacement token, nor on the beginning of one.
	if i := strings.LastIndex(out, "["); i >= 0 && !strings.Contains(out[i:], "]") &&
		(strings.HasPrefix(out[i:], tokenStart) || strings.HasPrefix(tokenStart, out[i:])) {
		out = out[:i]
	}

	return out, true
}

// limit returns s redacted with the log form and cut to at most n characters and maxBytes bytes.
func limit(set *secrets.Set, s string, n int) string {
	if s == "" {
		return ""
	}

	out, _ := clip(set, s, n)

	return out
}

// clip returns text redacted with the log form and cut to at most n characters and maxBytes
// bytes, on a UTF-8 boundary and never inside a replacement token, and whether it was cut.
func clip(set *secrets.Set, text string, n int) (out string, cut bool) {
	out = set.Redact(text, secrets.FormLog)

	end, chars := len(out), 0
	for i := range out {
		if chars == n {
			end = i // the byte offset of character n+1

			break
		}

		chars++
	}

	if end = min(end, maxBytes); end == len(out) {
		return out, false
	}

	return set.RedactLimit(text, secrets.FormLog, end), true
}

// limitAll returns the first maxItems elements of list, each redacted and cut to n characters. The
// result is never nil, so that it is written as an empty array (§8.2 rule 3).
func limitAll(set *secrets.Set, list []string, maxItems, n int) []string {
	out := make([]string, 0, min(len(list), maxItems))
	for _, s := range list[:min(len(list), maxItems)] {
		out = append(out, limit(set, s, n))
	}

	return out
}
