// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/secrets"
)

// Limits of the redacted members (guard-runtime §8.4 table), in bytes; a member of at most n
// bytes has at most n characters.
const (
	// MaxSummary bounds summary after redaction.
	MaxSummary = 512
	// MaxArgs bounds local.args_redacted.
	MaxArgs = 4096

	maxPath   = 4096
	maxReason = 512
)

const tokenStart = "[REDACTED:"

// Summary returns text redacted with the log form and cut to MaxSummary on a UTF-8 boundary,
// never inside a replacement token (guard-classification §8.4), and whether it was cut. text
// is the command line, "mcp <server>.<tool> {<keys>}" or "write <path>" of a tool call.
func Summary(set *secrets.Set, text string) (summary string, truncated bool) {
	if len(set.Redact(text, secrets.FormLog)) <= MaxSummary {
		return set.Redact(text, secrets.FormLog), false
	}

	return set.RedactLimit(text, secrets.FormLog, MaxSummary), true
}

// Args returns the JSON text of a tool input redacted with the log form (including member
// names) and cut to MaxArgs, and whether it was cut. Input that is not one
// JSON value gives "" and true: nothing of it is written.
func Args(set *secrets.Set, toolInput string) (args string, truncated bool) {
	out, err := set.RedactJSON(toolInput, secrets.FormLog)
	if err != nil {
		return "", true
	}

	if len(out) <= MaxArgs {
		return out, false
	}

	cut := MaxArgs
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

// limit returns s redacted with the log form and cut to at most n bytes.
func limit(set *secrets.Set, s string, n int) string {
	if s == "" {
		return ""
	}

	return set.RedactLimit(s, secrets.FormLog, n)
}

// limitAll returns the first maxItems elements of list, each redacted and cut to n bytes. The
// result is never nil, so that it is written as an empty array (§8.2 rule 3).
func limitAll(set *secrets.Set, list []string, maxItems, n int) []string {
	out := make([]string, 0, min(len(list), maxItems))
	for _, s := range list[:min(len(list), maxItems)] {
		out = append(out, limit(set, s, n))
	}

	return out
}
