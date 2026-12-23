// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/secruna/secruna/pkg/secrets"
)

// Probe stands in the model for a string that secrets.Detect flagged
// (scan-engine §3.4 producer rule 4, §5.4). Its string form, in every
// formatting verb, marshaller and log value, is <secret:pattern>. The
// detected secret is held unexported and passed only to secrets.Summarise
// by Summary, which never returns the secret itself. All methods
// have value receivers, so that a Probe copied by value is just as opaque.
type Probe struct {
	pattern string
	loc     Loc
	secret  string
}

// SecretSummary is an alias for the summary owned by pkg/secrets
// (scan-engine §5.4 item 2, guard-classification §8.4).
type SecretSummary = secrets.Summary

// newProbe builds the probe of match m in value, whose location is loc. Only
// the matched span is copied into independent storage; the probe does not
// retain the surrounding text.
func newProbe(m secrets.Match, value string, loc Loc) *Probe {
	start, end := max(0, m.Start), min(len(value), m.End)
	if start > end {
		start, end = 0, len(value)
	}
	return &Probe{pattern: m.Pattern, loc: spanLoc(loc, value, start, end), secret: strings.Clone(value[start:end])}
}

// spanLoc narrows loc, the location of value, to the bytes [start, end) of
// value. The width of loc tells whether the source text is value itself or
// value between two one-byte quotes; any other width means escapes, folding
// or a missing span, where offsets in value do not map to the file, and the
// location of the whole value, which contains the span, is kept.
func spanLoc(loc Loc, value string, start, end int) Loc {
	var open int
	switch {
	case loc.End <= loc.Offset && value != "":
		return loc
	case loc.End-loc.Offset == len(value):
	case loc.End-loc.Offset == len(value)+2:
		open = 1
	default:
		return loc
	}
	out := Loc{Offset: loc.Offset + open + start, End: loc.Offset + open + end}
	if loc.Line > 0 {
		out.Line, out.Col = loc.Line, loc.Col+open
		for _, r := range value[:start] {
			if r == '\n' {
				out.Line, out.Col = out.Line+1, 1
			} else {
				out.Col++
			}
		}
	}
	return out
}

// Pattern returns the pattern family name.
func (p Probe) Pattern() string { return p.pattern }

// Loc returns the source span of the secret: the location of the value it
// replaced, narrowed to the secret where the source text allows (spanLoc).
func (p Probe) Loc() Loc { return p.loc }

// Summary delegates to secrets.Summarise, the sole summary computation
// entry point. It is the only method that reads the secret.
func (p Probe) Summary() secrets.Summary {
	return secrets.Summarise(p.pattern, p.secret)
}

// String returns <secret:pattern>.
func (p Probe) String() string { return "<secret:" + p.pattern + ">" }

// GoString returns <secret:pattern>, so that %#v prints no field.
func (p Probe) GoString() string { return p.String() }

// Format writes <secret:pattern> for every verb.
func (p Probe) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(p.String())) }

// MarshalJSON returns the JSON string <secret:pattern>.
func (p Probe) MarshalJSON() ([]byte, error) { return encodeJSON(p.String()) }

// MarshalText returns <secret:pattern>.
func (p Probe) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// LogValue returns <secret:pattern> for log/slog.
func (p Probe) LogValue() slog.Value { return slog.StringValue(p.String()) }
