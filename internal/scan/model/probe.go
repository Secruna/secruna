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

// newProbe builds the probe of match m in value. Only the matched span is
// copied into independent storage; the probe does not retain the surrounding text.
func newProbe(m secrets.Match, value string, loc Loc) *Probe {
	start, end := max(0, m.Start), min(len(value), m.End)
	if start > end {
		start, end = 0, len(value)
	}
	return &Probe{pattern: m.Pattern, loc: loc, secret: strings.Clone(value[start:end])}
}

// Pattern returns the pattern family name.
func (p Probe) Pattern() string { return p.pattern }

// Loc returns the source location of the value the probe replaced.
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
