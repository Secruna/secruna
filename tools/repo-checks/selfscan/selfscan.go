// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Violation messages that carry no part of the input.
const (
	msgShape  = "the file is not one YAML mapping holding only schema, walk.exclude_paths and suppress entries (rule, path, fingerprint, unit, reason, expires, ticket, owner)"
	msgSchema = "schema is not secruna.scan-config/v1"
	msgSize   = "the file is larger than 64 KiB"
)

// maxBytes is the largest configuration read.
const maxBytes = 64 << 10

// maxSuppressDays is the furthest an expiry may lie after the day of the
// check: a far-off date is a suppression without a real expiry.
const maxSuppressDays = 90

// globChars are the characters that make a rule id or a path a pattern.
const globChars = "*?[]{}"

// allowedExcludes returns the only walk.exclude_paths entries the self-scan
// may use (scan-engine.md §13.7): fixtures and rule test trees.
func allowedExcludes() []string { return []string{"testdata/**", "rules/*.tests/**"} }

// config is the subset of secruna.scan-config/v1 the self-scan may use. Every
// other key of the schema (rules, fail_on, baseline, trusted_*, gha, walk
// limits, ...) can hide a finding and is refused by strict decoding.
type config struct {
	Schema string `yaml:"schema"`
	Walk   *struct {
		ExcludePaths []string `yaml:"exclude_paths"`
	} `yaml:"walk"`
	Suppress []suppression `yaml:"suppress"`
}

// suppression holds the keys of one suppress entry (scan-engine.md §7.1).
type suppression struct {
	Rule        string `yaml:"rule"`
	Path        string `yaml:"path"`
	Fingerprint string `yaml:"fingerprint"`
	Unit        string `yaml:"unit"`
	Reason      string `yaml:"reason"`
	Expires     string `yaml:"expires"`
	Ticket      string `yaml:"ticket"`
	Owner       string `yaml:"owner"`
}

// Check returns the violations of the content of .secruna/scan.yaml on the
// UTC date of today, in a fixed order; nil means the file does not widen the
// self-scan. An empty, oversized or unparsable file is a violation. Each
// suppression must name one exact rule and one exact path or a fingerprint,
// and expire between today and maxSuppressDays after it.
func Check(data []byte, today time.Time) []string {
	if len(data) > maxBytes {
		return []string{msgSize}
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var c config
	if err := dec.Decode(&c); err != nil {
		return []string{msgShape}
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return []string{msgShape}
	}

	if c.Schema != "secruna.scan-config/v1" {
		return []string{msgSchema}
	}

	var out []string

	if c.Walk != nil {
		for i, p := range c.Walk.ExcludePaths {
			if !slices.Contains(allowedExcludes(), p) {
				out = append(out, fmt.Sprintf("walk.exclude_paths[%d] is not one of testdata/**, rules/*.tests/**", i))
			}
		}
	}

	day := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)

	for i, s := range c.Suppress {
		out = append(out, checkSuppression(i, s, day)...)
	}

	return out
}

// checkSuppression returns the violations of suppress[i] on the UTC day.
func checkSuppression(i int, s suppression, day time.Time) []string {
	var out []string

	if s.Rule == "" || strings.ContainsAny(s.Rule, globChars) {
		out = append(out, fmt.Sprintf("suppress[%d].rule is not one exact rule id", i))
	}

	switch {
	case s.Path == "" && s.Fingerprint == "":
		out = append(out, fmt.Sprintf("suppress[%d] has neither path nor fingerprint", i))
	case strings.ContainsAny(s.Path, globChars):
		out = append(out, fmt.Sprintf("suppress[%d].path is not one exact path", i))
	}

	expires, err := time.Parse(time.DateOnly, s.Expires)

	switch {
	case s.Expires == "":
		out = append(out, fmt.Sprintf("suppress[%d] has no expires", i))
	case err != nil || len(s.Expires) != len(time.DateOnly):
		out = append(out, fmt.Sprintf("suppress[%d].expires is not a valid YYYY-MM-DD date", i))
	case expires.Before(day):
		out = append(out, fmt.Sprintf("suppress[%d].expires has passed", i))
	case expires.After(day.AddDate(0, 0, maxSuppressDays)):
		out = append(out, fmt.Sprintf("suppress[%d].expires is more than %d days after today", i, maxSuppressDays))
	}

	if s.Reason == "" {
		out = append(out, fmt.Sprintf("suppress[%d] has no reason", i))
	}

	return out
}

// HasSuppression reports whether any YAML document of data holds a
// top-level suppress key with a value other than null or an empty list. The
// file is parsed, so flow style, quoted keys, aliases and merge keys count
// alike; a file that is oversized, empty or does not parse into mappings
// counts as holding one (fail closed).
func HasSuppression(data []byte) bool {
	if len(data) > maxBytes {
		return true
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))

	for docs := 0; ; docs++ {
		var doc map[string]any

		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs == 0
		}

		if err != nil {
			return true
		}

		v, ok := doc["suppress"]
		if !ok || v == nil {
			continue
		}

		if l, isList := v.([]any); !isList || len(l) > 0 {
			return true
		}
	}
}
