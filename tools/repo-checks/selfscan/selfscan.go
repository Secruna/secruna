// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfscan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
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

// Check returns the violations of the content of .secruna/scan.yaml in a
// fixed order; nil means the file does not widen the self-scan. An empty,
// oversized or unparsable file is a violation.
func Check(data []byte) []string {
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

	for i, s := range c.Suppress {
		switch {
		case s.Expires == "":
			out = append(out, fmt.Sprintf("suppress[%d] has no expires", i))
		case !validDate(s.Expires):
			out = append(out, fmt.Sprintf("suppress[%d].expires is not a valid YYYY-MM-DD date", i))
		}

		if s.Reason == "" {
			out = append(out, fmt.Sprintf("suppress[%d] has no reason", i))
		}
	}

	return out
}

// validDate reports whether s is a calendar date in the form YYYY-MM-DD.
func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil && len(s) == len(time.DateOnly)
}
