// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"unicode/utf8"
)

// Summary is what an output may show of a secret (FR-1.8, scan-engine
// §5.4 step 2): the pattern name, the first four characters, the length and
// the first eight hexadecimal characters of its SHA-256. It has no other
// field: neither the value nor the full digest is reachable from it.
type Summary struct {
	// Pattern is the pattern family name.
	Pattern string `json:"pattern"`
	// Prefix4 is the first four characters of the value for a prefix-bearing
	// pattern, whose prefix is public, and "" for every other pattern
	// (guard-classification §8.4), so that no character of the random part
	// of a secret is shown.
	Prefix4 string `json:"prefix4"`
	// Length is the length of the value in Unicode code points.
	Length int `json:"length"`
	// SHA256Prefix is the first 8 hexadecimal characters of SHA-256 of the
	// UTF-8 bytes of the value.
	SHA256Prefix string `json:"sha256_8"`
}

// Summarise returns the summary of value, a secret of the pattern family
// pattern (the Pattern of a Match). It makes no call to any provider.
func Summarise(pattern, value string) Summary {
	sum := sha256.Sum256([]byte(value))
	s := Summary{Pattern: pattern, Length: utf8.RuneCountInString(value), SHA256Prefix: hex.EncodeToString(sum[:4])}
	if prefixBearing(pattern) {
		r := []rune(value)
		s.Prefix4 = string(r[:min(4, len(r))])
	}
	return s
}

// prefixBearing reports whether the first four characters of a value of the
// pattern are a public prefix (the list of guard-classification §8.4).
func prefixBearing(pattern string) bool {
	switch pattern {
	case "anthropic_key", "openai_key", "github_token", "gitlab_token", "npm_token", "slack_token", "slack_webhook",
		"aws_access_key_id", "google_api_key", "secruna_token", "jwt", "private_key_pem":
		return true
	}
	return false
}
