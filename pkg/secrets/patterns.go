// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import "strings"

// Pattern is one row of the pattern table (guard-classification §8.1 and
// §8.2). The table drives detection; the redaction task reuses it (S-R1).
type Pattern struct {
	// ID is the pattern family name reported in a Match.
	ID string
	// Expr is an RE2 expression with one named group s, the secret span.
	// Surrounding context is matched by ordinary groups because RE2 has no
	// look-around. The marker {{keys}} is replaced by the alternation of
	// KeyHints.
	Expr string
	// Prefixes are the literal prefixes a span of this family starts with.
	Prefixes []string
	// MinLen is the minimum length of the span after its prefix (the whole
	// span when Prefixes is empty).
	MinLen int
	// KeyHints are the key-name words (RE2 fragments, case-insensitive) that
	// make a value credential-like. A pattern with hints is also run against
	// the key name passed to Detect.
	KeyHints []string
	// Post lists the post-filters of §8.1, applied in order.
	Post []string
	// Profile is ProfileDetect (the default when empty: findings and
	// redaction) or ProfileRedact (redaction only, never a finding).
	Profile string
}

// The profiles of §8.1.
const (
	ProfileDetect = "detect"
	ProfileRedact = "redact"
)

// keysMarker is replaced in Expr by the alternation of KeyHints.
const keysMarker = "{{keys}}"

// The expressions of the patterns with key hints. Both end in a greedy run of
// one character class that holds no space or quote; assignmentTail relies on it.
const (
	passwordPairExpr = `(?i)(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]*` + keysMarker + `["']?\s*(?::=|=>|=|:)\s*["']?(?P<s>[^\s"'` + "`" + `,;&|<>]{8,})`
	highEntropyExpr  = `(?i)(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]*` + keysMarker + `["']?(?:\s*(?::=|=>|=|:)\s*["']?|\s+)(?P<s>[A-Za-z0-9+/_=-]{32,})`
)

// pemKeyType is the type in the BEGIN and END lines of a private-key block.
const pemKeyType = `(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?`

// Patterns returns the pattern table in table order. The order decides which
// family names a merged span (§8.1 step 3).
func Patterns() []Pattern {
	return []Pattern{
		{ID: "private_key_pem", Expr: `(?P<s>-----BEGIN ` + pemKeyType + `-----)`, Post: []string{"pem_extend_to_end"}},
		{ID: "anthropic_key", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>sk-ant-[A-Za-z0-9_-]{20,})`, Prefixes: []string{"sk-ant-"}, MinLen: 20},
		{
			ID: "openai_key", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})`,
			Prefixes: []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "sk-"}, MinLen: 20, Post: []string{"not_prefix:sk-ant-"},
		},
		{
			ID: "github_token", Expr: `(?:^|[^A-Za-z0-9_])(?P<s>gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`,
			Prefixes: []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, MinLen: 20,
		},
		{ID: "gitlab_token", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>glpat-[A-Za-z0-9_-]{20,})`, Prefixes: []string{"glpat-"}, MinLen: 20},
		{ID: "npm_token", Expr: `(?:^|[^A-Za-z0-9_])(?P<s>npm_[A-Za-z0-9]{36})(?:$|[^A-Za-z0-9])`, Prefixes: []string{"npm_"}, MinLen: 36},
		{
			ID: "slack_token", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>(?:xox[abpcdrs]|xapp)-[A-Za-z0-9-]{10,})`,
			Prefixes: []string{"xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxp-", "xoxr-", "xoxs-", "xapp-"}, MinLen: 10,
		},
		{ID: "slack_webhook", Expr: `(?P<s>https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})`},
		{
			ID: "aws_access_key_id", Expr: `(?:^|[^A-Za-z0-9])(?P<s>(?:AKIA|ASIA)[A-Z0-9]{16})(?:$|[^A-Za-z0-9])`,
			Prefixes: []string{"AKIA", "ASIA"}, MinLen: 16,
		},
		{ID: "google_api_key", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>AIza[A-Za-z0-9_-]{35})(?:$|[^A-Za-z0-9_-])`, Prefixes: []string{"AIza"}, MinLen: 35},
		{ID: "azure_client_secret", Expr: `(?:^|[^A-Za-z0-9_.~-])(?P<s>[A-Za-z0-9_.~-]{3}[0-9]Q~[A-Za-z0-9_.~-]{31,34})(?:$|[^A-Za-z0-9_.~-])`, MinLen: 37},
		{ID: "secruna_token", Expr: `(?:^|[^A-Za-z0-9_])(?P<s>(?:sct|sgw)_[A-Za-z0-9]{32,})`, Prefixes: []string{"sct_", "sgw_"}, MinLen: 32},
		{ID: "jwt", Expr: `(?:^|[^A-Za-z0-9_-])(?P<s>eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*)`, Post: []string{"jwt_header_json"}},
		{
			ID: "basic_auth_url", Expr: `(?i)\b[a-z][a-z0-9+.-]*://[^\s:/?#@]{1,256}:(?P<s>[^\s/?#@]{1,256})@`,
			MinLen: 1, Post: []string{"after_marker", "not_reference"},
		},
		{ID: "bearer_literal", Expr: `(?i)\bbearer\s+(?P<s>[A-Za-z0-9._~+/-]{20,}=*)`, MinLen: 20, Post: []string{"not_reference"}},
		{
			ID:     "password_pair",
			Expr:   passwordPairExpr,
			MinLen: 8,
			// api key and access key also with a space ("api key = …").
			KeyHints: []string{"password", "passwd", "secret", "token", "api[_ -]?key", "access[_ -]?key", "private[_-]?key"},
			Post:     []string{"not_reference"},
		},
		{
			ID:       "high_entropy",
			Expr:     highEntropyExpr,
			MinLen:   32,
			KeyHints: []string{"password", "passwd", "secret", "token", "key", "credentials?", "auth", "signature", "hmac", "salt"},
			Post:     []string{"not_reference", "not_plain_identifier", "not_uuid", "hex_digest_needs_assignment", "entropy_min:3.0"},
		},
		{
			ID: "high_entropy_unkeyed", Profile: ProfileRedact,
			Expr:   `(?:^|[^A-Za-z0-9+/_=-])(?P<s>[A-Za-z0-9+/_-]{32,}={0,2})(?:$|[^A-Za-z0-9+/_=-])`,
			MinLen: 32,
			Post:   []string{"not_key_of_marker", "not_plain_identifier", "not_uuid", "not_hex_digest", "not_digest_position", "entropy_min:3.5"},
		},
	}
}

// expandKeys returns the expression of p with the key-hint marker replaced.
func expandKeys(p Pattern) string {
	if len(p.KeyHints) == 0 {
		return p.Expr
	}
	return strings.ReplaceAll(p.Expr, keysMarker, "(?:"+strings.Join(p.KeyHints, "|")+")")
}
