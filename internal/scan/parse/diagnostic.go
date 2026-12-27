// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Class is the class of a diagnostic, scan-engine §3.3.
type Class string

// The diagnostic classes.
const (
	// ClassError means the input could not be assessed.
	ClassError Class = "error"
	// ClassWarning means the input was assessed with reduced certainty.
	ClassWarning Class = "warning"
	// ClassInfo is informational.
	ClassInfo Class = "info"
)

// Code is a diagnostic code of the §3.3 table.
type Code string

// The diagnostic codes of scan-engine §3.3, in table order.
const (
	CodeParseError              Code = "parse_error"
	CodeParseLimitExceeded      Code = "parse_limit_exceeded"
	CodeParseTimeout            Code = "parse_timeout"
	CodeModelLimitExceeded      Code = "model_limit_exceeded"
	CodeFileTooLarge            Code = "file_too_large"
	CodeBinaryFile              Code = "binary_file"
	CodeInvalidUTF8             Code = "invalid_utf8"
	CodePermissionDenied        Code = "permission_denied"
	CodeSymlinkOutsideRoot      Code = "symlink_outside_root"
	CodeSymlinkDirSkipped       Code = "symlink_dir_skipped"
	CodeSymlinkFollowed         Code = "symlink_followed"
	CodeDuplicateKey            Code = "duplicate_key"
	CodeYAMLMultiDocument       Code = "yaml_multi_document"
	CodeValueTruncated          Code = "value_truncated"
	CodeLineTooLong             Code = "line_too_long"
	CodeNonstandardJSON         Code = "nonstandard_json"
	CodeShellParseFallback      Code = "shell_parse_fallback"
	CodeFrontmatterUnterminated Code = "frontmatter_unterminated"
	CodeGitIndexUnsupported     Code = "git_index_unsupported"
	CodeGitIndexUnreadable      Code = "git_index_unreadable"
	CodeStagedObjectPacked      Code = "staged_object_packed"
	CodeWalkLimitReached        Code = "walk_limit_reached"
	CodeDuplicateUnitID         Code = "duplicate_unit_id"
	CodeEnvRootMissing          Code = "env_root_missing"
	CodeConfigInvalid           Code = "config_invalid"
	CodeRuleInvalid             Code = "rule_invalid"
	CodeSuppressionInvalid      Code = "suppression_invalid"
	CodeSuppressionExpired      Code = "suppression_expired"
	CodeSuppressionUnused       Code = "suppression_unused"
	CodeSuppressionBroad        Code = "suppression_broad"
	CodeFeedStale               Code = "feed_stale"
	CodeFeedInvalid             Code = "feed_invalid"
	CodeFeedDowngradeRefused    Code = "feed_downgrade_refused"
	CodeDetectorError           Code = "detector_error"
	CodeGitHubRateLimited       Code = "github_rate_limited"
	CodeGitHubPermissionMissing Code = "github_permission_missing"
	CodeGitHubTreeTruncated     Code = "github_tree_truncated"
	CodeIntrospectionRefused    Code = "introspection_refused"
	CodeIntrospectionFailed     Code = "introspection_failed"
	CodeSecretRedactedLate      Code = "secret_redacted_late"
)

// Codes returns every code of the §3.3 table, in table order.
func Codes() []Code {
	return []Code{
		CodeParseError, CodeParseLimitExceeded, CodeParseTimeout, CodeModelLimitExceeded,
		CodeFileTooLarge, CodeBinaryFile, CodeInvalidUTF8, CodePermissionDenied,
		CodeSymlinkOutsideRoot, CodeSymlinkDirSkipped, CodeSymlinkFollowed,
		CodeDuplicateKey, CodeYAMLMultiDocument, CodeValueTruncated, CodeLineTooLong,
		CodeNonstandardJSON, CodeShellParseFallback, CodeFrontmatterUnterminated,
		CodeGitIndexUnsupported, CodeGitIndexUnreadable, CodeStagedObjectPacked,
		CodeWalkLimitReached, CodeDuplicateUnitID, CodeEnvRootMissing,
		CodeConfigInvalid, CodeRuleInvalid, CodeSuppressionInvalid,
		CodeSuppressionExpired, CodeSuppressionUnused, CodeSuppressionBroad,
		CodeFeedStale, CodeFeedInvalid, CodeFeedDowngradeRefused, CodeDetectorError,
		CodeGitHubRateLimited, CodeGitHubPermissionMissing, CodeGitHubTreeTruncated,
		CodeIntrospectionRefused, CodeIntrospectionFailed, CodeSecretRedactedLate,
	}
}

// Class returns the documented class of the code. A code outside the table
// is an error: an unknown condition is never reported as harmless.
func (c Code) Class() Class {
	switch c {
	case CodeSymlinkDirSkipped, CodeSymlinkFollowed, CodeNonstandardJSON,
		CodeShellParseFallback, CodeFrontmatterUnterminated, CodeDuplicateUnitID,
		CodeEnvRootMissing, CodeSuppressionUnused:
		return ClassInfo
	case CodeFileTooLarge, CodeBinaryFile, CodeInvalidUTF8, CodePermissionDenied,
		CodeSymlinkOutsideRoot, CodeDuplicateKey, CodeYAMLMultiDocument,
		CodeValueTruncated, CodeLineTooLong, CodeGitIndexUnsupported,
		CodeGitIndexUnreadable, CodeStagedObjectPacked, CodeWalkLimitReached,
		CodeSuppressionExpired, CodeSuppressionBroad, CodeFeedStale, CodeFeedInvalid,
		CodeFeedDowngradeRefused, CodeGitHubRateLimited, CodeGitHubPermissionMissing,
		CodeGitHubTreeTruncated, CodeIntrospectionRefused, CodeIntrospectionFailed,
		CodeSecretRedactedLate:
		return ClassWarning
	case CodeParseError, CodeParseLimitExceeded, CodeParseTimeout,
		CodeModelLimitExceeded, CodeConfigInvalid, CodeRuleInvalid,
		CodeSuppressionInvalid, CodeDetectorError:
		return ClassError
	default:
		return ClassError
	}
}

// Diagnostic is one diagnostic record, schema secruna.scan/v1
// #/properties/diagnostics. Build it with NewDiagnostic so that the message is
// cleaned.
type Diagnostic struct {
	Code    Code   `json:"code"`
	Class   Class  `json:"class"`
	Unit    string `json:"unit,omitempty"`
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Key     string `json:"key,omitempty"`
	RuleID  string `json:"rule_id,omitempty"`
	Message string `json:"message"`
	// Limit names the exceeded limit of a parse_limit_exceeded diagnostic. The
	// schema has no field for it; the message carries "limit: <name>".
	Limit Limit `json:"-"`
}

// Location is where a diagnostic applies. Path is a path of scan-engine §5.3:
// relative to the unit, a logical user path, or the fixed absolute path of a
// system file. The caller renders it; NewDiagnostic cleans only the message.
type Location struct {
	Unit   string
	Path   string
	Line   int
	Column int
	Key    string
	RuleID string
}

// MaxMessageRunes is the schema's maxLength of a diagnostic message.
const MaxMessageRunes = 500

// NewDiagnostic builds a diagnostic of the code at the location. The message is
// the parser's error text with quoted values, code points (U+0062), absolute
// paths and control characters removed. A JSON pointer is removed like a path.
// A bare word of the file cannot be told from the parser's own words: a caller
// whose parser prints one must drop it first.
func NewDiagnostic(code Code, at Location, parserErr string) Diagnostic {
	return Diagnostic{
		Code: code, Class: code.Class(),
		Unit: at.Unit, Path: at.Path, Line: at.Line, Column: at.Column, Key: at.Key, RuleID: at.RuleID,
		Message: cleanMessage(code, parserErr),
	}
}

const (
	valuePlaceholder = "<value>"
	pathPlaceholder  = "<path>"
)

// closingQuote returns the closing rune of an opening quote rune, or 0.
func closingQuote(r rune) rune {
	switch r {
	case '"', '\'', '`':
		return r
	case '“':
		return '”'
	case '‘':
		return '’'
	case '«':
		return '»'
	default:
		return 0
	}
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// isContraction reports whether the apostrophe at rs[i], which follows a word
// rune, ends an English contraction (can't, it's, we'll). Any other apostrophe
// after a word opens a quote, so that key'value' loses its value.
func isContraction(rs []rune, i int) bool {
	j := i + 1
	for j < len(rs) && unicode.IsLetter(rs[j]) {
		j++
	}
	if j < len(rs) && (isWordRune(rs[j]) || closingQuote(rs[j]) != 0) {
		return false
	}
	switch strings.ToLower(string(rs[i+1 : j])) {
	case "s", "t", "d", "m", "re", "ve", "ll":
		return true
	default:
		return false
	}
}

// removeQuoted replaces every quoted value with a placeholder. An apostrophe
// of a contraction is not a quote; an unterminated quote removes the rest.
func removeQuoted(s string) string {
	rs := []rune(s)
	var b strings.Builder
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		end := closingQuote(r)
		if end == 0 || (r == '\'' && i > 0 && isWordRune(rs[i-1]) && isContraction(rs, i)) {
			b.WriteRune(r)
			continue
		}
		j := i + 1
		for ; j < len(rs); j++ {
			if rs[j] == '\\' && r != '`' {
				j++
				continue
			}
			if rs[j] == end && (end != '\'' || j+1 == len(rs) || !isWordRune(rs[j+1])) {
				break
			}
		}
		b.WriteString(valuePlaceholder)
		i = j
	}
	return b.String()
}

// hasAbsPath reports whether a word is, or holds after punctuation
// (file=/home/x, file:///home/x), an absolute or home-relative path.
func hasAbsPath(w string) bool {
	for i := range len(w) {
		if (i == 0 || strings.IndexByte("([{<>=:,;|", w[i-1]) >= 0) && isAbsPath(w[i:]) {
			return true
		}
	}
	return false
}

// isAbsPath reports whether s begins like an absolute or home-relative path.
func isAbsPath(s string) bool {
	switch {
	case strings.HasPrefix(s, "/") && len(s) > 1, strings.HasPrefix(s, "~/"), strings.HasPrefix(s, `\\`):
		return true
	case len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') && unicode.IsLetter(rune(s[0])):
		return true
	default:
		return false
	}
}

// hasCodePoint reports whether a word is, or holds after punctuation, a
// character written as a code point (U+0062), which names file content.
func hasCodePoint(w string) bool {
	for i := range len(w) {
		if !strings.HasPrefix(w[i:], "U+") || (i > 0 && isWordRune(rune(w[i-1]))) {
			continue
		}
		digits := w[i+2:]
		if len(digits) >= 4 && strings.Trim(digits[:4], "0123456789ABCDEFabcdef") == "" {
			return true
		}
	}
	return false
}

func cleanMessage(code Code, s string) string {
	s = strings.ToValidUTF8(s, "")
	s = removeQuoted(s)
	s = strings.Map(func(r rune) rune {
		// Format characters (bidi controls, zero-width) can reorder or hide
		// text in a terminal; they are dropped like control characters.
		if (unicode.IsControl(r) && !unicode.IsSpace(r)) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	words := strings.Fields(s)
	for i, w := range words {
		switch {
		case hasAbsPath(w):
			words[i] = pathPlaceholder
		case hasCodePoint(w):
			words[i] = valuePlaceholder
		}
	}
	s = strings.Join(words, " ")
	if s == "" {
		s = string(code)
	}
	if utf8.RuneCountInString(s) > MaxMessageRunes {
		s = string([]rune(s)[:MaxMessageRunes])
	}
	return s
}
