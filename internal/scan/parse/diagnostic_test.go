// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// TestDiagnosticCodesHaveTheDocumentedClass lists every code of
// scan-engine §3.3 with its wire name and class.
func TestDiagnosticCodesHaveTheDocumentedClass(t *testing.T) {
	t.Parallel()

	table := []struct {
		code  Code
		name  string
		class Class
	}{
		{CodeParseError, "parse_error", ClassError},
		{CodeParseLimitExceeded, "parse_limit_exceeded", ClassError},
		{CodeParseTimeout, "parse_timeout", ClassError},
		{CodeModelLimitExceeded, "model_limit_exceeded", ClassError},
		{CodeFileTooLarge, "file_too_large", ClassWarning},
		{CodeBinaryFile, "binary_file", ClassWarning},
		{CodeInvalidUTF8, "invalid_utf8", ClassWarning},
		{CodePermissionDenied, "permission_denied", ClassWarning},
		{CodeSymlinkOutsideRoot, "symlink_outside_root", ClassWarning},
		{CodeSymlinkDirSkipped, "symlink_dir_skipped", ClassInfo},
		{CodeSymlinkFollowed, "symlink_followed", ClassInfo},
		{CodeDuplicateKey, "duplicate_key", ClassWarning},
		{CodeYAMLMultiDocument, "yaml_multi_document", ClassWarning},
		{CodeValueTruncated, "value_truncated", ClassWarning},
		{CodeLineTooLong, "line_too_long", ClassWarning},
		{CodeNonstandardJSON, "nonstandard_json", ClassInfo},
		{CodeShellParseFallback, "shell_parse_fallback", ClassInfo},
		{CodeFrontmatterUnterminated, "frontmatter_unterminated", ClassInfo},
		{CodeGitIndexUnsupported, "git_index_unsupported", ClassWarning},
		{CodeGitIndexUnreadable, "git_index_unreadable", ClassWarning},
		{CodeStagedObjectPacked, "staged_object_packed", ClassWarning},
		{CodeWalkLimitReached, "walk_limit_reached", ClassWarning},
		{CodeDuplicateUnitID, "duplicate_unit_id", ClassInfo},
		{CodeEnvRootMissing, "env_root_missing", ClassInfo},
		{CodeConfigInvalid, "config_invalid", ClassError},
		{CodeRuleInvalid, "rule_invalid", ClassError},
		{CodeSuppressionInvalid, "suppression_invalid", ClassError},
		{CodeSuppressionExpired, "suppression_expired", ClassWarning},
		{CodeSuppressionUnused, "suppression_unused", ClassInfo},
		{CodeSuppressionBroad, "suppression_broad", ClassWarning},
		{CodeFeedStale, "feed_stale", ClassWarning},
		{CodeFeedInvalid, "feed_invalid", ClassWarning},
		{CodeFeedDowngradeRefused, "feed_downgrade_refused", ClassWarning},
		{CodeDetectorError, "detector_error", ClassError},
		{CodeGitHubRateLimited, "github_rate_limited", ClassWarning},
		{CodeGitHubPermissionMissing, "github_permission_missing", ClassWarning},
		{CodeGitHubTreeTruncated, "github_tree_truncated", ClassWarning},
		{CodeIntrospectionRefused, "introspection_refused", ClassWarning},
		{CodeIntrospectionFailed, "introspection_failed", ClassWarning},
		{CodeSecretRedactedLate, "secret_redacted_late", ClassWarning},
	}

	seen := make(map[Code]bool, len(table))
	for _, row := range table {
		if string(row.code) != row.name {
			t.Errorf("code %q: wire name = %q, want %q", row.name, string(row.code), row.name)
		}
		if got := row.code.Class(); got != row.class {
			t.Errorf("code %q: class = %q, want %q", row.name, got, row.class)
		}
		if seen[row.code] {
			t.Errorf("code %q listed twice", row.name)
		}
		seen[row.code] = true
	}

	all := Codes()
	if len(all) != len(table) {
		t.Errorf("Codes() has %d codes, the §3.3 table has %d", len(all), len(table))
	}
	for _, c := range all {
		if !seen[c] {
			t.Errorf("Codes() contains %q, which the §3.3 table does not list", c)
		}
	}
}

// TestUnknownCodeIsAnError checks that a code outside the table fails closed.
func TestUnknownCodeIsAnError(t *testing.T) {
	t.Parallel()

	if got := Code("no_such_code").Class(); got != ClassError {
		t.Fatalf("unknown code class = %q, want %q", got, ClassError)
	}
	d := NewDiagnostic(Code("no_such_code"), Location{}, "boom")
	if d.Class != ClassError {
		t.Fatalf("diagnostic of unknown code has class %q, want %q", d.Class, ClassError)
	}
}

// TestNewDiagnosticKeepsTheLocation checks that the constructor carries the
// location fields and derives the class from the code.
func TestNewDiagnosticKeepsTheLocation(t *testing.T) {
	t.Parallel()

	at := Location{Unit: "repo", Path: ".mcp.json", Line: 3, Column: 7, Key: "/mcpServers", RuleID: "SCN-001"}
	d := NewDiagnostic(CodeDuplicateKey, at, "duplicate member")
	want := Diagnostic{
		Code: CodeDuplicateKey, Class: ClassWarning, Unit: "repo", Path: ".mcp.json",
		Line: 3, Column: 7, Key: "/mcpServers", RuleID: "SCN-001", Message: "duplicate member",
	}
	if d != want {
		t.Fatalf("NewDiagnostic = %+v, want %+v", d, want)
	}

	if d := NewDiagnostic(CodeParseError, Location{}, ""); d.Message == "" {
		t.Fatal("an empty parser error gives an empty message; the schema requires one")
	}
}

// TestMessageRemovesQuotedValues checks that a parser error never carries a
// quoted value, an absolute path or a control character into the message.
func TestMessageRemovesQuotedValues(t *testing.T) {
	t.Parallel()

	const marker = "MARKER-VALUE-2"
	cases := []struct {
		name string
		in   string
		want string // "" means: only check that the marker is gone
	}{
		{"single quotes", "invalid character 'MARKER-VALUE-2' looking for beginning of value", "invalid character <value> looking for beginning of value"},
		{"double quotes", `line 3: unexpected "MARKER-VALUE-2" after key`, "line 3: unexpected <value> after key"},
		{"escaped quote inside", `key "a\"MARKER-VALUE-2\"" duplicated`, "key <value> duplicated"},
		{"backticks", "cannot unmarshal !!str `MARKER-VALUE-2` into int", "cannot unmarshal !!str <value> into int"},
		{"typographic quotes", "unexpected “MARKER-VALUE-2” here", "unexpected <value> here"},
		{"unterminated quote", `unexpected "MARKER-VALUE-2 and the rest`, "unexpected <value>"},
		{"apostrophe in a word", "can't parse 'MARKER-VALUE-2' at offset 4", "can't parse <value> at offset 4"},
		{"absolute path", "open /home/alice/MARKER-VALUE-2/x.json: permission denied", "open <path> permission denied"},
		{"windows path", `open C:\Users\alice\MARKER-VALUE-2.json: denied`, "open <path> denied"},
		{"home path", "open ~/MARKER-VALUE-2/x.json: denied", "open <path> denied"},
		{"path after an equals sign", "file=/home/alice/MARKER-VALUE-2.json denied", "<path> denied"},
		{"file URL", "open file:///home/alice/MARKER-VALUE-2.json", "open <path>"},
		{"windows path after an equals sign", `file=C:\Users\alice\MARKER-VALUE-2.json denied`, "<path> denied"},
		{"slash inside a word kept", "expected key/value and/or a table", "expected key/value and/or a table"},
		{"control characters", "bad\nvalue 'MARKER-VALUE-2'\x1b[31m end", ""},
		{"several quotes", `a "x" b 'MARKER-VALUE-2' c "y"`, "a <value> b <value> c <value>"},
		// A code point names a character of the file, as a quoted one does.
		{"code point", "expected newline but got U+0062 'b'", "expected newline but got <value> <value>"},
		{"code point of a control character", "unexpected character U+0007 at start of value", "unexpected character <value> at start of value"},
		{"code point after punctuation", "bad character (U+1F600), stop", "bad character <value> stop"},
		{"no code point", "expected U+ or U+12 or U+00zz or MENU+0062x", "expected U+ or U+12 or U+00zz or MENU+0062x"},
		// A JSON pointer holds keys of the file; it is removed like a path.
		{"json pointer", "duplicate member at /mcpServers/MARKER-VALUE-2", "duplicate member at <path>"},
		// A quote directly after a word is still a quote.
		{"quote after a word", "key'MARKER-VALUE-2' is invalid", "key<value> is invalid"},
		{"quote after a digit", "line 3'MARKER-VALUE-2'", "line 3<value>"},
		{"unterminated quote after a word", "key'MARKER-VALUE-2", "key<value>"},
		{"contractions kept", "it's bad: doesn't parse, we'll stop", "it's bad: doesn't parse, we'll stop"},
		// Format characters (bidi controls, zero-width) are removed.
		{"bidi and zero-width", "bad\u202e eulav\u202c \u2066x\u2069\u200b\u200c\u200d\ufeff\u00ad end", "bad eulav x end"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := NewDiagnostic(CodeParseError, Location{Path: "a.json", Line: 1, Column: 1}, tc.in)
			if strings.Contains(d.Message, marker) {
				t.Fatalf("message %q still contains the marker", d.Message)
			}
			if tc.want != "" && d.Message != tc.want {
				t.Fatalf("message = %q, want %q", d.Message, tc.want)
			}
			for _, r := range d.Message {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					t.Fatalf("message %q contains control or format character %U", d.Message, r)
				}
			}
		})
	}
}

// TestMessageIsBoundedBySchemaLength checks the schema's maxLength of 500.
func TestMessageIsBoundedBySchemaLength(t *testing.T) {
	t.Parallel()

	d := NewDiagnostic(CodeParseError, Location{}, strings.Repeat("é ", 2000))
	if n := utf8.RuneCountInString(d.Message); n > MaxMessageRunes {
		t.Fatalf("message has %d code points, want at most %d", n, MaxMessageRunes)
	}
	if !utf8.ValidString(d.Message) {
		t.Fatal("truncated message is not valid UTF-8")
	}
}
