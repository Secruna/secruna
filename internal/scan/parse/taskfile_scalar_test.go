// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestShellTaskfileScalarLines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value string
		want        []ShellCommand
	}{
		{"plain pipe", "000 |", []ShellCommand{{Line: 2, Text: "000 |", Fallback: true}}},
		{"plain redirect", "echo >", []ShellCommand{{Line: 2, Text: "echo >", Fallback: true}}},
		{"plain comment", "echo acme # |", []ShellCommand{{Line: 2, Text: "echo acme"}}},
		{"quoted", "\"echo acme\\necho two\"", []ShellCommand{{Line: 2, Text: "echo acme"}, {Line: 2, Text: "echo two"}}},
		{"literal", "|\n    echo acme\n    echo two\n", []ShellCommand{{Line: 3, Text: "echo acme"}, {Line: 4, Text: "echo two"}}},
		{"literal comment", "|- # acme\n    echo acme\n", []ShellCommand{{Line: 3, Text: "echo acme"}}},
		{"explicit indent", "|2-\n    echo acme\n", []ShellCommand{{Line: 3, Text: "echo acme"}}},
		{"folded", ">-\n    echo acme\n    two\n", []ShellCommand{{Line: 3, Text: "echo acme two"}}},
		{"tagged literal", "!!str | # acme\n    echo acme\n", []ShellCommand{{Line: 3, Text: "echo acme"}}},
		{"folded blank lines", ">-\n    echo acme\n    two\n\n\n    echo three\n", []ShellCommand{{Line: 3, Text: "echo acme two"}, {Line: 7, Text: "echo three"}}},
		{"folded leading blank", ">\n\n    echo acme\n    two\n", []ShellCommand{{Line: 4, Text: "echo acme two"}}},
		{"folded deeper indent", ">\n    echo one\n      echo two\n    echo three\n    four\n\n    echo five\n", []ShellCommand{
			{Line: 3, Text: "echo one"}, {Line: 4, Text: "echo two"}, {Line: 5, Text: "echo three four"}, {Line: 8, Text: "echo five"},
		}},
		{"tag above literal", "!!str # note\n\n    |\n    echo acme\n    echo two\n", []ShellCommand{{Line: 5, Text: "echo acme"}, {Line: 6, Text: "echo two"}}},
		{"anchor above folded", "&acme\n    >-\n    echo acme\n\n    echo two\n", []ShellCommand{{Line: 4, Text: "echo acme"}, {Line: 6, Text: "echo two"}}},
		{"tag above plain", "!!str\n    echo acme\n", []ShellCommand{{Line: 3, Text: "echo acme"}}},
		{"plain lines", "echo acme\n    two\n\n    echo three # note\n", []ShellCommand{{Line: 2, Text: "echo acme two"}, {Line: 5, Text: "echo three"}}},
		{"single quoted lines", "'echo acme\n\n    echo ''two''\n\n    echo three'\n", []ShellCommand{
			{Line: 2, Text: "echo acme"}, {Line: 4, Text: "echo 'two'"}, {Line: 6, Text: "echo three"},
		}},
		{"double quoted lines", "\"echo acme\n    two\n\n    echo \\\n    three\\necho \\\"four\\\"\"\n", []ShellCommand{
			{Line: 2, Text: "echo acme two"}, {Line: 5, Text: "echo three"}, {Line: 6, Text: "echo \"four\""},
		}},
		// A line break written as a code is not followed: every command keeps
		// the line the scalar starts on.
		{"double quoted hex break", "\"echo acme\\x0aecho two\"", []ShellCommand{{Line: 2, Text: "echo acme"}, {Line: 2, Text: "echo two"}}},
		{"hex break before other tasks", "\"echo acme\\x0aecho two\"\n\n\n  other: echo three\n", []ShellCommand{
			{Line: 2, Text: "echo acme"}, {Line: 2, Text: "echo two"}, {Line: 5, Text: "echo three"},
		}},
		{"carriage returns", ">-\r\n    echo acme\r\n\r\n    echo two\r\n", []ShellCommand{{Line: 3, Text: "echo acme"}, {Line: 5, Text: "echo two"}}},
		{"anchored literal", "&acme | # acme\n    echo acme\n", []ShellCommand{{Line: 3, Text: "echo acme"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, diags := parseShellOK(t, "Taskfile.yml", "tasks:\n  acme: "+tc.value)
			if diff := cmp.Diff(tc.want, doc.Commands); diff != "" {
				t.Errorf("commands (-want +got):\n%s", diff)
			}
			fallback := tc.want[0].Fallback
			if doc.Fallback != fallback || hasCode(diags, CodeShellParseFallback) != fallback {
				t.Errorf("fallback=%v, diagnostics=%+v, want fallback=%v", doc.Fallback, diags, fallback)
			}
			if !fallback && len(diags) != 0 {
				t.Errorf("unexpected diagnostics: %+v", diags)
			}
		})
	}
}

// TestShellTaskfileUnicodeBreaks: the yaml library ends a line at NEL, LS and
// PS; a command keeps the line number of the file and never lies beyond it.
func TestShellTaskfileUnicodeBreaks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		want      []ShellCommand
	}{
		{"above the scalar", "# a\u2028# b\u0085# c\ntasks:\n  acme: >-\n    echo acme\n\n    echo two\n", []ShellCommand{{Line: 4, Text: "echo acme"}, {Line: 6, Text: "echo two"}}},
		{"inside a plain scalar", "tasks:\n  acme: echo acme\u0085\u0085    echo two\n\n\n  other: echo three\n", []ShellCommand{
			{Line: 2, Text: "echo acme"}, {Line: 2, Text: "echo two"}, {Line: 5, Text: "echo three"},
		}},
		{"inside the scalar", "tasks:\n  acme: |-\n    echo acme\u0085    echo two", []ShellCommand{{Line: 3, Text: "echo acme"}, {Line: 3, Text: "echo two"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, _ := parseShellOK(t, "Taskfile.yml", tc.src)
			if diff := cmp.Diff(tc.want, doc.Commands); diff != "" {
				t.Errorf("commands (-want +got):\n%s", diff)
			}
		})
	}
}
