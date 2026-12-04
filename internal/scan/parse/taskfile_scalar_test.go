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
