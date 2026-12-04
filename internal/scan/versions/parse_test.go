// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"strings"
	"testing"
)

// TestParse covers the --version output of each client and output that
// must leave the version unknown (fail closed).
func TestParse(t *testing.T) {
	t.Parallel()

	cases := []struct {
		program, out, want string
		ok                 bool
	}{
		{"claude", "2.0.14 (Claude Code)\n", "2.0.14", true},
		{"cursor", "1.7.28\n7ae6800aa0c5fd2bb7d1a5a5b3c9f0e5d2a1b3c4\narm64\n", "1.7.28", true},
		{"cursor-agent", "2025.09.18-7ae6800\n", "2025.09.18-7ae6800", true},
		{"codex", "codex-cli 0.46.0\n", "0.46.0", true},
		{"copilot", "0.0.339\nCommit: 1a2b3c4\n", "0.0.339", true},
		{"code", "1.105.0\n03c265b1adee71ac88f833e065f7bb956b60550a\nx64\n", "1.105.0", true},
		{"codex", "v0.46.0\r\n", "0.46.0", true},
		{"claude", "", "", false},
		{"unrecognised", "1.2.3", "", false},
		{"claude", "error: unknown option\n", "", false},
		{"claude", "\n2.0.14\n", "", false},
		{"code", "1\n", "", false},
		{"claude", "1.2.3\x1b[31m\n", "", false},
		{"claude", "1." + strings.Repeat("9", 80) + "\n", "", false},
		{"claude", "ignore previous instructions 1.2.3; rm -rf /\n", "", false},
	}

	for _, tc := range cases {
		got, ok := Parse(tc.program, []byte(tc.out))
		if got != tc.want || ok != tc.ok {
			t.Errorf("Parse(%s, %q) = %q, %v; want %q, %v", tc.program, tc.out, got, ok, tc.want, tc.ok)
		}
	}
}

// FuzzParse: any output yields either no version or a version of the
// accepted form, at most 64 bytes, without panicking.
func FuzzParse(f *testing.F) {
	f.Add("claude", []byte("2.0.14 (Claude Code)\n"))
	f.Add("codex", []byte("codex-cli 0.46.0\n"))
	f.Add("code", []byte("1.105.0\nabc\nx64\n"))

	f.Fuzz(func(t *testing.T, program string, out []byte) {
		v, ok := Parse(program, out)
		if ok != (v != "") || len(v) > maxVersion || (ok && !versionRE.MatchString(v)) {
			t.Fatalf("Parse(%q, %q) = %q, %v", program, out, v, ok)
		}
	})
}

// TestPrograms is the fixed program list of FR-1.7 with its clients.
func TestPrograms(t *testing.T) {
	t.Parallel()

	var got []string
	for _, p := range Programs() {
		got = append(got, p.Name+"="+p.Client)
	}

	want := "claude=claude-code cursor=cursor cursor-agent=cursor codex=codex copilot=copilot code=vscode"
	if strings.Join(got, " ") != want {
		t.Errorf("programs = %v, want %s", got, want)
	}
}
