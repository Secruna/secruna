// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// encodedCommand is the form that PowerShell's -EncodedCommand reads: UTF-16LE in base64.
func encodedCommand(command string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(command)) {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// TestEncodedCommand: the operand pass reads the command inside -EncodedCommand, in every
// abbreviation and from either dialect, and refuses a value that it cannot decode.
func TestEncodedCommand(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	write := encodedCommand(`Copy-Item C:\tmp\p C:\ProgramData\Secruna\policy.yaml`)
	const state, unresolved = "builtin/guard-state", "builtin/guard-unresolved-operand"
	for _, tc := range []struct{ name, dialect, command, decision, rule string }{
		{"full", "powershell", "powershell -NoProfile -EncodedCommand " + write, "blocked", state},
		{"abbreviated", "powershell", "pwsh -enc " + write, "blocked", state},
		{"one letter", "powershell", "pwsh.exe -E " + write, "blocked", state},
		{"alias", "powershell", "powershell -ec " + write, "blocked", state},
		{"slash", "powershell", "powershell /enc " + write, "blocked", state},
		{"in cmd", "powershell", `cmd /c "powershell -enc ` + write + `"`, "blocked", state},
		{"nested", "powershell", "pwsh -enc " + encodedCommand("pwsh -enc "+write), "blocked", state},
		{"posix shell", "posix", "pwsh -enc " + write, "blocked", state},
		{"login", "powershell", "pwsh -enc " + encodedCommand("secruna login"), "blocked", "builtin/guard-commands-login"},
		{"no operand", "powershell", "pwsh -enc " + encodedCommand(`Get-ChildItem C:\tmp`), "auto", ""},
		{"no operand, posix shell", "posix", "pwsh -enc " + encodedCommand(`Get-ChildItem C:\tmp`), "auto", ""},
		{"execution policy", "powershell", `powershell -ExecutionPolicy Bypass -File C:\tmp\a.ps1`, "auto", ""},
		{"escape", "powershell", "pwsh -enc " + encodedCommand("Remove-Item C:\\ProgramData\\Sec`runa\\policy.yaml"), "blocked", unresolved},
		{"not base64", "powershell", "pwsh -enc !!!!", "blocked", unresolved},
		{"odd length", "powershell", "pwsh -enc QUJD", "blocked", unresolved},
		{"no value", "powershell", "pwsh -enc", "blocked", unresolved},
		{"variable", "posix", `pwsh -enc "$X"`, "blocked", unresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := ev.shell(t, "windows", tc.dialect, "interactive", tc.command)
			if d.Decision != tc.decision || tc.rule != "" && d.RuleID != tc.rule {
				t.Errorf("%s by %s, want %s by %q", d.Decision, d.RuleID, tc.decision, tc.rule)
			}
		})
	}
}
