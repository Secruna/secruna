// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPowerShellNativeHook verifies stdin, stdout, stderr and the native exit status through
// the Windows shell, including paths containing spaces. It needs no installed client.
func TestPowerShellNativeHook(t *testing.T) {
	src := filepath.Join(t.TempDir(), "main.go")
	write(t, src, []byte(`package main
import ("io"; "os")
func main() {
 data, _ := io.ReadAll(os.Stdin)
 if string(data) == "fault" {
  _, _ = os.Stderr.WriteString("fail closed\n")
  os.Exit(2)
 }
 _, _ = os.Stdout.Write(data)
}
`))
	bin := buildBinary(t, src)
	path := filepath.Join(t.TempDir(), "with spaces", "secruna.exe")
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, data)
	reg := registration{argv: []string{path}, line: "& '" + strings.ReplaceAll(path, "'", "''") + "'"}
	now := func() time.Time { return time.Unix(0, 0) }
	for _, tc := range []struct {
		input, out, stderr string
		code               int
	}{
		{"answer", "answer", "", 0},
		{"fault", "", "fail closed\n", 2},
	} {
		out, stderr, code, _, err := runHook(t.Context(), now, reg, []byte(tc.input))
		if err != nil || out != tc.out || stderr != tc.stderr || code != tc.code {
			t.Errorf("runHook: stdout %q, stderr %q, code %d, error %v; want %+v", out, stderr, code, err, tc)
		}
	}
}
