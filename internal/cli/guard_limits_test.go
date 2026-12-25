// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestGuardStatusLimits is acceptance criterion 4 (SEC-2): secruna guard status --limits prints
// the stated limits of guard-runtime §19 from their one source file, internal/guard/limits.txt,
// byte for byte; docs/public/guard-limits.md, generated from it, is the same bytes; the command
// reads no state (a fresh home with no policy) and exits 0.
func TestGuardStatusLimits(t *testing.T) {
	source, err := os.ReadFile("../guard/limits.txt")
	if err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile("../../docs/public/guard-limits.md")
	if err != nil {
		t.Fatal(err)
	}
	code, out := runGuardStatus(t, "--limits")
	if code != ExitOK {
		t.Fatalf("exit %d, want %d", code, ExitOK)
	}
	if out != string(source) {
		t.Errorf("guard status --limits differs from internal/guard/limits.txt:\n%s", out)
	}
	if !bytes.Equal(public, source) {
		t.Error("docs/public/guard-limits.md differs from internal/guard/limits.txt; regenerate it with go generate ./internal/guard")
	}
	// The eight items of §19, in order, each starting a line.
	for i, item := range []string{"1. Hooks are not a security boundary", "2. Codex:", "3. Cursor:", "4. Session mode", "5. The local event log", "6. The out-of-band grant", "7. Actions outside the hook path", "8. The state-changing Guard commands"} {
		if !strings.Contains(string(source), "\n"+item) && !strings.HasPrefix(string(source), item) {
			t.Errorf("item %d %q is not at the start of a line", i+1, item)
		}
	}
	// guard trust takes a y/N answer, so item 8 must not list it with the commands that ask for a code.
	_, item, _ := strings.Cut(string(source), "\n8. ")
	item = strings.Join(strings.Fields(item), " ")
	codes, _, ok := strings.Cut(item, " ask for a code shown on the controlling terminal only")
	if !ok || strings.Contains(codes, "`trust`") {
		t.Errorf("item 8 says that guard trust asks for a code:\n%s", item)
	}
	if !strings.Contains(item, "`trust` accepts `y` or `yes` at its confirmation prompt") {
		t.Errorf("item 8 does not state the confirmation of guard trust:\n%s", item)
	}
}
