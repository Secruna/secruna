// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGuardPersonCommandsRunFromTheBinary: the built binary offers trust, pause, except
// add|list|remove and explain. Without a terminal the commands that change state refuse; list and
// explain run.
func TestGuardPersonCommandsRunFromTheBinary(t *testing.T) {
	bin, dir := buildBinary(t), t.TempDir()
	state := filepath.Join(dir, "home", ".secruna")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "policy.yaml"), []byte("version: 1\nname: acme-test\nmode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const refusal = " must be run by a person in an interactive terminal, not by an agent.\n"
	for _, tc := range []struct {
		args           []string
		code           int
		stdout, stderr string
	}{
		{[]string{"trust", "."}, 2, "", "secruna guard trust" + refusal},
		{[]string{"pause", "--for", "5m", "--reason", "Release rehearsal."}, 2, "", "secruna guard pause" + refusal},
		{[]string{
			"except", "add", "--rule", "system/no-fetch", "--when", "{kind: net_fetch}", "--then", "auto",
			"--reason", "Release rehearsal.", "--expires", "1999-12-10",
		}, 2, "", "secruna guard except" + refusal},
		{[]string{"except", "remove", "exc-0000abcd"}, 2, "", "secruna guard except" + refusal},
		{[]string{"except", "list"}, 0, "No active exceptions.\n", ""},
	} {
		if got := runBinary(t, bin, dir, append([]string{"guard"}, tc.args...)...); got != (run{tc.stdout, tc.stderr, tc.code}) {
			t.Errorf("guard %s: %+v", strings.Join(tc.args, " "), got)
		}
	}
	// --repo /: the trace shows its working directory redacted, and a temporary path may look like a secret.
	if got := runBinary(t, bin, dir, "guard", "explain", "--shell", "ls", "--repo", "/"); got.code != 0 || got.stdout == "" || got.stderr != "" {
		t.Errorf("guard explain: %+v", got)
	}
}
