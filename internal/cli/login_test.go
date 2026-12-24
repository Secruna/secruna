// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// TestLoginLogoutCallerCheck (SEC-26 (b)): with standard input not a terminal, login and logout
// exit 2 with the refusal and write nothing below $SECRUNA_HOME.
func TestLoginLogoutCallerCheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SECRUNA_HOME", home)
	for _, args := range [][]string{{"login", "--control-url", "https://example.com", "--no-timer", "--label", "acme"}, {"login", "--refresh-keys"}, {"logout"}} {
		var out, errs bytes.Buffer
		code := cli.Run(cli.WithCaller(t.Context(), notTerminal(), false), args, &out, &errs, cli.Build{Version: "0.1.0"})
		if code != cli.ExitUsage || !strings.Contains(errs.String(), refusal) {
			t.Fatalf("caller check: %d %s", code, errs.String())
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("%v: $SECRUNA_HOME changed: %v %v", args, entries, err)
		}
	}
}
