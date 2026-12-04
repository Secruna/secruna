// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

func TestLoginLogoutCallerCheck(t *testing.T) {
	t.Setenv("SECRUNA_HOME", t.TempDir())
	for _, args := range [][]string{{"login", "--control-url", "https://example.com", "--no-timer", "--label", "acme"}, {"login", "--refresh-keys"}, {"logout"}} {
		var out, errs bytes.Buffer
		code := cli.Run(cli.WithCaller(t.Context(), notTerminal(), false), args, &out, &errs, cli.Build{Version: "0.1.0"})
		if code != cli.ExitUsage || !strings.Contains(errs.String(), refusal) {
			t.Fatalf("caller check: %d %s", code, errs.String())
		}
	}
}
