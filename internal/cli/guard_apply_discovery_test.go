// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
)

func TestGuardApplyDefaultsToDetectedClients(t *testing.T) {
	for _, tc := range []struct {
		name, cursor, codex string
		explicit            bool
	}{
		{name: "all", cursor: "3.0.0", codex: "codex-cli 0.166.0"},
		{name: "unknown", cursor: "unreadable"},
		{name: "explicit", cursor: "3.0.0", explicit: true},
		{name: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := guardHome(t, "observe", "2.1.327")
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			exe := filepath.Join(bin, "secruna")
			script(t, exe, "exit 0\n")
			run := func(args ...string) (int, string, string) {
				var out, errs bytes.Buffer
				ctx := cli.WithExecutable(cli.WithCaller(t.Context(), typist(&codeTerm{}), false), exe)
				code := cli.Run(ctx, append([]string{"guard", "apply"}, args...), &out, &errs, cli.Build{Version: "0.1.0"})
				return code, out.String(), errs.String()
			}
			if tc.name != "none" {
				script(t, filepath.Join(bin, "claude"), "echo '2.1.327 (Claude Code)'\n")
			}
			for name, version := range map[string]string{"cursor": tc.cursor, "codex": tc.codex} {
				if version != "" {
					script(t, filepath.Join(bin, name), "echo '"+version+"'\n")
				}
			}
			for _, key := range []string{"CURSOR_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME"} {
				t.Setenv(key, "")
			}
			before := tree(t, dir)
			args := []string{"--dry-run"}
			if tc.explicit {
				args = append(args, "--client", "claude-code")
			}
			code, out, errs := run(args...)
			if tc.name == "none" {
				if code != cli.ExitUsage || !strings.Contains(errs, "no supported client detected") {
					t.Fatalf("exit %d, out %q, err %q", code, out, errs)
				}
			} else {
				if code != cli.ExitOK {
					t.Fatalf("exit %d: %s", code, errs)
				}
				for client, want := range map[string]bool{"claude-code": true, "cursor": tc.cursor != "" && !tc.explicit, "codex": tc.codex != "" && !tc.explicit} {
					if strings.Contains(out, client+": mode observe") != want {
						t.Errorf("%s selected, want %t; output:\n%s", client, want, out)
					}
				}
			}
			if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
				t.Fatalf("dry run changed files:\n%s", diff)
			}
			if tc.name == "unknown" {
				code, _, errs = run()
				if code != cli.ExitUsage || !strings.Contains(errs, "unknown") {
					t.Fatalf("unreadable detected version must refuse apply: exit %d: %s", code, errs)
				}
				if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
					t.Fatalf("refusal changed files:\n%s", diff)
				}
			}
		})
	}
}
