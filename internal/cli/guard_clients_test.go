// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
)

func TestGuardApproveReachable(t *testing.T) {
	var out, errs bytes.Buffer
	code := cli.Run(t.Context(), []string{"guard", "approve", "--help"}, &out, &errs, cli.Build{})
	if code != cli.ExitOK || !strings.Contains(out.String(), "approve <d_id>") {
		t.Fatalf("exit %d: %s %s", code, &out, &errs)
	}
	out.Reset()
	code = cli.Run(t.Context(), []string{"guard", "approve", "d_x7tf1r"}, &out, &errs, cli.Build{})
	if code != cli.ExitUsage || !strings.Contains(errs.String(), "interactive terminal") {
		t.Fatalf("exit %d: %s %s", code, &out, &errs)
	}
}

func TestGuardClientDryRuns(t *testing.T) {
	bin := buildBinary(t)
	for _, clients := range []string{"cursor", "codex", "cursor,codex"} {
		t.Run(clients, func(t *testing.T) {
			dir := t.TempDir()
			home, state, codex := filepath.Join(dir, "home"), filepath.Join(dir, "home", ".secruna"), filepath.Join(dir, "codex")
			for _, d := range []string{home, state, codex} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			// observe: in enforce a client of unknown version is refused before the diff (policy-language B.9)
			if err := os.WriteFile(filepath.Join(state, "policy.yaml"), []byte("version: 1\nname: acme\nmode: observe\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := tree(t, dir)
			cmd := exec.CommandContext(t.Context(), bin, "guard", "apply", "--client", clients, "--dry-run")
			cmd.Env = []string{"HOME=" + home, "SECRUNA_HOME=" + state, "CODEX_HOME=" + codex, "PATH=" + dir}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("dry run: %v: %s", err, out)
			}
			for _, client := range strings.Split(clients, ",") {
				root := codex
				if client == "cursor" {
					root = filepath.Join(home, ".cursor")
				}
				if !strings.Contains(string(out), "+++ "+filepath.Join(root, "hooks.json")) {
					t.Fatalf("missing hooks diff: %s", out)
				}
			}
			if !strings.Contains(string(out), "compilation") {
				t.Fatalf("missing report: %s", out)
			}
			if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}
