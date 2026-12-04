// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
)

// TestGuardApplyRefusesConfigLinkToTmp: the configuration-link refusal through the command (SG-19,
// SEC-33). The client configuration path (CLAUDE_CONFIG_DIR) replaced by a link to /tmp: guard
// apply exits 2 with the §11.1 message and writes no file below the home.
func TestGuardApplyRefusesConfigLinkToTmp(t *testing.T) {
	dir, settings := guardHome(t, "observe", "2.1.327")
	cfg := filepath.Dir(settings)
	if err := os.RemoveAll(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp", cfg); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "home") // $HOME with $SECRUNA_HOME; the link itself is not walked
	before := tree(t, home)
	code, _, errs := guardApply(t, "--client", "claude-code")
	if code != cli.ExitUsage || !strings.Contains(errs, "is a symbolic link to") || !strings.Contains(errs, "Guard does not write through it") {
		t.Fatalf("exit %d, want %d with the symbolic-link refusal; stderr:\n%s", code, cli.ExitUsage, errs)
	}
	if diff := cmp.Diff(before, tree(t, home)); diff != "" {
		t.Fatalf("a refused apply changed files (-before +after):\n%s", diff)
	}
}
