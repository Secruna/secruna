// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hookApprovalsSymbol is the approvals factory in the symbol table. Package main holds its only
// reference, so the linker keeps it exactly when main hands it to the hook.
const hookApprovalsSymbol = "github.com/secruna/secruna/internal/cli.HookApprovals"

// TestBinaryCarriesTheApproverRoute is the binary-level gate of the approver route: the linked
// binary contains cli.HookApprovals. The negative control builds the same package with a main that
// passes nil instead; that binary must not contain it, or the gate could not fail.
func TestBinaryCarriesTheApproverRoute(t *testing.T) {
	t.Parallel()

	if !linksHookApprovals(t) {
		t.Errorf("the built binary does not contain %s: its hook cannot reach the approvers", hookApprovalsSymbol)
	}

	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}

	unwired := bytes.Replace(src, []byte("version, cli.HookApprovals)"), []byte("version, nil)"), 1)
	if bytes.Equal(unwired, src) {
		t.Fatal("main.go has no cli.HookApprovals argument to remove for the negative control")
	}

	if linksHookApprovals(t, "-overlay", overlay(t, "main.go", unwired)) {
		t.Errorf("a binary built without the approver route still contains %s: this gate cannot fail", hookApprovalsSymbol)
	}
}

// linksHookApprovals builds this package with the extra build flags and reports whether the binary's
// symbol table has the approvals factory. A table without main.main is unreadable, never an answer.
func linksHookApprovals(t *testing.T, flags ...string) bool {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna-gate.exe") // the suffix matters on Windows only

	build := exec.CommandContext(t.Context(), "go", append(append([]string{"build"}, flags...), "-o", bin, ".")...)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %q: %v\n%s", flags, err, out)
	}

	table, err := exec.CommandContext(t.Context(), "go", "tool", "nm", bin).Output()
	if err != nil {
		t.Fatalf("symbol table: %v", err)
	}

	var readable, linked bool

	for line := range strings.Lines(string(table)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		switch fields[len(fields)-1] {
		case "main.main":
			readable = true
		case hookApprovalsSymbol:
			linked = true
		}
	}

	if !readable {
		t.Fatal("the symbol table does not name main.main: it cannot show what is linked")
	}

	return linked
}

// overlay writes a build overlay that replaces the file name of this package by content.
func overlay(t *testing.T, name string, content []byte) string {
	t.Helper()

	original, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	replacement, list := filepath.Join(dir, name), filepath.Join(dir, "overlay.json")

	raw, err := json.Marshal(map[string]map[string]string{"Replace": {original: replacement}})
	if err != nil {
		t.Fatal(err)
	}

	for path, data := range map[string][]byte{replacement: content, list: raw} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return list
}
