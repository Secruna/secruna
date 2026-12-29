// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package ruletest

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// Check the preflight directly so a regression cannot block on opening a FIFO.
func TestCustomCaseRefusesFIFO(t *testing.T) {
	for _, name := range []string{"case.yaml", "expected.json", "tree.git-index.yaml"} {
		t.Run(name, func(t *testing.T) {
			c := customCase(t, "")
			p := filepath.Join(c.Dir, name)
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			err := refuseLinks(c.Dir)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("preflight = %v, want refusal naming %s", err, name)
			}
			if err := VerifyCustom(t.Context(), []*rules.Rule{c.Rule}, c, t.TempDir()); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("VerifyCustom = %v, want refusal naming %s", err, name)
			}
		})
	}
}
