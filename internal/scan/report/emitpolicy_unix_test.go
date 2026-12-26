// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package report_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
)

// TestWriteEmitPolicyThroughLink: a path that reaches a scanned unit through a symbolic
// link is refused. Unix only: creating a link needs a privilege on Windows, and a test
// built for every OS must pass on every OS (the Windows and Linux passed lists are compared).
func TestWriteEmitPolicyThroughLink(t *testing.T) {
	in, _ := fixtureInput(t)
	base := t.TempDir()
	unit, second := filepath.Join(base, "unit"), filepath.Join(base, "second")
	for _, d := range []string{filepath.Join(unit, "sub"), second} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(unit, link); err != nil {
		t.Fatal(err)
	}
	checkEmitTarget(t, in, targetCase{
		"through a link",
		report.EmitTarget{Path: filepath.Join(link, "p.yaml"), UnitRoots: []string{second, unit}},
		report.ErrEmitInUnit,
	})
}
